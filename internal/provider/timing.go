package provider

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"runtime"
	"strconv"
	"time"
)

const (
	jitterSamples = 1024
	memorySamples = 512
	// At most 2^30 durations per timing source per TiB at the normal
	// reseed cadence. Diagnostic IID reference p=7/8 (TestHealthBudget).
	timerRun     = 280
	timerMatches = 495
)

type cacheSizes struct {
	first  int
	second int
	last   int
	line   int
}

var errTimer = errors.New("unsuitable or deterministic timer")

func appendTiming(sources []Source) []Source {
	sizes := topology()

	first := min(sizes.first/2, 128<<10)
	second := min(sizes.second*3/4, 2<<20)
	last := min(sizes.last*3/4, 12<<20)
	large := min(max(2*sizes.last, 16<<20), 48<<20)

	sources = append(sources,
		Source{Name: "execution-jitter", Group: "cpu-timing", Kind: Observation, observe: jitter},
		Source{Name: "l1-target", Group: "cpu-timing", Kind: Observation, observe: memoryTiming(first, sizes.line)},
		Source{Name: "l2-target", Group: "cpu-timing", Kind: Observation, observe: memoryTiming(second, sizes.line)},
		Source{Name: "llc-target", Group: "cpu-timing", Kind: Observation, observe: memoryTiming(last, sizes.line)},
		Source{Name: "large-working-set", Group: "cpu-timing", Kind: Observation, observe: memoryTiming(large, sizes.line)},
		Source{Name: "clock-comparison", Group: "clock", Kind: Observation, observe: clockComparison},
	)

	return appendScheduler(sources)
}

func defaultSizes() cacheSizes {
	return cacheSizes{first: 32 << 10, second: 512 << 10, last: 8 << 20, line: 64}
}

func portableCounter() (string, func() uint64) {
	origin := time.Now()

	return "monotonic ns", func() uint64 {
		return uint64(time.Since(origin))
	}
}

// Keep the dependency chain observable outside the timed interval.
//
//go:noinline
func workload(state uint64) uint64 {
	for range 1024 {
		state = bits.RotateLeft64(state*0x9e3779b97f4a7c15, 17)
	}

	return state
}

func jitter(ctx context.Context, result *Result) error {
	method, read := counter()
	result.Method = method

	state := uint64(1)

	return measureAdaptive(ctx, result, read, jitterSamples, func() {
		state = workload(state)
		runtime.KeepAlive(state)
	})
}

// Insert each cache line into one irregular cycle. This scatters dependent
// loads across pages; neither a cache miss nor DRAM access is guaranteed.
func cycle(ctx context.Context, size, line int) ([]uint32, error) {
	links := make([]uint32, size/4)
	stride := line / 4
	state := uint32(1)

	for index := 1; index < len(links)/stride; index++ {
		if index%4096 == 0 && ctx.Err() != nil {
			return nil, ctx.Err()
		}

		state ^= state << 13
		state ^= state >> 17
		state ^= state << 5

		prior := int(state%uint32(index)) * stride
		links[index*stride] = links[prior]
		links[prior] = uint32(index * stride)
	}

	return links, nil
}

func memoryTiming(size, line int) func(context.Context, *Result) error {
	var (
		links  []uint32
		cursor uint32
	)

	return func(ctx context.Context, result *Result) error {
		if links == nil {
			var err error

			links, err = cycle(ctx, size, line)
			if err != nil {
				return err
			}
		}

		method, read := counter()
		result.Method = fmt.Sprintf("%s, %d KiB walk", method, size>>10)

		return measureAdaptive(ctx, result, read, memorySamples, func() {
			for range 128 {
				cursor = links[cursor]
			}
		})
	}
}

// Measure the effective counter spacing, including read overhead. Scale
// short operations before collecting a fixed series; never retry a failed
// series or include the calibration reads in it.
func measureAdaptive(ctx context.Context, result *Result, read func() uint64, count int, work func()) error {
	err := ctx.Err()
	if err != nil {
		return err
	}

	previous := read()
	spacing := ^uint64(0)

	for range 32 {
		current := read()
		if current < previous {
			return errTimer
		}

		if current > previous {
			spacing = min(spacing, current-previous)
		}

		previous = current
	}

	work()

	end := read()
	if end < previous {
		return errTimer
	}

	repeats := 1

	for repeats < 8 && (end-previous)/spacing < uint64(32/repeats) {
		repeats *= 2
	}

	result.Method = result.Method + ", " + strconv.Itoa(repeats) + "x"

	return measure(ctx, result, read, count, func() {
		for range repeats {
			work()
		}
	})
}

func measure(ctx context.Context, result *Result, read func() uint64, count int, work func()) error {
	return measureChecked(ctx, result, read, count, func() bool {
		work()

		return true
	})
}

func measureChecked(ctx context.Context, result *Result, read func() uint64, count int, work func() bool) error {
	result.Data = make([]byte, 0, count*8)

	var (
		tests      healthTests
		previous   int64
		difference int64
		active     int
	)

	for index := range count {
		err := ctx.Err()
		if err != nil {
			return err
		}

		start := read()
		valid := work()
		end := read()

		if !valid {
			return ErrUnavailable
		}

		if end < start {
			return errTimer
		}

		delta := int64(end - start)
		result.sample(delta)

		// Very permissive diagnostic reference p=7/8. Test measured
		// durations, before hashing and without trimming outliers.
		if delta < 0 || !tests.accept(uint64(delta), timerRun, timerMatches) {
			return errTimer
		}

		second := delta - previous
		third := second - difference

		if index >= 2 && delta != 0 && second != 0 && third != 0 {
			active++
		}

		previous = delta
		difference = second
	}

	if active == 0 || periodic(result.Data) {
		return errTimer
	}

	if active < count/32 {
		return ErrInactive
	}

	return nil
}

func periodic(data []byte) bool {
	for lag := 8; lag <= len(data)/2; lag += 8 {
		match := true

		for offset := lag; offset < len(data); offset += 8 {
			if binary.LittleEndian.Uint64(data[offset:]) != binary.LittleEndian.Uint64(data[offset-lag:]) {
				match = false

				break
			}
		}

		if match {
			return true
		}
	}

	return false
}

// Measure changes in relative phase, bracketing each reference read to
// separate read latency from time spent yielding to the scheduler.
func clockComparison(ctx context.Context, result *Result) error {
	result.Method = "relative phase, read and yield ns"
	result.Data = make([]byte, 0, 128*32)

	origin := time.Now()

	var (
		baseline int64
		changed  bool
	)

	for index := range 128 {
		err := ctx.Err()
		if err != nil {
			return err
		}

		before := time.Since(origin).Nanoseconds()

		runtime.Gosched()

		start := time.Since(origin).Nanoseconds()
		stamp, err := referenceClock()
		end := time.Since(origin).Nanoseconds()

		if err != nil {
			return err
		}

		midpoint := start + (end-start)/2
		phase := stamp - midpoint

		if index == 0 {
			baseline = phase
		}

		changed = changed || phase != baseline
		result.sample(midpoint, phase-baseline, end-start, start-before)
	}

	if !changed {
		return ErrInactive
	}

	return nil
}
