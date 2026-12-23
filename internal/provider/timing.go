package provider

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"runtime"
	"strconv"
	"sync"
	"time"
)

const (
	jitterSamples = 1024
	memorySamples = 512
	cachedSamples = 128
	// Continuous limits, including across compatible short measurements.
	timerRun     = 280
	timerMatches = 495
)

type timingHistory struct {
	method string
	count  int
	tests  healthTests
}

type cacheSizes struct {
	first  int
	second int
	last   int
	line   int
}

type workingSet struct {
	mu         sync.Mutex
	size, line int
	links      []uint32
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
		memorySource("l1-target", first, sizes.line),
		memorySource("l2-target", second, sizes.line),
		memorySource("llc-target", last, sizes.line),
		memorySource("large-working-set", large, sizes.line),
	)

	return appendTransfers(appendScheduler(sources))
}

func defaultSizes() cacheSizes {
	return cacheSizes{first: 32 << 10, second: 512 << 10, last: 8 << 20, line: 64}
}

func portableCounter() (string, func() uint64) {
	origin := measurementNow()

	return timerName, func() uint64 {
		return uint64(measurementNow().Sub(origin))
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
	defer beginWorkload()()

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

func (set *workingSet) prepare(ctx context.Context) (time.Duration, error) {
	set.mu.Lock()
	defer set.mu.Unlock()

	if set.links != nil || ctx.Err() != nil {
		return 0, ctx.Err()
	}

	start := time.Now()

	links, err := cycle(ctx, set.size, set.line)
	if err == nil {
		var cursor uint32

		for range 1024 {
			cursor = links[cursor]
		}

		runtime.KeepAlive(cursor)

		err = ctx.Err()
		if err == nil {
			set.links = links
		}
	}

	return time.Since(start), err
}

func timedPerformance(name string) bool {
	switch name {
	case "perf:instructions", "perf:branches", "perf:branch-misses", "perf:cache-references":
		return true
	}

	return false
}

func memorySource(name string, size, line int) Source {
	set := &workingSet{size: size, line: line}

	var cursor uint32

	observe := func(ctx context.Context, result *Result) error {
		_, err := set.prepare(ctx)
		if err != nil {
			return err
		}

		method, read := counter()
		result.Method = fmt.Sprintf("%s, %d KiB walk", method, size>>10)
		result.technique = method + ", pointer walk"

		return measureAdaptive(ctx, result, read, memorySamples, func() {
			for range 128 {
				cursor = set.links[cursor]
			}
		})
	}

	return Source{Name: name, Group: "cpu-timing", Kind: Observation, working: set, observe: observe}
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

	// A cold cache, preemption or peer startup can dominate a single probe.
	shortest := ^uint64(0)

	for range 3 {
		start := read()
		work()

		end := read()
		if start < previous || end < start {
			return errTimer
		}

		shortest = min(shortest, end-start)
		previous = end
	}

	repeats := 1

	for repeats < 8 && shortest/spacing < uint64(32/repeats) {
		repeats *= 2
	}

	if result.technique == "" {
		result.technique = result.Method
	}

	result.multiplier = repeats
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
	return measureDeltas(ctx, result, count, func() (int64, error) {
		start := read()
		valid := work()
		end := read()

		if !valid {
			return 0, ErrUnavailable
		}

		if end < start {
			return 0, errTimer
		}

		return int64(end - start), nil
	})
}

func measureDeltas(ctx context.Context, result *Result, count int, sample func() (int64, error)) error {
	result.Data = make([]byte, 0, count*8)

	history := result.timing
	if history == nil {
		history = new(timingHistory)
	}

	// The method includes the counter and adaptive work multiplier.
	if history.method != result.Method || history.count != count {
		*history = timingHistory{method: result.Method, count: count}
	}

	runLimit, modeLimit := timingLimits(count)

	var (
		previous     int64
		difference   int64
		active       int
		linear       = true
		concentrated bool
	)

	for index := range count {
		err := ctx.Err()
		if err != nil {
			return err
		}

		delta, err := sample()
		if err != nil {
			return err
		}

		result.sample(delta)

		if delta < 0 {
			return fmt.Errorf("%w: negative delta", errTimer)
		}

		if !history.tests.accept(uint64(delta), timerRun, timerMatches) {
			return fmt.Errorf("%w: continuous repetition or proportion", errTimer)
		}

		concentrated = concentrated || history.tests.run >= runLimit

		second := delta - previous

		third := second - difference
		if index >= 2 && third != 0 {
			linear = false
		}

		if index >= 2 && delta != 0 && second != 0 && third != 0 {
			active++
		}

		previous = delta
		difference = second
	}

	if count < threadSamples {
		return ErrInactive
	}

	if linear {
		return fmt.Errorf("%w: constant or linear series", errTimer)
	}

	if periodic(result.Data) {
		return fmt.Errorf("%w: periodic series", errTimer)
	}

	if concentrated || active < count/32 || dominantDuration(result.Data, 8, modeLimit) {
		return errVariation
	}

	return nil
}

// Short series cannot support the continuous p=7/8 limits on their own.
// Use stricter diagnostic reference models (TestHealthBudget) to withhold
// a low-variation series, never to quarantine a working but quiet source.
func timingLimits(count int) (int, int) {
	switch {
	case count >= memorySamples:
		return timerRun, 497
	case count >= schedulerSamples:
		return 131, 240
	case count >= cachedSamples:
		return 54, 107
	default:
		return 18, 24
	}
}

// All cutoffs require a strict majority. Vote then verify so an outlier
// at the window anchor cannot mask an otherwise nearly constant timer.
func dominantDuration(data []byte, stride, cutoff int) bool {
	for len(data) > 0 {
		size := min(len(data), 512*stride)
		window := data[:size]
		data = data[size:]

		var (
			candidate uint64
			votes     int
			matches   int
		)

		for offset := 0; offset < size; offset += stride {
			value := binary.LittleEndian.Uint64(window[offset:])

			if votes == 0 {
				candidate = value
			}

			if value == candidate {
				votes++
			} else {
				votes--
			}
		}

		if votes < 2*cutoff-(size+stride-1)/stride {
			continue
		}

		for offset := 0; offset < size; offset += stride {
			if binary.LittleEndian.Uint64(window[offset:]) == candidate {
				matches++
			}
		}

		if matches >= cutoff {
			return true
		}
	}

	return false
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
