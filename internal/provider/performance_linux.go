package provider

import (
	"context"
	"encoding/binary"
	"errors"
	"runtime"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

var performanceEvents = [...]string{
	unix.PERF_COUNT_HW_CPU_CYCLES:              "cycles",
	unix.PERF_COUNT_HW_INSTRUCTIONS:            "instructions",
	unix.PERF_COUNT_HW_CACHE_REFERENCES:        "cache-references",
	unix.PERF_COUNT_HW_CACHE_MISSES:            "cache-misses",
	unix.PERF_COUNT_HW_BRANCH_INSTRUCTIONS:     "branches",
	unix.PERF_COUNT_HW_BRANCH_MISSES:           "branch-misses",
	unix.PERF_COUNT_HW_BUS_CYCLES:              "bus-cycles",
	unix.PERF_COUNT_HW_STALLED_CYCLES_FRONTEND: "frontend-stalls",
	unix.PERF_COUNT_HW_STALLED_CYCLES_BACKEND:  "backend-stalls",
	unix.PERF_COUNT_HW_REF_CPU_CYCLES:          "reference-cycles",
}

func openEvent(config uint64) (int, error) {
	attribute := unix.PerfEventAttr{
		Type:        unix.PERF_TYPE_HARDWARE,
		Size:        unix.PERF_ATTR_SIZE_VER0,
		Config:      config,
		Bits:        unix.PerfBitExcludeKernel | unix.PerfBitExcludeHv,
		Read_format: unix.PERF_FORMAT_TOTAL_TIME_ENABLED | unix.PERF_FORMAT_TOTAL_TIME_RUNNING,
	}

	return unix.PerfEventOpen(&attribute, 0, -1, -1, unix.PERF_FLAG_FD_CLOEXEC)
}

func (scan *discovery) appendPerformance(sources []Source) []Source {
	for config, name := range performanceEvents {
		base := "perf:" + name

		fd, err := openEvent(uint64(config))
		if errors.Is(err, unix.ENOSYS) {
			sources = append(sources, Source{Name: base, Group: "cpu-timing", Kind: Observation, disabled: errAPI, observe: unsupportedObservation})

			continue
		}

		if unsupported(err) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOENT) {
			sources = append(sources, Source{Name: base, Group: "cpu-timing", Kind: Observation, disabled: errors.ErrUnsupported, observe: unsupportedObservation})

			continue
		}

		if err == nil {
			unix.Close(fd)
		} else {
			scan.failed(base, "cpu-timing", err)
		}

		var probe performanceProbe

		switch {
		case config == unix.PERF_COUNT_HW_CACHE_MISSES:
			probe.set = &workingSet{size: 8 << 20, line: 64}
		case timedPerformance(base):
			probe.set = &workingSet{size: 1 << 20, line: 64}
		}

		observe := func(ctx context.Context, result *Result) error {
			err := ctx.Err()
			if err != nil {
				return err
			}

			if !probe.mu.TryLock() {
				return errBusy
			}

			defer probe.mu.Unlock()

			// pid=0, cpu=-1 tracks this task, not the goroutine.
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()

			fd, err := openEvent(uint64(config))
			if err != nil {
				return err
			}

			defer unix.Close(fd)

			if probe.set != nil {
				_, err = probe.set.prepare(ctx)
				if err != nil {
					return err
				}
			}

			result.Method = "perf user thread " + name

			var record [24]byte

			return probe.measure(ctx, result, config, func() (uint64, error) {
				count, err := unix.Read(fd, record[:])
				if err != nil {
					return 0, err
				}

				return parseEvent(record[:count])
			})
		}

		// A transient discovery error can clear before the first measured read.
		source := Source{Name: base, Group: "cpu-timing", Kind: Observation, observe: observe, working: probe.set}
		sources = append(sources, source)
	}

	return sources
}

type performanceProbe struct {
	mu     sync.Mutex
	set    *workingSet
	cursor uint32
}

func (probe *performanceProbe) measure(ctx context.Context, result *Result, config int, read eventReader) error {
	timed := probe.set != nil && config != unix.PERF_COUNT_HW_CACHE_MISSES
	if timed {
		result.Method += ", timed dependent loads"
	}

	state := uint64(1)

	return measureDeltas(ctx, result, cachedSamples, func() (int64, error) {
		// Exclude bookkeeping, tracing and health checks between samples.
		before, err := read()
		if err != nil {
			return 0, err
		}

		switch {
		case timed:
			probe.cursor = timedWalk(probe.set.links, config == unix.PERF_COUNT_HW_BRANCH_MISSES)
		case probe.set != nil:
			for range 512 {
				probe.cursor = probe.set.links[probe.cursor]
			}
		default:
			state = workload(state)
		}

		runtime.KeepAlive(state)

		after, err := read()
		if err != nil {
			return 0, err
		}

		if after < before {
			return 0, ErrUnavailable
		}

		return int64(after - before), nil
	})
}

// Every sample starts on the same line and follows the same prefix.
// Small batches expose throughput changes; the optional branch skips
// ahead on alternating line parity. Only PMU deltas enter the series.
func timedWalk(links []uint32, branch bool) uint32 {
	start := time.Now()

	var cursor uint32

	for range 1024 {
		for range 16 {
			cursor = links[cursor]
			if branch && cursor&16 != 0 {
				cursor = links[cursor]
			}
		}

		if time.Since(start) >= 12*time.Microsecond {
			break
		}
	}

	return cursor
}

func parseEvent(record []byte) (uint64, error) {
	// Don't manufacture counts by scaling multiplexed or stopped events.
	if len(record) != 24 {
		return 0, ErrUnavailable
	}

	order := binary.NativeEndian
	running := order.Uint64(record[16:])

	if running == 0 || running != order.Uint64(record[8:]) {
		return 0, errUnscheduled
	}

	return order.Uint64(record), nil
}
