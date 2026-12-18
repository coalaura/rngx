package provider

import (
	"context"
	"encoding/binary"
	"errors"
	"runtime"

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

func appendPerformance(sources []Source) []Source {
	for config, name := range performanceEvents {
		fd, err := openEvent(uint64(config))
		if err != nil {
			if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.ENOSYS) {
				break
			}

			continue
		}

		unix.Close(fd)

		observe := func(ctx context.Context, result *Result) error {
			err := ctx.Err()
			if err != nil {
				return err
			}

			// pid=0, cpu=-1 tracks this task, not the goroutine.
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()

			fd, err := openEvent(uint64(config))
			if err != nil {
				return err
			}

			defer unix.Close(fd)

			result.Method = "perf user thread " + name

			var record [24]byte

			return eventDeltas(ctx, result, func() (uint64, error) {
				count, err := unix.Read(fd, record[:])
				if err != nil {
					return 0, err
				}

				return parseEvent(record[:count])
			})
		}

		sources = append(sources, Source{Name: "perf:" + name, Group: "cpu-timing", Kind: Observation, observe: observe})
	}

	return sources
}

func parseEvent(record []byte) (uint64, error) {
	// Don't manufacture counts by scaling multiplexed or stopped events.
	if len(record) != 24 {
		return 0, ErrUnavailable
	}

	order := binary.NativeEndian
	running := order.Uint64(record[16:])

	if running == 0 || running != order.Uint64(record[8:]) {
		return 0, ErrInactive
	}

	return order.Uint64(record), nil
}
