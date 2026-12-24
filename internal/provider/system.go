//go:build linux || windows || darwin

package provider

import (
	"context"
	"os"
	"runtime"
)

const pageSamples = 32

type eventReader func() (uint64, error)

type pages []byte

func (region pages) touch(page int) {
	for offset := 0; offset < len(region); offset += page {
		region[offset] = 1
	}
}

func (scan *discovery) appendSystem(sources []Source) []Source {
	// One dependent load per page puts pressure on translations, without
	// assuming any particular TLB miss rate or physical page size.
	page := os.Getpagesize()

	sources = append(sources,
		Source{Name: "page-allocation", Group: "cpu-timing", Kind: Observation, observe: pageLatency(false)},
		Source{Name: "page-first-touch", Group: "cpu-timing", Kind: Observation, observe: pageLatency(true)},
		memorySource("page-traversal", min(256*page, 2<<20), page),
		Source{Name: "clock-comparison", Group: "clock", Kind: Observation, lanes: clockLanes, observe: clockComparison},
	)

	return scan.appendNative(sources)
}

func (scan *discovery) appendProbe(sources []Source, probe *activity) []Source {
	_, err := probe.read()
	if err != nil {
		scan.failed(probe.name, probe.group, err)

		return sources
	}

	return append(sources, probe.source())
}

func pageLatency(touch bool) func(context.Context, *Result) error {
	return func(ctx context.Context, result *Result) error {
		defer beginWorkload()()

		method, read := counter()
		result.Method = method + ", private allocation"

		if touch {
			result.Method = method + ", private first write"
		}

		page := os.Getpagesize()
		size := min(8*page, 128<<10)

		return measureDeltas(ctx, result, pageSamples, func() (int64, error) {
			start := read()
			region, err := allocatePages(size)
			end := read()

			if err != nil {
				return 0, err
			}

			if touch {
				start = read()
				region.touch(page)
				end = read()
			}

			err = region.release()

			if end < start {
				return 0, errTimer
			}

			return int64(end - start), err
		})
	}
}

func eventDeltas(ctx context.Context, result *Result, read eventReader) error {
	previous, err := read()
	if err != nil {
		return err
	}

	state := uint64(1)

	return measureDeltas(ctx, result, cachedSamples, func() (int64, error) {
		state = workload(state)
		runtime.KeepAlive(state)

		current, err := read()
		if err != nil || current < previous {
			return 0, ErrUnavailable
		}

		delta := current - previous
		previous = current

		return int64(delta), nil
	})
}
