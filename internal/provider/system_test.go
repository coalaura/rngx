//go:build linux || windows || darwin

package provider

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/coalaura/rngx/internal/pages"
)

func TestNICCrossTimestamps(t *testing.T) {
	measure := func(jitter, bracket uint64) Result {
		var (
			index  uint64
			result Result
		)

		result.Err = captureNIC(t.Context(), &result, 10000000, 1000000000, func() (crossStamp, error) {
			index++
			before := 1<<62 + index*1000
			hardware := 1<<63 + index*100001 + index*index%17*jitter

			return crossStamp{before: before, hardware: hardware, after: before + bracket}, nil
		})

		return result
	}

	alias := measure(0, 0)
	masked := measure(200, 80)
	valid := measure(200, 0)

	if !errors.Is(alias.Err, errClockRate) || !errors.Is(masked.Err, errClockBracket) || valid.Err != nil || valid.Samples != threadSamples {
		t.Fatal(alias.Err, masked.Err, valid.Err, valid.Samples)
	}

	if tickOffset(1<<63, 1<<63) != 1e9 {
		t.Fatal("overflow in tick conversion")
	}

	calls := 0

	err := captureNIC(t.Context(), new(Result), 100, 100, func() (crossStamp, error) {
		calls++

		return crossStamp{before: 100, hardware: 100, after: 99}, nil
	})

	if !errors.Is(err, ErrUnavailable) || calls != 1 {
		t.Fatal("accepted reversed bracket", err, calls)
	}
}

func TestClockDomains(t *testing.T) {
	var points [cachedSamples + 2]clockPoint

	for index := range points {
		stamp := int64(index * 10000)
		points[index] = clockPoint{stamp, 2*stamp + 12345, 50}
	}

	origin := time.Now()

	err := compareDomains(new(Result), points[:], true, origin)
	if !errors.Is(err, ErrInactive) {
		t.Fatalf("scaled alias: %v", err)
	}

	alias := points

	for index := range alias {
		alias[index].midpoint += int64(index*index%41) * 100
		alias[index].stamp = 2*alias[index].midpoint + 12345
	}

	err = compareDomains(new(Result), alias[:], false, origin)
	if !errors.Is(err, errSharedClock) {
		t.Fatalf("constant skew with irregular spacing: %v", err)
	}

	for index := range points {
		points[index].stamp = points[index].midpoint + int64(index*index%19)*100
	}

	var result Result

	result.trace = func(_ int64, _ []byte) {
		if result.traceAt.Sub(origin) != time.Duration(points[result.Samples+1].midpoint) {
			t.Fatal("wrong clock acquisition time")
		}
	}

	err = compareDomains(&result, points[:], false, origin)
	if err != nil || result.Samples != cachedSamples {
		t.Fatalf("variable: %d %v", result.Samples, err)
	}

	expected := [...]uint64{400, 300, 200, 50}

	for lane, value := range expected {
		if binary.LittleEndian.Uint64(result.Data[lane*8:]) != value {
			t.Fatalf("lane %d", lane)
		}
	}

	for index := range points {
		points[index].width = 2000
	}

	err = compareDomains(new(Result), points[:], false, origin)
	if !errors.Is(err, ErrInactive) {
		t.Fatalf("below resolution: %v", err)
	}

	points[20].stamp = 0

	err = compareDomains(new(Result), points[:], false, origin)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("backwards: %v", err)
	}
}

func TestClockBracketAttribution(t *testing.T) {
	var points [threadSamples + 2]clockPoint

	for index := range points {
		stamp := int64(index * 10000)
		points[index] = clockPoint{midpoint: stamp, stamp: stamp, width: 100}
	}

	var tap capture

	for range 2 {
		result := Result{attempted: true, Method: "PTP extended"}
		result.Err = compareDomains(&result, points[:], false, time.Time{})

		tap.record(&result)

		if !errors.Is(result.Err, errSharedClock) || result.Samples != threadSamples || result.clockDistinct != 0 {
			t.Fatal("accepted unresolved rate", result.Err)
		}

		for index := range points {
			points[index].stamp += int64(index%3) * 10
		}
	}

	trial := tap.series("clock", new(Result))
	row := acquisitionOf(&trial, 1, 1)

	if row.Reasons["insufficient rate residuals"] != 1 || row.Reasons["residuals within bracket uncertainty"] != 1 || row.ClockMasked != threadSamples+1 || row.ClockResolved != 2*(threadSamples+1) || row.Accepted != 0 {
		t.Fatal(row)
	}
}

func TestPerformanceDeltas(t *testing.T) {
	var (
		result Result
		count  uint64
		step   uint64
	)

	err := eventDeltas(t.Context(), &result, func() (uint64, error) {
		step++
		count += step * step

		return count, nil
	})

	if err != nil || result.Samples != cachedSamples || binary.LittleEndian.Uint64(result.Data) != 4 {
		t.Fatalf("delta series: %d %v", result.Samples, err)
	}

	err = eventDeltas(t.Context(), new(Result), func() (uint64, error) {
		count--

		return count, nil
	})

	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("counter reset: %v", err)
	}

	err = eventDeltas(t.Context(), new(Result), func() (uint64, error) {
		return 1, nil
	})

	if err == nil {
		t.Fatal("accepted stuck counter")
	}
}

func TestPrivatePages(t *testing.T) {
	page := os.Getpagesize()

	region, err := pages.Allocate(2 * page)
	if err != nil {
		t.Fatal(err)
	}

	region.Touch(page)

	if region[0] != 1 || region[page] != 1 || region[page-1] != 0 {
		t.Error("expected one write per page")
	}

	err = region.Release()
	if err != nil {
		t.Fatal(err)
	}

	links, err := cycle(t.Context(), page*8, page)
	if err != nil {
		t.Fatal(err)
	}

	var (
		seen   [8]bool
		cursor uint32
	)

	for range seen {
		index := int(cursor) * 4 / page
		if int(cursor)*4%page != 0 || seen[index] {
			t.Fatal("page cycle")
		}

		seen[index] = true
		cursor = links[cursor]
	}

	if cursor != 0 {
		t.Fatal("open cycle")
	}
}

func TestSystemCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	sources := new(discovery).appendSystem(nil)

	for _, source := range sources {
		var result Result

		err := source.observe(ctx, &result)
		if source.Kind != Observation || !errors.Is(err, context.Canceled) || result.Samples != 0 {
			t.Fatalf("%s: %v, samples %d", source.Name, err, result.Samples)
		}
	}
}

func TestSystemBursts(t *testing.T) {
	now := time.Now()
	probe := activity{group: "cpu-timing", last: now, changed: now, prior: counters{110, 400, 120, 100}}

	var result Result

	err := probe.update(&result, counters{110, 400, 122, 100}, now.Add(time.Millisecond))
	if err != nil || binary.LittleEndian.Uint64(result.Data[40:]) != 2 {
		t.Fatalf("scheduler/energy only: %v", err)
	}

	err = probe.update(&result, counters{119, 450, 125, 101}, now.Add(4*time.Millisecond))
	if err != nil || binary.LittleEndian.Uint64(result.Data[64:]) != uint64(2*time.Millisecond) {
		t.Fatalf("interval fluctuation: %v", err)
	}

	err = probe.update(&result, counters{}, now.Add(5*time.Millisecond))
	if !errors.Is(err, ErrInactive) || result.Samples != 2 {
		t.Fatalf("reset: %v", err)
	}

	probe.gauge = true
	probe.prior[0] = 100

	err = probe.update(&result, counters{95}, now.Add(6*time.Millisecond))
	if err != nil || int64(binary.LittleEndian.Uint64(result.Data[136:])) != -5 {
		t.Fatalf("falling frequency: %v", err)
	}
}

func BenchmarkRawSystem(b *testing.B) {
	benchmarkSystem(b, new(discovery).appendSystem(nil))
}

func benchmarkSystem(b *testing.B, sources []Source) {
	for _, source := range sources {
		probe := source.burst
		if probe == nil {
			benchmarkTiming(b, []Source{source})

			continue
		}

		b.Run(source.Name, func(b *testing.B) {
			b.ReportAllocs()

			probe.minimum = 0
			active := 0

			for b.Loop() {
				probe.backoff = 0

				var result Result

				err := probe.observe(b.Context(), &result)
				if err == nil {
					active++
				}
			}

			b.ReportMetric(100*float64(active)/float64(b.N), "active-%")
		})
	}
}
