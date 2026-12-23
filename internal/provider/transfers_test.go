package provider

import (
	"context"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestWakeupCorrections(t *testing.T) {
	run := func(offset time.Duration) Result {
		var (
			result Result
			count  int
		)

		result.Err = wakeChanges(t.Context(), &result, 10*time.Nanosecond, func() (time.Duration, error) {
			count++

			return offset + time.Duration(count*count*10+count%3), nil
		})

		return result
	}

	first := run(time.Microsecond)
	second := run(time.Millisecond)

	if first.Err != nil || second.Err != nil || first.Samples != threadSamples || string(first.Data) != string(second.Data) || binary.LittleEndian.Uint64(first.Data) != 30 {
		t.Fatal("fixed overshoot changed jitter", first.Err, second.Err)
	}

	count := 0

	err := wakeChanges(t.Context(), new(Result), 100*time.Nanosecond, func() (time.Duration, error) {
		count++

		return time.Millisecond + time.Duration(count%7), nil
	})

	if !errors.Is(err, errTimer) || count > threadSamples+1 {
		t.Fatal("unresolved wakeups accepted", err, count)
	}
}

func TestTransferLimits(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	sources := appendTransfers(nil)

	for _, source := range sources {
		err := source.observe(ctx, new(Result))
		if !errors.Is(err, context.Canceled) || source.PhysicalCandidate() || source.Kind != Observation || timingCapacity(&source) != threadSamples*timingRounds {
			t.Fatal(source.Name, err)
		}
	}

	var line ownership

	if !line.await(0) || line.await(1) || !line.turn.CompareAndSwap(0, 1) || line.await(0) {
		t.Fatal("unconfirmed ownership transfer")
	}

	line.turn.Store(^uint32(0))

	if line.await(1) {
		t.Fatal("stopped peer acknowledged a transfer")
	}
}

func TestDisplayContinuity(t *testing.T) {
	probe := activity{group: "graphics", display: true}
	now := time.Now()

	poll := func(values counters, expected error) {
		t.Helper()
		now = now.Add(time.Second)

		err := probe.update(new(Result), values, now)
		if !errors.Is(err, expected) {
			t.Fatal(values, err, expected)
		}
	}

	poll(counters{1, 100, 1, 100}, errBaseline)
	poll(counters{1, 100, 1, 100}, ErrInactive)
	poll(counters{2, 100, 1, 100}, errBaseline)
	poll(counters{3, 300, 1, 200}, errBaseline)
	poll(counters{3, 300, 2, 300}, nil)
	poll(counters{1, 100, 1, 100}, errBaseline)
}

func TestGraphicsAssessment(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var count uint64

		probe := activity{
			name:    "display:private",
			group:   "graphics",
			device:  "private",
			method:  "DRM CRTC sequence",
			labels:  []string{"refreshes", "vblank-ns"},
			display: true,
			read: func() (counters, error) {
				count++

				return counters{count, count * count}, nil
			},
		}

		series := assess(t.Context(), []Source{probe.source()})
		refresh := series[2].acceptedOnly()
		timing := series[3].acceptedOnly()
		row := acquisitionOf(&series[0], 1, 1)

		if len(refresh.Values) != 0 || len(timing.Values) < assessmentFloor || len(timing.Values) != len(timing.Intervals) || timing.Schedule != "activity" || !timerDerived(&timing) {
			t.Fatal("accepted constant lane or lost timing intervals", len(refresh.Values), len(timing.Values))
		}

		if row.Method != probe.method || timing.Alias != "display.001.vblank-ns" || timing.Candidate || timing.Truncated || count > assessmentRounds*maxPolls {
			t.Fatal(row, timing.Alias, count)
		}
	})
}

func TestNativeRelationships(t *testing.T) {
	irq := rawSeries{Base: "interrupts", Name: "interrupts/softirq", Group: "cpu-timing", Schedule: "activity", Role: "counter delta"}
	category := rawSeries{Base: "softirqs", Name: "softirqs/net-rx", Group: "cpu-timing", Schedule: "activity", Role: "counter delta"}

	if !counterOverlap(&irq, &category) || !counterOverlap(&category, &irq) || !workloadAffected(&category) {
		t.Fatal("unreported interrupt overlap")
	}

	irq.Name = "interrupts/switches"

	if counterOverlap(&irq, &category) {
		t.Fatal("scheduler counts are not softirqs")
	}

	some := rawSeries{Base: "pressure-io", Name: "pressure-io/some-us", Group: "pressure", Schedule: "activity", Role: "counter delta"}
	full := some
	full.Name = "pressure-io/full-us"
	disk := rawSeries{Group: "storage", Name: "storage:private/service-ns", Schedule: "activity", Role: "counter delta"}

	if !comparablePair(&some, &full) || !counterOverlap(&some, &full) || !sharedWorkload(&disk, &some) || !timerDerived(&full) || !timerDerived(&disk) {
		t.Fatal("missing pressure and storage dependencies")
	}

	sources := []Source{
		{Name: "network:private", Group: "network", pollKey: "private"},
		{Name: "nic-clock:private", Group: "clock", pollKey: "private"},
		{Name: "gpu:private", Group: "graphics", pollKey: "telemetry:private"},
		{Name: "/private/temp1_input", Group: "telemetry:private"},
	}

	aliases := NewAliases(sources)
	raw := make([]rawSeries, len(sources))

	for index, source := range sources {
		var tap capture

		raw[index] = tap.series(source.Name, &Result{Source: source})
		raw[index].Alias = publicName(&raw[index], &aliases)

		if strings.Contains(raw[index].Alias, "private") || strings.HasPrefix(raw[index].Alias, "other") {
			t.Fatal(raw[index].Alias)
		}
	}

	var report assessmentReport

	report.compareWindow(make(map[pairKey]*relationship), make([]summary, len(raw)), raw, raw, 1)
	shared := 0

	for _, pair := range report.Relationships {
		shared += pair.SharedDevice
	}

	if shared != 2 {
		t.Fatal("missing shared device metadata", shared)
	}
}
