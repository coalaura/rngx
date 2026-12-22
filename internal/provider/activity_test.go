package provider

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestBurstDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var registry Registry

		burst := Source{Name: "complete", Kind: Observation, burst: new(activity)}

		burst.nextPoll = func() time.Time {
			return time.Time{}
		}

		burst.observe = func(_ context.Context, result *Result) error {
			result.sample(42)

			return nil
		}

		slow := Source{Name: "late", Kind: Observation}

		slow.observe = func(ctx context.Context, _ *Result) error {
			<-ctx.Done()

			return ctx.Err()
		}

		sources := []Source{burst, slow}

		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(time.Millisecond, cancel)

		results := registry.collect(ctx, sources, time.Second)
		if !errors.Is(results[0].Err, context.Canceled) || results[0].Data != nil {
			t.Fatal("ignored caller cancellation", results)
		}

		synctest.Wait()

		results = registry.collect(t.Context(), sources, time.Second)
		if results[0].Err != nil || len(results[0].Data) != 8 || !errors.Is(results[1].Err, context.DeadlineExceeded) {
			t.Fatal("lost completed burst", results)
		}

		synctest.Wait()

		results = registry.collect(t.Context(), sources, time.Second)
		if !errors.Is(results[0].Err, ErrQuarantined) || results[0].Data != nil {
			t.Fatal("accepted replay", results)
		}
	})
}

func TestActivityRounds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var count uint64

		probe := activity{name: "active", labels: []string{"count"}}

		probe.read = func() (counters, error) {
			count++

			return counters{count * count}, nil
		}

		series := assess(t.Context(), []Source{probe.source()})

		lane := series[len(series)-1]
		if lane.Name != "active/count" || len(lane.Values) <= assessmentFloor || len(lane.Values) >= assessmentRounds*maxPolls {
			t.Fatal(lane)
		}

		for index, value := range lane.Values {
			if value != int64(2*index+3) || index > 0 && lane.Times[index] <= lane.Times[index-1] {
				t.Fatal("discontinuous assessment", index, value)
			}
		}
	})
}

func TestAssessmentCounterWindows(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var (
			registry Registry
			polls    int
			latency  time.Duration
		)

		base := time.Now()
		probe := activity{name: "active", labels: []string{"count"}}
		source := probe.source()

		// One count per nanosecond, with variable read latency. Use the
		// simulated clock for both the acquisition and the window origin.
		source.observe = func(_ context.Context, result *Result) error {
			polls++

			latency += 50 * time.Microsecond
			time.Sleep(latency)

			now := time.Now()
			result.traceAt = now
			count := uint64(now.Sub(base))

			switch polls {
			case 3:
				count = probe.prior[0] // idle
			case 4:
				base = now
				count = 0 // reset
			case 6:
				result.traceAt = time.Time{} // neither adjacent interval is resolved
			}

			return probe.update(result, counters{count}, now)
		}

		for window := range 2 {
			polls = 0
			series := assessWindow(t.Context(), &registry, []Source{source})
			lane := series[len(series)-1]

			if len(lane.Values) < assessmentFloor || len(lane.Values) != polls-4 || len(lane.Intervals) != len(lane.Values) {
				t.Fatalf("window %d: %d polls, %d deltas, %d intervals", window, polls, len(lane.Values), len(lane.Intervals))
			}

			for index, delta := range lane.Values {
				interval := lane.Intervals[index]
				want := int64(interval)

				if index == 1 {
					want = 0
				}

				if delta != want || interval <= 0 || interval > lane.Times[index] {
					t.Fatalf("window %d, sample %d: delta %d over %s at %s", window, index, delta, interval, lane.Times[index])
				}
			}

			time.Sleep(24 * time.Hour)
		}
	})
}
