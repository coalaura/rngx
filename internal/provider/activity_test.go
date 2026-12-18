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
