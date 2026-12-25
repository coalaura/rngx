package provider

import (
	"context"
	"encoding/binary"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestBurstChannels(t *testing.T) {
	probe := activity{labels: []string{"a", "b", "c"}}
	source := probe.source()

	for round := range 2 {
		result := Result{Source: source}

		var tokens [4]uint8

		for i := range tokens {
			poll := Result{Source: source, attempted: true, traceAccepted: []*uint8{&tokens[i]}}

			if i == 1 {
				poll.Err = ErrInactive
			} else {
				poll.sample(101, 102, 103, 0, int64(i), 7+int64(i*round), 0)
			}

			result.mergeBurst(&poll)
		}

		result.compactChannels()

		var tap capture

		tap.record(&result)

		stride := (4 + round) * 8
		mask := byte(2 + round*4)

		if len(result.Data) != 3*stride+1 || result.Data[3*stride] != mask || binary.LittleEndian.Uint64(result.Data[stride+24:]) != 2 {
			t.Fatal("lost varying sibling or retained constant channel", result)
		}

		if tokens[1] != 0 || tokens[0]&15 != mask || tokens[2] != tokens[0] || tokens[3] != tokens[0] {
			t.Fatal("incorrect accepted channels", tokens)
		}
	}
}

func TestIdleActivityRecovery(t *testing.T) {
	var probe activity

	start := time.Unix(1, 0)

	for i := range 32 {
		err := probe.update(new(Result), counters{}, start.Add(time.Duration(i)*time.Second))
		if !errors.Is(err, ErrInactive) {
			t.Fatal(err)
		}
	}

	if probe.backoff != activityCeiling || probe.backoff <= 16*time.Millisecond {
		t.Fatal(probe.backoff)
	}

	for i := range 16 {
		err := probe.update(new(Result), counters{uint64(i + 1)}, start.Add(time.Duration(i+32)*time.Second))
		if err != nil {
			t.Fatal(err)
		}
	}

	if probe.backoff != activityFloor {
		t.Fatal(probe.backoff)
	}
}

func TestProcessWorkloadBoundary(t *testing.T) {
	var faults uint64

	probe := activity{process: true}

	probe.read = func() (counters, error) {
		faults++

		return counters{faults}, nil
	}

	poll := func(want error) {
		t.Helper()
		probe.backoff = 0

		var result Result

		err := probe.observe(t.Context(), &result)
		if !errors.Is(err, want) || want != nil && result.Data != nil {
			t.Fatalf("got %v, want %v", err, want)
		}
	}

	poll(errBaseline)
	beginWorkload()()
	poll(errBaseline)

	overlap := func() {
		defer beginWorkload()()
		beginWorkload()()

		poll(errBaseline)
		poll(errBaseline)
	}

	overlap()
	poll(errBaseline)
	poll(nil)
}

func TestWorkloadBaselineAccounting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var count uint64

		probe := &activity{name: "process-activity", process: true, labels: []string{"faults"}}

		probe.read = func() (counters, error) {
			count++

			if count == 2 {
				beginWorkload()()
			}

			return counters{count * count}, nil
		}

		sources := []Source{probe.source()}

		series := captureWindow(t.Context(), assessmentRegistry(sources), sources, collectionTimeout, 0, measurementNow)
		row := acquisitionOf(&series[0], 1, 1)

		// First poll, straddling read, then the first clean anchor.
		if row.Baselines != 3 || row.WorkloadBaselines != 2 || row.Attempts != assessmentRounds || len(series[2].Values) != maxPolls*assessmentRounds-3 {
			t.Fatal(row, len(series[2].Values))
		}
	})
}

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

func TestAssessmentGaugeInputs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		probe := activity{name: "gauge", gauge: true, labels: []string{"varying", "mostly-constant-change"}}
		source := probe.source()
		polls := 0

		source.observe = func(_ context.Context, result *Result) error {
			polls++

			// Reject the second burst after two updates to the probe's state.
			if polls == maxPolls+3 {
				return ErrUnavailable
			}

			now := time.Now()
			result.traceAt = now
			value := 100000 - polls*polls

			return probe.update(result, counters{uint64(value), uint64(polls)}, now)
		}

		series := assess(t.Context(), []Source{source})
		raw := &series[2]
		accepted := raw.acceptedOnly()
		sibling := series[3].acceptedOnly()

		for index := range series {
			trial := &series[index]

			row := describe(trial, nil)
			collector := acquisitionOf(trial, 1, 1)

			if collector.Status != "partial" || collector.Accepted != assessmentRounds-1 || collector.Assurance != Rejected || row.Assurance != collector.Assurance {
				t.Fatal("collector history differs across lanes", index, collector)
			}

			if index == 0 {
				if row.Samples != len(raw.Values)-1 || row.Acceptance != "partial" || row.AcceptedSamples != len(accepted.Values) || row.OmittedSamples != 0 {
					t.Fatal("spacing did not follow accepted records", row)
				}

				for position, spacing := range trial.Values {
					if trial.Accepted[position] != raw.Accepted[position+1] || spacing != int64(raw.Times[position+1]-raw.Times[position]) {
						t.Fatal("misattributed spacing across rejected burst", position)
					}
				}

				continue
			}

			if index == 1 {
				if row.Acceptance != "diagnostic only" || row.AcceptedSamples != 0 || len(trial.acceptedOnly().Values) != 0 {
					t.Fatal("diagnostic input", index, row)
				}

				continue
			}

			if row.Acceptance != "partial" || row.AcceptedChannel != "varying" || row.AcceptedSamples+row.OmittedSamples != len(raw.Values)-3 {
				t.Fatal("lost partial acquisition", index, row)
			}
		}

		if len(raw.Values) < assessmentFloor || len(accepted.Values) != len(raw.Values)-3 || raw.Accepted[0] || raw.Accepted[maxPolls] || raw.Accepted[maxPolls+1] {
			t.Fatal("baseline or rejected burst changed acceptance", raw.Accepted)
		}

		// Only the burst immediately after the failure has varying deltas
		// on the second lane: a jump of two, then single steps.
		if len(series[3].Values) != len(raw.Values) || len(sibling.Values) != maxPolls || sibling.Values[0] != 2 || sibling.Times[0] != raw.Times[maxPolls+2] {
			t.Fatal("incorrect per-burst omission mask", series[3].Values, sibling.Values)
		}

		for index, value := range accepted.Values {
			position := index + 1
			if position >= maxPolls {
				position += 2
			}

			want := raw.Values[position] - raw.Values[position-1]
			if value != want || value >= 0 || accepted.Times[index] != raw.Times[position] {
				t.Fatalf("poll %d: got %d, want signed input %d at its acquisition time", position, value, want)
			}
		}
	})
}

func TestAssessmentSpacingWithoutCounters(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		probe := activity{name: "constant-deltas", labels: []string{"count"}}
		source := probe.source()
		polls := 0

		source.observe = func(ctx context.Context, result *Result) error {
			polls++
			result.traceAt = time.Now()
			err := probe.update(result, counters{uint64(polls)}, result.traceAt)

			// Trace one more poll, but never deliver it to the receiver.
			if polls > maxPolls {
				<-ctx.Done()

				return ctx.Err()
			}

			return err
		}

		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()

		series := assess(ctx, []Source{source})
		spacing := &series[0]
		counter := describe(&series[2], nil)

		if counter.Acceptance != "omitted" || counter.OmittedSamples != maxPolls-1 || counter.AcceptedSamples != 0 {
			t.Fatal("expected fully compacted burst", counter)
		}

		row := describe(spacing, nil)
		if row.Samples != maxPolls || row.AcceptedSamples != maxPolls-1 || row.OmittedSamples != 0 || spacing.Accepted[maxPolls-1] {
			t.Fatal("lost timing prefix or accepted uncommitted poll", row, spacing.Accepted)
		}
	})
}

func TestAssessmentMixedClockLanes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var round int64

		source := Source{Name: "clock-comparison", Group: "clock", Kind: Observation, lanes: clockLanes}

		source.observe = func(_ context.Context, result *Result) error {
			round++

			result.sample(0, 0, round, 7)
			result.sample(round, 0, round, 7)

			return nil
		}

		series := assess(t.Context(), []Source{source})
		active := series[0].acceptedOnly()

		if len(active.Values) != 2*timingRounds || active.Values[0] != 0 || active.Values[1] != 1 {
			t.Fatal("lost zero in varying channel", active.Values)
		}

		for index := range series {
			trial := &series[index]
			row := describe(trial, nil)

			if row.Assurance != AssuranceSupplemental || trial.Attempts != timingRounds {
				t.Fatal("lost collector assurance", index, row)
			}

			if index == 0 {
				if row.Acceptance != "all" || row.AcceptedChannel != "varying" {
					t.Fatal(row)
				}

				continue
			}

			if row.Acceptance != "omitted" || row.OmittedSamples != row.Samples || row.AcceptedSamples != 0 || row.AcceptedChannel != "" {
				t.Fatal("constant acquisition entered accepted inputs", index, row)
			}

			// A lane can change between acquisitions yet be absent from every record.
			if (index == 2) != (row.Channel == "varying") {
				t.Fatal(index, row.Channel)
			}

			filtered := trial.acceptedOnly()

			stats := matchedBins(&active, &filtered, sharedBin)
			if stats.count != 0 {
				t.Fatal("omitted samples changed dependency analysis")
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

			spacing := &series[0]
			if len(spacing.Values) != polls-3 || !spacing.Accepted[0] || spacing.Accepted[1] || spacing.Accepted[2] || !spacing.Accepted[3] {
				t.Fatal("idle or reset poll changed spacing acceptance", spacing.Accepted)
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

func TestSnapshotFreshness(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var snapshot counterSnapshot

		probe := activity{
			group:   "storage",
			minimum: time.Second,
			snapshot: func() (counterSnapshot, error) {
				return snapshot, nil
			},
		}

		poll := func(stamp time.Time, count uint64, want error) Result {
			t.Helper()

			time.Sleep(time.Second)

			snapshot = counterSnapshot{values: counters{count}, stamp: stamp, completed: time.Now()}

			var result Result

			err := probe.observe(t.Context(), &result)
			if !errors.Is(err, want) || want != nil && result.Samples != 0 {
				t.Fatal(count, err, want, result.Samples)
			}

			return result
		}

		start := time.Now()

		poll(start, 10, errBaseline)
		poll(start, 999, errBackoff)

		fresh := poll(start.Add(3*time.Second), 16, nil)

		if binary.LittleEndian.Uint64(fresh.Data[16:]) != uint64(3*time.Second) || binary.LittleEndian.Uint64(fresh.Data[24:]) != 6 {
			t.Fatal("duplicate changed baseline or used delivery spacing")
		}

		poll(start, 17, errBaseline)
		poll(start.Add(3*time.Second), 17, errBaseline)
		poll(time.Time{}, 18, errBaseline)
		poll(start.Add(4*time.Second), 19, errBaseline)
		poll(start.Add(5*time.Second), 20, nil)
	})
}

func TestSnapshotAssessment(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		stamp := start

		var (
			polls uint64
			count uint64
		)

		probe := activity{
			name:    "storage:private",
			group:   "storage",
			method:  "PDH PhysicalDisk",
			minimum: time.Second,
			labels:  []string{"reads"},
			snapshot: func() (counterSnapshot, error) {
				polls++

				if polls != 5 {
					step := 1000 + polls
					count += step
					stamp = stamp.Add(time.Duration(step) * time.Millisecond)
				}

				return counterSnapshot{values: counters{count}, stamp: stamp, completed: time.Now()}, nil
			},
		}

		source := probe.source()
		series := assess(t.Context(), []Source{source})

		raw := &series[2]
		accepted := raw.acceptedOnly()

		if len(raw.Values) != int(polls)-2 || len(accepted.Values) < assessmentFloor || raw.Truncated || time.Since(start) > snapshotBudget {
			t.Fatal(polls, len(raw.Values), len(accepted.Values), time.Since(start))
		}

		delivery := &series[0]
		row := describe(delivery, nil)
		peer := rawSeries{Base: "other", Schedule: "activity", Role: "poll spacing"}

		if row.Acceptance != "diagnostic only" || row.AcceptedSamples != 0 || row.Samples != len(raw.Values) || comparablePair(delivery, &peer) {
			t.Fatal("snapshot delivery entered input analysis", row)
		}

		for index, value := range raw.Values {
			if delivery.Accepted[index] || delivery.Times[index] != raw.Times[index] || index > 0 && delivery.Values[index] != int64(raw.Times[index]-raw.Times[index-1]) {
				t.Fatal("lost local delivery spacing", index)
			}

			if raw.Intervals[index] != time.Duration(value)*time.Millisecond {
				t.Fatal("used local spacing for counter interval", value, raw.Intervals[index])
			}
		}

		before := time.Now()

		results := new(Registry).Collect(t.Context(), []Source{source})
		Clear(results)

		if !time.Now().Equal(before) {
			t.Fatal("generation waited for another provider snapshot")
		}
	})
}

func TestAssessmentGaugeWindows(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var (
			registry Registry
			count    uint64
		)

		probe := activity{name: "gauge", labels: []string{"power"}, gauge: true}
		source := probe.source()

		source.observe = func(_ context.Context, result *Result) error {
			count++
			result.traceAt = time.Now()

			return probe.update(result, counters{count * count}, result.traceAt)
		}

		sources := []Source{source}

		for range 2 {
			start := count
			series := assessWindow(t.Context(), &registry, sources)

			gauge := &series[2]
			filtered := gauge.acceptedOnly()

			if gauge.Values[0] != int64((start+1)*(start+1)) || gauge.Accepted[0] || filtered.Values[0] != int64(2*start+3) || filtered.Times[0] != gauge.Times[1] {
				t.Fatal("gauge crossed window or lost first raw value")
			}
		}
	})
}

func TestWindowLocalBurstMask(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		modes := []bool{false, true}

		for _, gauge := range modes {
			var (
				registry     Registry
				poll         uint64
				idle         uint64
				intermittent uint64
			)

			probe := activity{
				name:   "interrupts",
				gauge:  gauge,
				labels: []string{"irq", "forks", "switches"},
				read: func() (counters, error) {
					poll++

					if poll%5 == 0 {
						intermittent++
					}

					return counters{poll * poll, idle, intermittent}, nil
				},
			}

			source := probe.source()

			source.observe = func(_ context.Context, result *Result) error {
				values, err := probe.read()
				if err != nil {
					return err
				}

				result.traceAt = time.Now()

				return probe.update(result, values, result.traceAt)
			}

			sources := []Source{source}
			assessWindow(t.Context(), &registry, sources)

			idle = 100
			time.Sleep(time.Hour)

			window := assessWindow(t.Context(), &registry, sources)
			inactive := &window[3]
			active := window[4].acceptedOnly()
			want := "inactive"

			if gauge {
				want = "constant"
			}

			if describe(inactive, nil).Channel != want || len(inactive.acceptedOnly().Values) != 0 || len(window[1].acceptedOnly().Values) != 0 {
				t.Fatal("out-of-window change or diagnostic latency retained", gauge, inactive.Accepted)
			}

			var (
				zeros  int
				events int
			)

			for _, value := range active.Values {
				switch value {
				case 0:
					zeros++
				case 1:
					events++
				default:
					t.Fatal("bad intermittent delta", value)
				}
			}

			if zeros == 0 || events == 0 {
				t.Fatal("lost retained intermittent inputs", zeros, events)
			}
		}
	})
}

func TestBurstResetAndSingleton(t *testing.T) {
	start := time.Now()
	probe := activity{labels: []string{"count"}}
	result := Result{Source: probe.source(), windowStart: start}
	counts := []uint64{100, 1, 3}

	for index, value := range counts {
		result.previousPoll = result.traceAt
		result.traceAt = start.Add(time.Duration(index) * time.Second)

		err := probe.update(&result, counters{value}, result.traceAt)
		if index < 2 && !errors.Is(err, errBaseline) || index == 2 && err != nil {
			t.Fatal(index, err)
		}
	}

	result.compactChannels()

	if result.Samples != 1 || result.omitted != 15 || len(result.Data) != 25 || result.Data[24] != 0 {
		t.Fatal("singleton established variation across a reset", result)
	}
}
