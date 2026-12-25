package provider

import (
	"context"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"hash/maphash"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// Reporting floor only. Even larger samples are descriptive, not an
// estimate of independent entropy.
const assessmentFloor = 32

const (
	assessmentRounds = 6
	sensorLimit      = 2 * assessmentFloor
	sensorBudget     = 10 * time.Second
	sensorExtension  = 6 * time.Second
	// One baseline and 32 one-second PDH intervals, with scheduling slack.
	snapshotBudget = (assessmentFloor + 6) * time.Second
	hardwareRounds = 4
	hardwareBin    = 2 * time.Millisecond
	sharedBin      = 250 * time.Millisecond
	timingRounds   = int(sensorBudget / sharedBin)
	// Leave room for read latency and timer jitter in each 2.5 s acquisition.
	hardwareSpacing = 38 * hardwareBin
	activitySpacing = 100 * time.Millisecond
)

type rawSeries struct {
	Name              string
	Alias             string
	Collector         string
	Role              string
	DeliverySpacing   bool // Snapshot completions use a different clock from the conditioned interval.
	Baselines         int
	WorkloadBaselines int
	Idle              int
	Details           map[string]int
	Unresolved        bool
	Base              string
	Kind              Kind
	Assurance         Assurance
	Candidate         bool
	Exclusion         string
	Method            string
	Parameters        parameters
	Schedule          string
	Failure           string
	Planned           int // Zero means no predetermined fixed size.
	Truncated         bool
	Attempts          int
	Deferred          int
	Rejected          int
	Reasons           map[string]int
	Latency           time.Duration
	Setup             time.Duration
	SetupErr          string
	ReadTime          time.Duration
	Expected          int
	Group             string
	Device            string
	Storage           *storageInfo
	Backing           string
	Evidence          string
	Times             []time.Duration
	Values            []int64
	Deltas            []int64         // Signed activity gauge inputs at accepted positions in Values.
	Intervals         []time.Duration // Acquisition intervals for cumulative activity deltas only.
	Accepted          []bool          // Aligned with Values, after acquisition and series checks.
	Omitted           int             // Traced in accepted records but removed by channel compaction.
}

type parameters struct {
	MinMultiplier int           `json:"min_work_multiplier,omitempty"`
	MaxMultiplier int           `json:"max_work_multiplier,omitempty"`
	MinInterval   time.Duration `json:"min_interval_ns,omitempty"`
	MaxInterval   time.Duration `json:"max_interval_ns,omitempty"`
	RetryDelay    time.Duration `json:"max_retry_delay_ns,omitempty"`
	ClockResolved int           `json:"resolved_clock_intervals,omitempty"`
	ClockMasked   int           `json:"residuals_masked_by_bracket,omitempty"`
	ClockDistinct int           `json:"residuals_above_uncertainty,omitempty"`
}

type reading struct {
	accepted *uint8
	elapsed  time.Duration
	value    int64
	delta    int64
	interval time.Duration
}

type capture struct {
	parameters        parameters
	hardware          []bool
	planned           int
	method            string
	attempts          int
	deferred          int
	rejected          int
	reasons           map[string]int
	latency           time.Duration
	setup             time.Duration
	setupErr          string
	readTime          atomic.Int64
	unresolved        atomic.Bool
	baselines         atomic.Int32
	workloadBaselines atomic.Int32
	idle              atomic.Int32
	details           map[string]int
	stream            []reading
	written           atomic.Int32
	lanes             []capture
	truncated         atomic.Bool
}

type pairedStats struct {
	count         int
	matches       int
	meanLeft      float64
	meanRight     float64
	varianceLeft  float64
	varianceRight float64
	covariance    float64
}

func (tap *capture) record(result *Result) {
	if result.attempted {
		tap.attempts++

		if result.Err == nil {
			for _, accepted := range result.traceAccepted {
				*accepted = ^result.omitted
			}

			// Only the final fresh window is returned, even after finishing
			// a partial window left by an interrupted hardware acquisition.
			end := int(tap.written.Load())
			if end >= WindowBytes && len(tap.hardware) >= end && !tap.truncated.Load() {
				for index := end - WindowBytes; index < end; index++ {
					tap.hardware[index] = true
				}
			}
		}

		params := &tap.parameters
		params.ClockResolved += result.clockResolved
		params.ClockMasked += result.clockMasked
		params.ClockDistinct += result.clockDistinct
		params.RetryDelay = max(params.RetryDelay, result.retryDelay)

		if result.multiplier > 0 {
			if params.MinMultiplier == 0 || result.multiplier < params.MinMultiplier {
				params.MinMultiplier = result.multiplier
			}

			params.MaxMultiplier = max(params.MaxMultiplier, result.multiplier)
		}

		if result.pollInterval > 0 {
			if params.MinInterval == 0 || result.pollInterval < params.MinInterval {
				params.MinInterval = result.pollInterval
			}

			params.MaxInterval = max(params.MaxInterval, result.pollInterval, result.maxPollInterval)
		}

		method := result.technique
		if method == "" {
			method = result.Method
		}

		if method != "" {
			if tap.method == "" {
				tap.method = method
			} else if tap.method != method {
				tap.method = "mixed"
			}
		}
	} else {
		tap.deferred++
	}

	tap.latency += result.Duration

	if result.Err != nil {
		if result.attempted {
			tap.rejected++
		}

		if tap.reasons == nil {
			tap.reasons = make(map[string]int)
		}

		tap.reasons[Rejection(result.Err)]++

		if errors.Is(result.Err, ErrQuarantined) {
			if tap.details == nil {
				tap.details = make(map[string]int)
			}

			tap.details[healthDetail(result.Err)]++
		}
	}
}

func healthDetail(err error) string {
	for errors.Unwrap(err) != nil {
		err = errors.Unwrap(err)
	}

	// Only export known health diagnostics, never arbitrary wrapped errors.
	if causes, ok := err.(interface{ Unwrap() []error }); ok {
		for _, cause := range causes.Unwrap() {
			if errors.Is(cause, ErrQuarantined) {
				continue
			}

			text := cause.Error()

			switch text {
			case "replayed observations", "replayed hardware sequence", "periodic hardware data", "hardware repetition or proportion failure", "hardware bit bias", "repeated hardware word", "sustained hardware bit bias", "stuck hardware bit lane", "long-term hardware bit bias", "replayed hardware landmark":
				return text
			}

			if errors.Is(cause, errTimer) {
				switch strings.TrimPrefix(text, errTimer.Error()+": ") {
				case "negative delta", "continuous repetition or proportion", "constant or linear series", "periodic series":
					return text
				}

				return "timer resolution"
			}
		}
	}

	return "health check"
}

func (tap *capture) offer(elapsed time.Duration, value int64) {
	tap.push(reading{elapsed: elapsed, value: value})
}

func (tap *capture) push(item reading) {
	// Registry ownership serializes writers. Publish only completed slots:
	// a timed-out worker may still be writing beyond the reader's snapshot.
	index := int(tap.written.Load())
	if index == len(tap.stream) {
		tap.truncated.Store(true)

		return
	}

	tap.stream[index] = item
	tap.written.Store(int32(index + 1))
}

func (stats *pairedStats) add(first, second float64) {
	stats.count++

	deltaLeft := first - stats.meanLeft
	deltaRight := second - stats.meanRight

	stats.meanLeft += deltaLeft / float64(stats.count)
	stats.meanRight += deltaRight / float64(stats.count)

	stats.varianceLeft += deltaLeft * (first - stats.meanLeft)
	stats.varianceRight += deltaRight * (second - stats.meanRight)
	stats.covariance += deltaLeft * (second - stats.meanRight)
}

func (stats *pairedStats) correlation() float64 {
	if stats.count < 2 || stats.varianceLeft <= 0 || stats.varianceRight <= 0 {
		return math.NaN()
	}

	value := stats.covariance / math.Sqrt(stats.varianceLeft*stats.varianceRight)
	if math.IsInf(value, 0) {
		return math.NaN()
	}

	return min(1, max(-1, value))
}

// Test-only, marginal most-common-value estimate. Even a deterministic
// counter can score log2(n); this is not conditional entropy or credit.
func empiricalMinEntropy(values []int64) float64 {
	counts := make(map[int64]int, len(values))
	defer clear(counts)

	mode := 0

	for _, value := range values {
		counts[value]++
		mode = max(mode, counts[value])
	}

	return math.Log2(float64(len(values)) / float64(mode))
}

// For fixed-size IID trials only: apply one-sided Hoeffding to the true
// modal symbol, whose observed frequency cannot exceed the sample mode.
// IID remains an assumption even when the sampling plan is satisfied.
func (trial *rawSeries) iidMarginalEstimate(entropy float64) (float64, string) {
	count := len(trial.Values)

	switch {
	case trial.Truncated:
		return math.NaN(), "truncated capture"
	case trial.Planned <= 0:
		return math.NaN(), "adaptive or unspecified capture size"
	case trial.Failure != "" || trial.Rejected != 0 || trial.Deferred != 0 || trial.Attempts != max(1, trial.Expected):
		return math.NaN(), "failed, rejected or unplanned collection"
	case count != trial.Planned || len(trial.Times) != count:
		return math.NaN(), "capture does not match fixed plan"
	case count < assessmentFloor:
		return math.NaN(), "insufficient samples"
	}

	margin := math.Sqrt(math.Log(100) / (2 * float64(count)))

	return -math.Log2(min(1, math.Exp2(-entropy)+margin)), ""
}

// Pearson correlation of the common prefix. Constant series give NaN.
func correlation(left, right []int64) float64 {
	var stats pairedStats

	for index := range min(len(left), len(right)) {
		stats.add(float64(left[index]), float64(right[index]))
	}

	return stats.correlation()
}

func agreement(left, right []int64) float64 {
	length := min(len(left), len(right))
	matches := 0

	for index := range length {
		if left[index] == right[index] {
			matches++
		}
	}

	return float64(matches) / float64(length)
}

func strongestPeriod(values []int64) (int, float64) {
	var (
		period int
		peak   float64
	)

	for lag := 1; lag <= min(64, len(values)/2); lag++ {
		score := agreement(values, values[lag:])
		if score > peak {
			period = lag
			peak = score
		}
	}

	return period, peak
}

func TestAssessment(t *testing.T) {
	repeated := []int64{0, 1, 0, 1, 0, 1}
	constant := []int64{1, 1, 1, 1, 1, 1}
	scaled := []int64{5, 9, 5, 9, 5, 9}

	if empiricalMinEntropy(repeated) != 1 || empiricalMinEntropy(constant) != 0 {
		t.Fatal("incorrect modal probability")
	}

	auto := correlation(repeated, repeated[1:])
	cross := correlation(repeated, scaled)

	if auto != -1 || cross != 1 || !math.IsNaN(correlation(repeated, constant)) {
		t.Fatalf("incorrect correlation: %.16g, %.16g", auto, cross)
	}

	period, peak := strongestPeriod(repeated)
	if period != 2 || peak != 1 || agreement(repeated, constant) != 0.5 {
		t.Fatal("missed periodicity or incorrect restart agreement")
	}
}

func TestIIDEligibility(t *testing.T) {
	trial := rawSeries{Planned: 200, Attempts: 1, Values: make([]int64, 200), Times: make([]time.Duration, 200)}

	estimate, reason := trial.iidMarginalEstimate(1)
	constant, _ := trial.iidMarginalEstimate(0)

	if estimate <= 0 || estimate >= 1 || math.IsNaN(estimate) || reason != "" || constant != 0 {
		t.Fatal("incorrect marginal adjustment")
	}

	cases := map[string]func(*rawSeries){
		"adaptive": func(series *rawSeries) {
			series.Planned = 0
		},
		"partial": func(series *rawSeries) {
			series.Planned++
		},
		"excess": func(series *rawSeries) {
			series.Planned--
		},
		"missing times": func(series *rawSeries) {
			series.Times = nil
		},
		"truncated": func(series *rawSeries) {
			series.Truncated = true
		},
		"failed": func(series *rawSeries) {
			series.Failure = "timeout"
		},
		"rejected": func(series *rawSeries) {
			series.Rejected++
		},
		"repeated": func(series *rawSeries) {
			series.Attempts++
		},
		"short": func(series *rawSeries) {
			series.Planned = 2
			series.Values = series.Values[:2]
			series.Times = series.Times[:2]
		},
	}

	for name, change := range cases {
		series := trial
		change(&series)

		estimate, reason := series.iidMarginalEstimate(1)
		if !math.IsNaN(estimate) || reason == "" {
			t.Errorf("%s: %g %s", name, estimate, reason)
		}
	}
}

// Retain partial trials, including unchanged telemetry and rejected data.
// A timed-out worker may outlive Collect. Only consume its published prefix.
func assess(ctx context.Context, sources []Source) []rawSeries {
	var registry Registry

	return assessWindow(ctx, &registry, sources)
}

func assessWindow(ctx context.Context, registry *Registry, original []Source) []rawSeries {
	// Simulated windows must follow synctest's clock, including on Windows.
	return captureWindow(ctx, registry, original, collectionTimeout, 0, time.Now)
}

// Reserve empty histories only. No acquisition or health state is simulated.
func assessmentRegistry(sources []Source) *Registry {
	registry := &Registry{
		states:  make(map[string]*history, len(sources)),
		reading: make(map[string]bool, sensorWorkers),
	}

	for index := range sources {
		source := &sources[index]
		if len(registry.states) >= maxHistories || source.disabled != nil {
			continue
		}

		state := new(history)
		registry.states[source.Name] = state

		if source.Kind == Observation {
			state.observations.reserve(replayObservations)
		} else {
			state.recent.reserve(replayBlocks)
			state.recent.filter = &replayFilter{seed: maphash.MakeSeed()}
			state.landmarks.reserve(replayBlocks)
		}
	}

	return registry
}

func timingCapacity(source *Source) int {
	if source.disabled != nil {
		return 0
	}

	switch source.Name {
	case "execution-jitter":
		return jitterSamples * timingRounds
	case "l1-target", "l2-target", "llc-target", "large-working-set", "page-traversal":
		return memorySamples * timingRounds
	case "goroutine-wakeup", "channel-handoff", "mutex-contention":
		return schedulerSamples * timingRounds
	case "thread-roundtrip", "page-allocation", "page-first-touch", "cache-transfer", "timer-wakeup":
		return threadSamples * timingRounds
	case "clock-comparison", "storage:cached-read", "process-cycles":
		return cachedSamples * timingRounds
	}

	if strings.HasPrefix(source.Name, "perf:") {
		return cachedSamples * timingRounds
	}

	if source.Group == "clock" && len(source.lanes) > 0 {
		return threadSamples * timingRounds
	}

	return jitterSamples * timingRounds
}

func captureBuffer(limit int) []reading {
	buffer := make([]reading, limit)

	// Touch less than a page apart before starting the process fault probe.
	// Every published slot is overwritten in full by push.
	for index := 0; index < limit; index += 64 {
		buffer[index].elapsed = -1
	}

	return buffer
}

func captureWindow(ctx context.Context, registry *Registry, original []Source, setupBudget, extension time.Duration, now func() time.Time) []rawSeries {
	aliases := NewAliases(original)
	sources := append([]Source(nil), original...)
	captures := make([]capture, len(sources))

	var (
		start     time.Time
		origin    time.Time
		sensors   []int
		bursts    []int
		snapshots []int
		hardware  []int
		timing    []int
	)

	results := make([]Result, len(sources))

	// Keep working-set setup outside the measured schedules. A failed set
	// stays out of collection until the next window can retry preparation.
	setup, stopSetup := context.WithTimeout(ctx, setupBudget)

	for index := range sources {
		set := sources[index].working
		if set == nil {
			continue
		}

		duration, err := set.prepare(setup)
		captures[index].setup = duration

		if err != nil {
			captures[index].setupErr = Rejection(err)
			results[index].Err = err
		}
	}

	stopSetup()

	for index, source := range sources {
		results[index].Source = source
		if results[index].Err != nil {
			continue
		}

		results[index].Err = ErrUnavailable
		limit := timingCapacity(&source)
		attempts := timingRounds

		switch {
		case source.burst != nil:
			if source.burst.snapshot != nil {
				snapshots = append(snapshots, index)
			} else {
				bursts = append(bursts, index)
			}

			attempts = maxPolls * assessmentRounds
			limit = attempts

			sources[index].nextPoll = func() time.Time {
				next := source.nextPoll()
				if !next.IsZero() && time.Until(next) < activitySpacing {
					return time.Now().Add(activitySpacing)
				}

				return next
			}
		case source.nextPoll != nil:
			sensors = append(sensors, index)
			attempts = sensorLimit
			limit = sensorLimit
		case source.Kind != Observation:
			hardware = append(hardware, index)
			limit = hardwareRounds * WindowBytes
		default:
			timing = append(timing, index)
		}

		tap := &captures[index]

		// Adaptive observation buffers are limits, never sampling plans.
		if source.Kind != Observation && source.Read != nil && source.nextPoll == nil && source.burst == nil {
			tap.planned = hardwareRounds * WindowBytes
			tap.hardware = make([]bool, limit)
		}

		if len(source.lanes) > 0 {
			tap.lanes = make([]capture, len(source.lanes))

			for lane := range tap.lanes {
				tap.lanes[lane].stream = captureBuffer(limit)
			}
		} else {
			tap.stream = captureBuffer(limit)
		}

		if source.Kind == Observation {
			if source.observe == nil {
				continue
			}

			var previous time.Time

			tokens := make([]uint8, attempts)
			refs := make([]*uint8, attempts)

			for position := range tokens {
				refs[position] = &tokens[position]
			}

			sources[index].observe = func(ctx context.Context, result *Result) error {
				// Only the receiver can commit this token. Late workers,
				// idle polls and rejected series leave readings unmarked.
				if len(refs) == 0 {
					tap.truncated.Store(true)

					return ErrUnavailable
				}

				accepted := refs[0]
				result.windowStart = origin
				result.traceAccepted = refs[:1:1]
				refs = refs[1:]

				offer := func(lane *capture, elapsed time.Duration, value int64, interval time.Duration) {
					lane.push(reading{accepted: accepted, elapsed: elapsed, value: value, interval: interval})
				}

				// Check the first poll of a new window under registry ownership too.
				if source.burst == nil && source.nextPoll != nil && time.Now().Before(source.nextPoll()) {
					return errBackoff
				}

				if source.burst != nil {
					var baseline bool

					result.previousPoll = previous

					result.tracePoll = func(end time.Time, latency time.Duration, current, delta counters, reset bool) {
						elapsed := end.Sub(origin)
						start := previous
						previous = end

						if end.IsZero() || end.Before(origin) {
							previous = time.Time{}
							baseline = true

							return
						}

						// Only two completed polls in this window can supply a delta.
						interval := result.acquisitionInterval
						baseline = reset || start.IsZero() || interval <= 0 || interval > elapsed || origin.IsZero()

						if !start.IsZero() {
							// Ordinary spacing is in the record's timing prefix. Snapshot
							// delivery spacing and read latency are diagnostic only.
							if baseline || source.burst.snapshot != nil {
								tap.lanes[0].offer(elapsed, int64(end.Sub(start)))
							} else {
								offer(&tap.lanes[0], elapsed, int64(interval), 0)
							}
						}

						tap.lanes[1].offer(elapsed, int64(latency))

						if source.burst.gauge {
							// A later rejection does not roll back the probe's baseline.
							// Keep the signed changes from this poll with its raw readings.
							token := accepted

							if baseline {
								token = nil
							}

							for lane := range source.burst.labels {
								tap.lanes[lane+2].push(reading{accepted: token, elapsed: elapsed, value: int64(current[lane]), delta: int64(delta[lane])})
							}

							return
						}

						if baseline {
							return
						}

						for lane := range source.burst.labels {
							if result.omitted&(1<<lane) != 0 {
								continue
							}

							if source.burst.display && lane%2 == 1 && delta[lane] == 0 {
								continue
							}

							offer(&tap.lanes[lane+2], elapsed, int64(delta[lane]), interval)
						}
					}

					err := source.observe(ctx, result)
					if baseline || errors.Is(err, errBaseline) {
						tap.baselines.Add(1)

						if errors.Is(err, errWorkloadBaseline) {
							tap.workloadBaselines.Add(1)
						}
					} else if errors.Is(err, ErrInactive) && !errors.Is(err, errBackoff) {
						tap.idle.Add(1)
					}

					return err
				}

				result.trace = func(first int64, rest []byte) {
					if ctx.Err() != nil {
						return
					}

					elapsed := now().Sub(origin)

					if !result.traceAt.IsZero() {
						elapsed = result.traceAt.Sub(origin)
					}

					if len(tap.lanes) > 0 {
						offer(&tap.lanes[0], elapsed, first, 0)

						for lane := range tap.lanes[1:] {
							offer(&tap.lanes[lane+1], elapsed, int64(binary.LittleEndian.Uint64(rest[lane*8:])), 0)
						}

						return
					}

					offer(tap, elapsed, first, 0)
				}

				return source.observe(ctx, result)
			}
		} else if source.Read != nil {
			sources[index].Read = func(ctx context.Context, batch *Batch) error {
				// Aim for the same occupied bins, but always use actual
				// completion times. Never invent points for missed slots.
				next := start.Add(time.Since(start).Truncate(hardwareSpacing) + hardwareSpacing)

				select {
				case <-time.After(time.Until(next)):
				case <-ctx.Done():
					return ctx.Err()
				}

				before := now()
				err := source.Read(ctx, batch)

				completed := now()
				if !completed.After(before) {
					tap.unresolved.Store(true)
				}

				tap.readTime.Add(int64(completed.Sub(before)))

				if err == nil && ctx.Err() == nil {
					elapsed := completed.Sub(origin)

					for _, value := range batch {
						tap.offer(elapsed, int64(value))
					}
				}

				return err
			}
		}
	}

	// Each loop owns disjoint result and capture slots. All acquisitions still
	// go through the same bounded registry, including late or blocked reads.
	start = time.Now()
	origin = now()

	sensorCtx, stopSensors := context.WithDeadline(ctx, start.Add(sensorBudget+extension))
	defer stopSensors()

	regularCtx, cancel := context.WithDeadline(ctx, start.Add(sensorBudget))
	defer cancel()

	var schedules sync.WaitGroup

	run := func(ctx context.Context, indices []int, rounds int, offset, budget time.Duration) {
		if len(indices) == 0 {
			return
		}

		schedules.Go(func() {
			polls := make([]Source, 0, len(indices)+1)

			for _, index := range indices {
				polls = append(polls, sources[index])
			}

			period := budget / time.Duration(rounds)

			if polls[0].burst != nil && polls[0].burst.snapshot != nil {
				polls = append(polls, Source{Name: "test-wait-snapshots", Kind: Observation, observe: holdSnapshotRound})
			} else if polls[0].burst != nil {
				polls = append(polls, Source{Name: "test-wait", Kind: Observation, observe: holdActivityRound})
			}

			for iteration := range rounds {
				due := start.Add(time.Duration(iteration)*period + offset)

				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Until(due)):
				}

				round := registry.collect(ctx, polls, time.Until(due.Add(period)))
				Clear(round)

				for position, index := range indices {
					captures[index].record(&round[position])
					results[index] = round[position]
				}
			}
		})
	}

	run(regularCtx, hardware, hardwareRounds, 0, sensorBudget)
	run(regularCtx, bursts, assessmentRounds, activitySpacing/2, sensorBudget)
	run(regularCtx, timing, timingRounds, sharedBin/2, sensorBudget)
	run(ctx, snapshots, assessmentRounds, activitySpacing/2, snapshotBudget)

	pollSensors(sensorCtx, registry, sensors, sources, results, captures)

	schedules.Wait()

	count := 0

	for index := range captures {
		count += max(1, len(captures[index].lanes))
	}

	series := make([]rawSeries, 0, count)

	for index := range captures {
		tap := &captures[index]
		result := &results[index]
		name := result.Source.Name

		if len(tap.lanes) == 0 {
			series = append(series, tap.series(name, result))

			continue
		}

		for lane, label := range result.Source.lanes {
			bit := lane

			if result.Source.burst != nil {
				bit = lane - 2
			}

			trial := tap.lanes[lane].laneSeries(name+"/"+label, result, bit)
			trial.Method = tap.method
			trial.Role = label

			tap.statistics(&trial)

			trial.Truncated = trial.Truncated || tap.truncated.Load()

			if result.Source.burst != nil {
				switch lane {
				case 0:
					trial.Role = "poll spacing"
					trial.DeliverySpacing = result.Source.burst.snapshot != nil
				case 1:
					trial.Role = "read latency"
				default:
					trial.Role = "counter delta"

					if result.Source.burst.gauge {
						trial.Role = "device value"
					} else if result.Source.burst.display && bit%2 == 1 {
						trial.Role = "display period"
					}
				}
			}

			series = append(series, trial)
		}
	}

	for index := range series {
		series[index].Alias = publicName(&series[index], &aliases)
		series[index].Collector = aliases.Name(series[index].Base, series[index].Group)
	}

	return series
}

// Keep the ordinary burst scheduler awake while the spaced polls run.
func holdActivityRound(ctx context.Context, _ *Result) error {
	select {
	case <-time.After(maxPolls * activitySpacing):
	case <-ctx.Done():
	}

	return errBackoff
}

func holdSnapshotRound(ctx context.Context, _ *Result) error {
	select {
	case <-time.After(snapshotBudget/assessmentRounds - activitySpacing):
	case <-ctx.Done():
	}

	return errBackoff
}

// Continue both changed and inactive probes. Only consult mutable device
// state after a completed poll; a timed-out worker can still own the probe.
func pollSensors(ctx context.Context, registry *Registry, sensors []int, sources []Source, results []Result, captures []capture) {
	deadline, _ := ctx.Deadline()
	next := make([]time.Time, len(sources))

	indices := make([]int, 0, len(sensors))
	polls := make([]Source, 0, len(sensors))

	for ctx.Err() == nil {
		indices = indices[:0]
		polls = polls[:0]

		now := time.Now()
		wake := deadline

		for _, index := range sensors {
			tap := &captures[index]

			scheduled := tap.attempts + tap.deferred
			if scheduled >= sensorLimit || tap.written.Load() >= sensorLimit {
				continue
			}

			if scheduled > 0 && (next[index].IsZero() || !next[index].Before(wake)) {
				continue
			}

			if next[index].After(now) {
				wake = next[index]

				continue
			}

			// One poll per call, even if a different device blocks.
			source := sources[index]

			source.nextPoll = func() time.Time {
				return time.Time{}
			}

			indices = append(indices, index)
			polls = append(polls, source)
		}

		if len(polls) == 0 {
			if wake.Equal(deadline) {
				return
			}

			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Until(wake)):
				continue
			}
		}

		round := registry.Collect(ctx, polls)
		Clear(round)

		for position, index := range indices {
			round[position].Source = sources[index]
			results[index] = round[position]
			captures[index].record(&results[index])

			next[index] = time.Time{}

			err := results[index].Err
			if err == nil || errors.Is(err, ErrInactive) {
				due := sources[index].nextPoll()
				if !due.IsZero() && time.Until(due) < sensorBudget/sensorLimit {
					due = time.Now().Add(sensorBudget / sensorLimit)
				}

				next[index] = due
			}
		}
	}
}

func TestAssessmentSetupRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var (
			registry Registry
			calls    int
		)

		set := &workingSet{size: 64 << 10, line: 64}
		cold := Source{Name: "l1-target", Kind: Observation, working: set}

		cold.observe = func(_ context.Context, result *Result) error {
			calls++

			if set.links == nil {
				t.Error("entered measured read before preparation")
			}

			result.sample(int64(calls))

			return nil
		}

		peer := Source{Name: "execution-jitter", Kind: Observation}

		peer.observe = func(_ context.Context, result *Result) error {
			result.sample(time.Now().UnixNano())

			return nil
		}

		sources := []Source{cold, peer}
		first := captureWindow(t.Context(), &registry, sources, 0, 0, time.Now)
		report := acquisitionOf(&first[0], 1, 1)

		if report.Status != "setup failed" || report.SetupErr != "timeout" || report.Scheduled != 0 || len(report.Reasons) != 0 || report.Latency != 0 {
			t.Fatal(report)
		}

		if calls != 0 || set.links != nil || len(first[0].Values) != 0 || first[0].Assurance != Rejected || first[1].Attempts != timingRounds {
			t.Fatal("setup failure was not isolated")
		}

		second := assessWindow(t.Context(), &registry, sources)
		report = acquisitionOf(&second[0], 1, 2)

		if report.SetupErr != "" || report.Accepted != timingRounds || calls != timingRounds || len(second[0].Values) != timingRounds {
			t.Fatal("failed to recover", report)
		}
	})
}

func TestCrossFamilyAssessment(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls byte

		hardware := Source{Name: "rdseed", Kind: Physical, Group: "cpu-rng", Origin: NativeSeed}

		hardware.Read = func(_ context.Context, batch *Batch) error {
			calls++
			*batch = sha512.Sum512([]byte{calls})

			return nil
		}

		var tick int64

		timing := Source{Name: "execution-jitter", Kind: Observation}

		timing.observe = func(_ context.Context, result *Result) error {
			tick++
			result.sample(tick)

			return nil
		}

		sensor := func(name string, interval time.Duration) Source {
			var next time.Time

			source := Source{Name: name, Kind: Observation, Group: "telemetry:private"}

			source.nextPoll = func() time.Time {
				return next
			}

			source.observe = func(_ context.Context, result *Result) error {
				if time.Now().Before(next) {
					t.Error("ignored sensor backoff")
				}

				next = time.Now().Add(interval)
				result.trace(next.UnixMilli(), nil)

				return ErrInactive
			}

			return source
		}

		missing := Source{Name: "missing", Kind: Observation}

		missing.nextPoll = func() time.Time {
			return time.Time{}
		}

		sources := []Source{sensor("temp1_input", time.Second), sensor("temp2_input", sharedBin), hardware, timing, missing}
		series := assess(t.Context(), sources)
		fast := &series[1]
		row := describe(fast, nil)

		for index := range series {
			if index != 1 {
				row.compare(fast, &series[index], series[index].Alias)
			}
		}

		if fast.Alias != "telemetry.temperature.002" || row.Comparable != 2 || row.Peers != 4 || row.IID != nil {
			t.Fatal(row)
		}

		families := []string{"hardware", "timing"}

		for _, family := range families {
			group := row.Coverage[family]
			if group == nil || group.Comparable != 1 || group.MaxOverlap != timingRounds || group.Bin != sharedBin {
				t.Fatal(family, group)
			}
		}

		sparse := row.Coverage["sensor"]
		if sparse.Comparable != 0 || sparse.MaxOverlap != 10 || sparse.Reasons["insufficient samples"] != 1 || sparse.Reasons["no observations"] != 1 {
			t.Fatal(sparse)
		}

		fixed := describe(&series[2], nil)
		accepted := fast.acceptedOnly()
		timer := series[3].acceptedOnly()
		row.Accepted.compare(&accepted, &timer, timer.Alias)

		if len(accepted.Values) != 0 || len(timer.Values) != timingRounds || len(series[2].acceptedOnly().Values) != fixed.Samples || row.Accepted.Strongest != nil {
			t.Fatal("incorrect accepted acquisition attribution", len(accepted.Values), len(timer.Values), row.Accepted)
		}

		if fixed.IID == nil || fixed.Samples != hardwareRounds*WindowBytes || series[2].Attempts != hardwareRounds {
			t.Fatal(fixed)
		}
	})
}

func TestSensorAssessment(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		captureWindow := func() []rawSeries {
			var sources []Source

			intervals := []time.Duration{250 * time.Millisecond, 250 * time.Millisecond, time.Hour, time.Millisecond}

			for index, interval := range intervals {
				var (
					next  time.Time
					count int64
				)

				source := Source{Name: string(rune('a' + index)), Kind: Observation}

				source.nextPoll = func() time.Time {
					return next
				}

				source.observe = func(_ context.Context, result *Result) error {
					if time.Now().Before(next) {
						t.Error("early poll")
					}

					next = time.Now().Add(interval)
					count++

					result.Method = "sensor change"
					result.trace(count, nil)

					if index == 0 || count == 1 {
						return ErrInactive
					}

					result.sample(count)

					return nil
				}

				sources = append(sources, source)
			}

			return assess(t.Context(), sources)
		}

		first := captureWindow()
		second := captureWindow()

		row := describe(&second[0], first[0].Values)
		row.compare(&second[0], &second[1], "peer")

		if row.Samples != 40 || row.Truncated || row.Strongest == nil || row.Strongest.Count != 40 || row.Restart.Correlation == nil || row.IID != nil {
			t.Fatal(row)
		}

		if len(second[3].Values) != sensorLimit || second[3].Truncated {
			t.Fatal("fast sensor escaped the capture limit")
		}

		if len(second[2].Values) != 1 || second[2].Attempts != 1 {
			t.Fatal("oversampled slow sensor")
		}
	})
}

func (tap *capture) statistics(trial *rawSeries) {
	trial.Parameters = tap.parameters
	trial.Attempts = tap.attempts
	trial.Deferred = tap.deferred
	trial.Rejected = tap.rejected
	trial.Reasons = tap.reasons
	trial.Details = tap.details
	trial.Latency = tap.latency
	trial.Setup = tap.setup
	trial.SetupErr = tap.setupErr
	trial.Baselines = int(tap.baselines.Load())
	trial.WorkloadBaselines = int(tap.workloadBaselines.Load())
	trial.Idle = int(tap.idle.Load())
	trial.ReadTime = time.Duration(tap.readTime.Load())
	trial.Unresolved = tap.unresolved.Load()
}

func (tap *capture) series(name string, result *Result) rawSeries {
	return tap.laneSeries(name, result, 0)
}

func (tap *capture) laneSeries(name string, result *Result, bit int) rawSeries {
	trial := rawSeries{Name: name, Method: tap.method, Planned: tap.planned, Truncated: tap.truncated.Load()}

	tap.statistics(&trial)

	trial.Group = result.Source.Group
	trial.Device = result.Source.pollKey

	if trial.Device == "" && strings.HasPrefix(trial.Group, "telemetry:") {
		trial.Device = trial.Group
	}

	trial.Base = result.Source.Name
	trial.Kind = result.Source.Kind
	trial.Assurance = result.Assurance()
	trial.Candidate = result.Source.PhysicalCandidate()
	trial.Exclusion = result.Source.ExclusionReason()

	switch {
	case result.Source.burst != nil:
		trial.Storage = result.Source.burst.storage
		trial.Backing = result.Source.burst.backing
		trial.Schedule = "activity"
		trial.Expected = assessmentRounds
	case result.Source.nextPoll != nil:
		trial.Schedule = "sensor"
		trial.Role = "device value"
	case trial.Kind == Observation:
		trial.Schedule = "timing"
		trial.Expected = timingRounds
		trial.Role = "duration"

		if strings.HasPrefix(name, "perf:") || name == "process-cycles" {
			trial.Role = "counter delta"
		}
	default:
		trial.Schedule = "hardware"
		trial.Role = "byte"
	}

	trial.Evidence = result.Source.EvidenceLabel()

	if tap.planned > 0 {
		trial.Expected = hardwareRounds
	}

	if result.Err != nil {
		trial.Failure = Rejection(result.Err)
	}

	if trial.Truncated {
		trial.Failure += " truncated capture"
	}

	trial.Values = make([]int64, tap.written.Load())
	trial.Accepted = make([]bool, len(trial.Values))
	trial.Times = make([]time.Duration, len(trial.Values))

	burst := result.Source.burst
	if burst != nil && burst.gauge && bit >= 0 && bit < len(burst.labels) {
		trial.Deltas = make([]int64, len(trial.Values))
	}

	for position := range trial.Values {
		item := tap.stream[position]
		tap.stream[position] = reading{}

		if item.accepted != nil {
			// A nonzero token commits the timing prefix even when every
			// counter was omitted. Only counter lanes have mask bits.
			committed := *item.accepted != 0
			trial.Accepted[position] = committed && (bit < 0 || *item.accepted&(1<<bit) != 0)

			if committed && !trial.Accepted[position] {
				trial.Omitted++
			}
		} else if position < len(tap.hardware) {
			trial.Accepted[position] = tap.hardware[position]
		}

		trial.Times[position] = item.elapsed
		trial.Values[position] = item.value

		if trial.Deltas != nil && trial.Accepted[position] {
			trial.Deltas[position] = item.delta
		}

		if item.interval > 0 {
			if trial.Intervals == nil {
				trial.Intervals = make([]time.Duration, len(trial.Values))
			}

			trial.Intervals[position] = item.interval
		}
	}

	return trial
}

func TestBoundedCapture(t *testing.T) {
	tap := capture{stream: captureBuffer(1)}
	tap.offer(time.Second, 42)
	tap.offer(2*time.Second, 43)

	first := tap.stream[0]
	if !tap.truncated.Load() || first.value != 42 || first.elapsed != time.Second {
		t.Fatal("lost the completed prefix")
	}
}

// Match only occupied bins. A whole hardware transaction has one read
// time; its bytes must not masquerade as 64 separate time points.
func alignedCorrelation(left, right *rawSeries, width time.Duration) (float64, int) {
	stats := matchedBins(left, right, width)

	return stats.correlation(), stats.count
}

func matchedBins(left, right *rawSeries, width time.Duration) pairedStats {
	var (
		stats pairedStats
		one   int
		two   int
	)

	for one < len(left.Times) && two < len(right.Times) {
		bin := left.Times[one] / width
		other := right.Times[two] / width

		if bin < other {
			one++

			continue
		}

		if other < bin {
			two++

			continue
		}

		first, nextLeft := binMean(left, one, width)
		second, nextRight := binMean(right, two, width)

		if !math.IsNaN(first) && !math.IsNaN(second) {
			stats.add(first, second)

			if first == second {
				stats.matches++
			}
		}

		one = nextLeft
		two = nextRight
	}

	return stats
}

func (series *rawSeries) activityCounter() bool {
	return series.Schedule == "activity" && series.Role == "counter delta"
}

func (series *rawSeries) validDelta(index int) bool {
	return index < len(series.Intervals) && index < len(series.Times) && index < len(series.Values) && series.Values[index] >= 0 && series.Intervals[index] > 0 && series.Intervals[index] <= series.Times[index]
}

func binMean(series *rawSeries, start int, width time.Duration) (float64, int) {
	bin := series.Times[start] / width
	end := start
	counter := series.activityCounter()

	var (
		total    float64
		duration time.Duration
	)

	for ; end < len(series.Times) && series.Times[end]/width == bin; end++ {
		if counter {
			if !series.validDelta(end) {
				continue
			}

			duration += series.Intervals[end]
		}

		total += float64(series.Values[end])
	}

	if counter {
		// Weight by observed time, assigning each interval only to its
		// completion bin. Divide before scaling to preserve constant rates.
		if duration <= 0 {
			return math.NaN(), end
		}

		return total / float64(duration) * float64(time.Second), end
	}

	return total / float64(end-start), end
}

func TestCounterBinWeighting(t *testing.T) {
	trial := rawSeries{
		Schedule:  "activity",
		Role:      "counter delta",
		Times:     []time.Duration{50 * time.Millisecond, 200 * time.Millisecond, sharedBin, 2 * sharedBin, 3 * sharedBin},
		Intervals: []time.Duration{50 * time.Millisecond, 150 * time.Millisecond, 0, -time.Second},
		Values:    []int64{0, 30, 42, 42, 42},
	}

	// 50 ms idle and 150 ms at 200/s yield 150/s over the observed time.
	rate, next := binMean(&trial, 0, sharedBin)
	if math.Abs(rate-150) > 1e-10 || math.IsNaN(rate) || next != 2 {
		t.Fatal("incorrect time-weighted rate", rate, next)
	}

	_, overlap := alignedCorrelation(&trial, &trial, sharedBin)
	if overlap != 1 {
		t.Fatal("invalid or missing intervals contributed coverage", overlap)
	}

	trial.Role = "device value"
	gauge, _ := binMean(&trial, 0, sharedBin)
	trial.Schedule = "timing"
	trial.Role = "counter delta"

	timing, _ := binMean(&trial, 0, sharedBin)
	if gauge != 15 || timing != 15 {
		t.Fatal("normalized a non-activity counter or gauge", timing, gauge)
	}
}

func TestCorrelationBounds(t *testing.T) {
	stats := pairedStats{count: 2, varianceLeft: 1, varianceRight: 1, covariance: math.Nextafter(1, 2)}
	if stats.correlation() != 1 {
		t.Fatal(stats.correlation())
	}

	stats.covariance *= -1

	if stats.correlation() != -1 {
		t.Fatal(stats.correlation())
	}

	stats.varianceLeft = 0

	if !math.IsNaN(stats.correlation()) {
		t.Fatal("constant series has a correlation")
	}
}

func TestAlignedCorrelation(t *testing.T) {
	left := rawSeries{Times: []time.Duration{1, 12, 12, 20, 32}, Values: []int64{100, 2, 4, 4, 5}}
	right := rawSeries{Times: []time.Duration{10, 22, 38, 40}, Values: []int64{6, 8, 10, -99}}

	score, overlap := alignedCorrelation(&left, &right, 10)
	if score != 1 || overlap != 3 {
		t.Fatalf("aligned r=%g n=%d", score, overlap)
	}

	right.Times = right.Times[3:]

	score, overlap = alignedCorrelation(&left, &right, 10)
	if !math.IsNaN(score) || overlap != 0 {
		t.Fatal("disjoint observations paired")
	}
}

func BenchmarkRawCPU(b *testing.B) {
	for _, source := range appendCPU(nil) {
		b.Run(source.Name, func(b *testing.B) {
			b.ReportAllocs()

			var (
				state    history
				rejected int
				samples  int
			)

			for b.Loop() {
				result := Result{Source: source}
				err := state.collect(b.Context(), &result)
				clear(result.Data)

				if err != nil {
					rejected++
				} else {
					samples += result.Samples
				}
			}

			b.ReportMetric(float64(samples)/b.Elapsed().Seconds(), "bytes/s")
			b.ReportMetric(100*float64(rejected)/float64(b.N), "reject-%")
		})
	}
}
