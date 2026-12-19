package provider

import (
	"context"
	"encoding/binary"
	"errors"
	"math"
	"strings"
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
	hardwareRounds   = 4
	hardwareBin      = 2 * time.Millisecond
)

type rawSeries struct {
	Name      string
	Base      string
	Kind      Kind
	Assurance Assurance
	Candidate bool
	Exclusion string
	Method    string
	Failure   string
	Planned   int // Zero means no predetermined fixed size.
	Truncated bool
	Attempts  int
	Rejected  int
	Reasons   map[string]int
	Latency   time.Duration
	ReadTime  time.Duration
	Expected  int
	Group     string
	Evidence  string
	Times     []time.Duration
	Values    []int64
}

type reading struct {
	elapsed time.Duration
	value   int64
}

type capture struct {
	planned   int
	attempts  int
	rejected  int
	reasons   map[string]int
	latency   time.Duration
	readTime  atomic.Int64
	stream    chan reading
	lanes     []capture
	truncated atomic.Bool
}

type pairedStats struct {
	count         int
	meanLeft      float64
	meanRight     float64
	varianceLeft  float64
	varianceRight float64
	covariance    float64
}

func (tap *capture) record(result *Result) {
	tap.attempts++
	tap.latency += result.Duration

	if result.Err != nil {
		tap.rejected++

		if tap.reasons == nil {
			tap.reasons = make(map[string]int)
		}

		tap.reasons[rejection(result.Err)]++
	}

	for index := range tap.lanes {
		tap.lanes[index].record(result)
	}
}

func rejection(err error) string {
	switch {
	case errors.Is(err, ErrInactive):
		return "inactive"
	case errors.Is(err, ErrUnavailable):
		return "unavailable"
	case errors.Is(err, ErrQuarantined):
		return "quarantined"
	case errors.Is(err, errTimer):
		return "timer"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return "timeout/canceled"
	default:
		return "read/check failure"
	}
}

func (tap *capture) offer(elapsed time.Duration, value int64) {
	select {
	case tap.stream <- reading{elapsed, value}:
	default:
		tap.truncated.Store(true)
	}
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
	return stats.covariance / math.Sqrt(stats.varianceLeft*stats.varianceRight)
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
	case trial.Failure != "" || trial.Rejected != 0 || trial.Attempts != max(1, trial.Expected):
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
// A timed-out worker may outlive Collect: use bounded, private channels
// and only consume the completed prefix, without waiting for a close.
func assess(ctx context.Context, sources []Source) []rawSeries {
	var registry Registry

	return assessWindow(ctx, &registry, sources)
}

func assessWindow(ctx context.Context, registry *Registry, original []Source) []rawSeries {
	sources := append([]Source(nil), original...)
	captures := make([]capture, len(sources))

	var sensors []int

	start := time.Now()
	repeat := make([]int, 0, len(sources))
	hardware := make([]int, 0, len(sources))

	for index, source := range sources {
		limit := jitterSamples

		if source.Kind != Observation {
			limit = hardwareRounds * WindowBytes
		}

		if source.burst != nil {
			repeat = append(repeat, index)
			limit = maxPolls * assessmentRounds
		} else if source.nextPoll != nil {
			sensors = append(sensors, index)
			limit = sensorLimit
		}

		tap := &captures[index]
		tap.stream = make(chan reading, limit)

		// Adaptive observation buffers are limits, never sampling plans.
		if source.Kind != Observation && source.Read != nil && source.nextPoll == nil && source.burst == nil {
			tap.planned = hardwareRounds * WindowBytes
			hardware = append(hardware, index)
		}

		if len(source.lanes) > 0 {
			tap.lanes = make([]capture, len(source.lanes))

			for lane := range tap.lanes {
				tap.lanes[lane].stream = make(chan reading, limit)
			}
		}

		if source.Kind == Observation {
			sources[index].observe = func(ctx context.Context, result *Result) error {
				result.trace = func(first int64, rest []byte) {
					elapsed := time.Since(start)

					if !result.traceAt.IsZero() {
						elapsed = result.traceAt.Sub(start)
					}

					if source.burst != nil {
						tap.offerBurst(elapsed, first, rest)

						return
					}

					if len(tap.lanes) > 0 {
						tap.lanes[0].offer(elapsed, first)

						for lane := range tap.lanes[1:] {
							tap.lanes[lane+1].offer(elapsed, int64(binary.LittleEndian.Uint64(rest[lane*8:])))
						}

						return
					}

					tap.offer(elapsed, nativeObservation(result.Method, first, rest))
				}

				return source.observe(ctx, result)
			}
		} else if source.Read != nil {
			sources[index].Read = func(ctx context.Context, batch *Batch) error {
				// Aim for the same occupied bins, but always use actual
				// completion times. Never invent points for missed slots.
				next := start.Add(time.Since(start).Truncate(hardwareBin) + hardwareBin)

				select {
				case <-time.After(time.Until(next)):
				case <-ctx.Done():
					return ctx.Err()
				}

				before := time.Now()
				err := source.Read(ctx, batch)
				completed := time.Now()
				tap.readTime.Add(int64(completed.Sub(before)))

				if err == nil {
					elapsed := completed.Sub(start)

					for _, value := range batch {
						tap.offer(elapsed, int64(value))
					}
				}

				return err
			}
		}
	}

	if len(repeat) > 0 {
		// Keep the ordinary polling scheduler awake for a bounded trial.
		wait := func(ctx context.Context, _ *Result) error {
			select {
			case <-time.After(100 * time.Millisecond):
			case <-ctx.Done():
			}

			return ErrInactive
		}

		sources = append(sources, Source{Name: "test-wait", Kind: Observation, observe: wait})
	}

	results := registry.Collect(ctx, sources)
	Clear(results)

	for index := range captures {
		captures[index].record(&results[index])
	}

	indices := make([]int, 0, len(repeat)+len(hardware))
	polls := make([]Source, 0, cap(indices)+1)

	for iteration := 1; iteration < max(assessmentRounds, hardwareRounds) && ctx.Err() == nil; iteration++ {
		indices = indices[:0]
		polls = polls[:0]

		if iteration < hardwareRounds {
			indices = append(indices, hardware...)
		}

		if iteration < assessmentRounds {
			indices = append(indices, repeat...)
		}

		if len(indices) == 0 {
			break
		}

		for _, index := range indices {
			polls = append(polls, sources[index])
		}

		if iteration < assessmentRounds && len(repeat) > 0 {
			polls = append(polls, sources[len(sources)-1])
		}

		round := registry.Collect(ctx, polls)
		Clear(round)

		for position, index := range indices {
			captures[index].record(&round[position])
			results[index] = round[position]
		}
	}

	if len(sensors) > 0 {
		extendSensors(ctx, registry, sensors, results, captures)
	}

	series := make([]rawSeries, 0, len(captures))

	for index := range captures {
		tap := &captures[index]
		result := &results[index]
		name := result.Source.Name

		if len(tap.lanes) == 0 {
			series = append(series, tap.series(name, result))

			continue
		}

		if result.Source.burst != nil {
			series = append(series, tap.series(name+"/poll-total", result))
		}

		for lane, label := range result.Source.lanes {
			series = append(series, tap.lanes[lane].series(name+"/"+label, result))
		}
	}

	return series
}

// Continue both changed and inactive probes. Only consult mutable device
// state after a completed poll; a timed-out worker can still own the probe.
func extendSensors(parent context.Context, registry *Registry, sensors []int, results []Result, captures []capture) {
	ctx, cancel := context.WithTimeout(parent, sensorBudget)
	defer cancel()

	deadline, _ := ctx.Deadline()

	indices := make([]int, 0, len(sensors))
	polls := make([]Source, 0, len(sensors))

	for ctx.Err() == nil {
		indices = indices[:0]
		polls = polls[:0]

		now := time.Now()
		wake := deadline

		for _, index := range sensors {
			result := &results[index]
			tap := &captures[index]

			if result.Err != nil && !errors.Is(result.Err, ErrInactive) || tap.attempts >= sensorLimit || len(tap.stream) >= sensorLimit {
				continue
			}

			next := result.Source.nextPoll()
			if next.IsZero() || !next.Before(wake) {
				continue
			}

			if next.After(now) {
				wake = next

				continue
			}

			// One poll per call, even if a different device blocks.
			source := result.Source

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
			round[position].Source = results[index].Source
			results[index] = round[position]
			captures[index].record(&results[index])
		}
	}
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

func (tap *capture) offerBurst(elapsed time.Duration, total int64, record []byte) {
	tap.offer(elapsed, total)

	for lane := range min(len(tap.lanes), len(record)/8) {
		tap.lanes[lane].offer(elapsed, int64(binary.LittleEndian.Uint64(record[lane*8:])))
	}
}

func (tap *capture) series(name string, result *Result) rawSeries {
	trial := rawSeries{Name: name, Method: result.Method, Attempts: tap.attempts, Rejected: tap.rejected, Planned: tap.planned, Truncated: tap.truncated.Load()}
	trial.Reasons = tap.reasons
	trial.Latency = tap.latency
	trial.ReadTime = time.Duration(tap.readTime.Load())
	trial.Group = result.Source.Group
	trial.Base = result.Source.Name
	trial.Kind = result.Source.Kind
	trial.Assurance = result.Assurance()
	trial.Candidate = result.Source.PhysicalCandidate()
	trial.Exclusion = result.Source.ExclusionReason()

	switch result.Source.Evidence {
	case "unknown", "ambiguous", "ineligible", "E183:related/r32-only", "E293:related/restricted":
		trial.Evidence = result.Source.Evidence
	}

	if tap.planned > 0 {
		trial.Expected = hardwareRounds
	}

	if result.Err != nil {
		trial.Failure = rejection(result.Err)
	}

	if trial.Truncated {
		trial.Failure += " truncated capture"
	}

	trial.Values = make([]int64, len(tap.stream))
	trial.Times = make([]time.Duration, len(trial.Values))

	for position := range trial.Values {
		item := <-tap.stream

		trial.Times[position] = item.elapsed
		trial.Values[position] = item.value
	}

	return trial
}

func TestBoundedCapture(t *testing.T) {
	tap := capture{stream: make(chan reading, 1)}
	tap.offer(time.Second, 42)
	tap.offer(2*time.Second, 43)

	first := <-tap.stream
	if !tap.truncated.Load() || first.value != 42 || first.elapsed != time.Second {
		t.Fatal("lost the completed prefix")
	}
}

func nativeObservation(method string, first int64, rest []byte) int64 {
	if len(rest) == 0 {
		return first // timing delta or parsed sensor reading
	}

	second := int64(binary.LittleEndian.Uint64(rest))

	if !strings.HasPrefix(method, "PTP ") {
		return second // relative phase
	}

	// Device offset relative to the paired system time or bracket midpoint.
	if method != "PTP precise" {
		after := int64(binary.LittleEndian.Uint64(rest[8:]))
		second += (after - second) / 2
	}

	return first - second
}

func TestNativeObservation(t *testing.T) {
	rest := binary.LittleEndian.AppendUint64(nil, 100)
	rest = binary.LittleEndian.AppendUint64(rest, 110)
	rest = binary.LittleEndian.AppendUint64(rest, 999)

	if nativeObservation("sensor", -7, nil) != -7 || nativeObservation("phase", 109, rest) != 100 {
		t.Fatal("wrong native symbol")
	}

	if nativeObservation("PTP precise", 109, rest) != 9 || nativeObservation("PTP extended", 109, rest) != 4 || nativeObservation("PTP bracketed", 109, rest) != 4 {
		t.Fatal("wrong clock reference")
	}
}

// Match only occupied bins. A whole hardware transaction has one read
// time; its bytes must not masquerade as 64 separate time points.
func alignedCorrelation(left, right *rawSeries, width time.Duration) (float64, int) {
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

		stats.add(first, second)

		one = nextLeft
		two = nextRight
	}

	return stats.correlation(), stats.count
}

func binMean(series *rawSeries, start int, width time.Duration) (float64, int) {
	bin := series.Times[start] / width
	end := start

	var total float64

	for end < len(series.Times) && series.Times[end]/width == bin {
		total += float64(series.Values[end])
		end++
	}

	return total / float64(end-start), end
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
