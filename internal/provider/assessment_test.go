package provider

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Reporting floor only. Even larger samples are descriptive, not an
// estimate of independent entropy.
const assessmentFloor = 32

const assessmentRounds = 6

type rawSeries struct {
	Name      string
	Method    string
	Failure   string
	Planned   int // Zero means no predetermined fixed size.
	Truncated bool
	Attempts  int
	Rejected  int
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

	if result.Err != nil {
		tap.rejected++
	}

	for index := range tap.lanes {
		tap.lanes[index].record(result)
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
	case trial.Failure != "" || trial.Rejected != 0 || trial.Attempts != 1:
		return math.NaN(), "failed, rejected or repeated collection"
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

	for lag := 1; lag <= len(values)/2; lag++ {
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

// Only the harness is gating. Compare restarts by identity and sequence
// position; compare concurrent sources by monotonic acquisition time.
func TestRawCollectors(t *testing.T) {
	if testing.Short() {
		t.Skip("cold starts allocate fresh working sets")
	}

	if os.Getenv("rngx_RAW_CHILD") == "1" {
		err := json.NewEncoder(os.Stdout).Encode(rawTrial(t.Context()))
		if err != nil {
			t.Fatal(err)
		}

		return
	}

	t.Logf("machine=%q workload=%q target=%s/%s procs=%d; descriptive only, IID unverified", os.Getenv("RNGX_MACHINE"), os.Getenv("RNGX_WORKLOAD"), runtime.GOOS, runtime.GOARCH, runtime.GOMAXPROCS(0))

	previous := make(map[string][]int64)

	for restart := range 3 {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)

		child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRawCollectors$")
		child.Env = append(os.Environ(), "rngx_RAW_CHILD=1")

		output, err := child.Output()
		cancel()

		if err != nil {
			t.Fatal(err)
		}

		var series []rawSeries

		err = json.NewDecoder(bytes.NewReader(output)).Decode(&series)
		clear(output)

		if err != nil {
			t.Fatal(err)
		}

		current := make(map[string][]int64, len(series))

		for index := range series {
			trial := &series[index]

			values := trial.Values
			current[trial.Name] = values
			t.Logf("start=%d %s rejected=%d/%d", restart, trial.Name, trial.Rejected, trial.Attempts)

			if len(values) < 2 {
				t.Logf("start=%d %s %s n=%d IID estimate unavailable: insufficient samples %s", restart, trial.Name, trial.Method, len(values), trial.Failure)

				continue
			}

			var stats pairedStats

			for _, value := range values {
				stats.add(float64(value), 0)
			}

			period, peak := strongestPeriod(values)
			deviation := math.Sqrt(stats.varianceLeft / float64(len(values)-1))
			entropy := empiricalMinEntropy(values)
			adjusted, reason := trial.iidMarginalEstimate(entropy)
			confidence := "IID estimate unavailable: " + reason

			if reason == "" {
				confidence = fmt.Sprintf("iid-only-lower99=%.3f", adjusted)
			}

			auto := correlation(values, values[1:])

			t.Logf("start=%d %s %s n=%d sd=%.3g marginal-log2(1/pmax)=%.3f %s lag1=%.3f peak-match=%.3f@%d %s", restart, trial.Name, trial.Method, len(values), deviation, entropy, confidence, auto, peak, period, trial.Failure)

			prior := previous[trial.Name]
			if min(len(prior), len(values)) >= assessmentFloor {
				t.Logf("%s restart n=%d match=%.3f r=%.3f", trial.Name, min(len(values), len(prior)), agreement(values, prior), correlation(values, prior))
			}

			logOverlap(t, trial, series[:index])
		}

		for _, values := range previous {
			clear(values)
		}

		previous = current
	}

	for _, values := range previous {
		clear(values)
	}
}

// Retain partial trials, including unchanged telemetry and rejected data.
// A timed-out worker may outlive Collect: use bounded, private channels
// and only consume the completed prefix, without waiting for a close.
func rawTrial(ctx context.Context) []rawSeries {
	return assess(ctx, DiscoverContext(ctx))
}

func assess(ctx context.Context, sources []Source) []rawSeries {
	captures := make([]capture, len(sources))

	start := time.Now()
	sensors := false
	repeat := make([]int, 0, len(sources))

	for index, source := range sources {
		limit := jitterSamples

		if source.Kind != Observation {
			limit = WindowBytes
		}

		if source.nextPoll != nil {
			sensors = true
			limit = maxPolls
		}

		if source.burst != nil {
			repeat = append(repeat, index)
			limit *= assessmentRounds
		}

		tap := &captures[index]
		tap.stream = make(chan reading, limit)

		// A buffer limit is not a sampling plan. Only a single direct
		// hardware read sequence is known here to require exactly one window.
		if source.Kind != Observation && source.Read != nil && source.nextPoll == nil && source.burst == nil {
			tap.planned = WindowBytes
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
				err := source.Read(ctx, batch)
				if err == nil {
					elapsed := time.Since(start)

					for _, value := range batch {
						tap.offer(elapsed, int64(value))
					}
				}

				return err
			}
		}
	}

	if sensors {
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

	var registry Registry

	results := registry.Collect(ctx, sources)
	Clear(results)

	for index := range captures {
		captures[index].record(&results[index])
	}

	// Repeat only short polled series. Keep one monotonic origin, one
	// health registry and the same baselines across all rounds.
	if len(repeat) != 0 {
		polls := make([]Source, 0, len(repeat)+1)

		for _, index := range repeat {
			polls = append(polls, sources[index])
		}

		polls = append(polls, sources[len(sources)-1])

		for range assessmentRounds - 1 {
			if ctx.Err() != nil {
				break
			}

			round := registry.Collect(ctx, polls)
			Clear(round)

			for position, index := range repeat {
				captures[index].record(&round[position])
				results[index] = round[position]
			}
		}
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

func (tap *capture) offerBurst(elapsed time.Duration, total int64, record []byte) {
	tap.offer(elapsed, total)

	for lane := range min(len(tap.lanes), len(record)/8) {
		tap.lanes[lane].offer(elapsed, int64(binary.LittleEndian.Uint64(record[lane*8:])))
	}
}

func (tap *capture) series(name string, result *Result) rawSeries {
	trial := rawSeries{Name: name, Method: result.Method, Attempts: tap.attempts, Rejected: tap.rejected, Planned: tap.planned, Truncated: tap.truncated.Load()}

	if result.Err != nil {
		trial.Failure = result.Err.Error()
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

func logOverlap(t *testing.T, trial *rawSeries, peers []rawSeries) {
	best := math.NaN()

	var (
		name     string
		width    time.Duration
		count    int
		compared int
	)

	for index := range peers {
		peer := &peers[index]
		bin := 10 * time.Microsecond

		if strings.HasPrefix(trial.Method, "sensor") || strings.HasPrefix(peer.Method, "sensor") {
			bin = time.Millisecond
		}

		score, overlap := alignedCorrelation(trial, peer, bin)
		if overlap < assessmentFloor || math.IsNaN(score) {
			continue
		}

		compared++

		if math.IsNaN(best) || math.Abs(score) > math.Abs(best) {
			best = score
			count = overlap
			name = peer.Name
			width = bin
		}
	}

	if compared > 0 {
		t.Logf("%s aligned peers=%d strongest=%s r=%.3f shared bins=%d width=%s", trial.Name, compared, name, best, count, width)
	} else if len(peers) > 0 {
		t.Logf("%s insufficient overlap or variation (need >=%d shared bins)", trial.Name, assessmentFloor)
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
