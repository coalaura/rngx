package provider

import (
	"encoding/binary"
	"math"
	"sync"
	"testing"
)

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

// Pearson correlation of the common prefix. Constant series give NaN.
func correlation(left, right []int64) float64 {
	var (
		meanLeft      float64
		meanRight     float64
		varianceLeft  float64
		varianceRight float64
		covariance    float64
	)

	for index := range min(len(left), len(right)) {
		first := float64(left[index])
		second := float64(right[index])

		deltaLeft := first - meanLeft
		deltaRight := second - meanRight

		meanLeft += deltaLeft / float64(index+1)
		meanRight += deltaRight / float64(index+1)

		varianceLeft += deltaLeft * (first - meanLeft)
		varianceRight += deltaRight * (second - meanRight)

		covariance += deltaLeft * (second - meanRight)
	}

	return covariance / math.Sqrt(varianceLeft*varianceRight)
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

// Use native symbols, not serialized padding, timestamps or hashes.
func rawSymbols(result *Result) []int64 {
	values := make([]int64, result.Samples)

	for index := range values {
		switch {
		case result.Source.Kind != Observation:
			values[index] = int64(result.Data[index])
		case result.Source.Name == "clock-comparison":
			values[index] = int64(binary.LittleEndian.Uint64(result.Data[index*32+8:]))
		default:
			values[index] = int64(binary.LittleEndian.Uint64(result.Data[index*8:]))
		}
	}

	return values
}

// Recreate collectors and their state on each start. Compare simultaneous
// runs by sample index, not wall time. These diagnostics are deliberately
// non-gating; include partial series from rejected trials as well.
func TestRawCollectors(t *testing.T) {
	if testing.Short() {
		t.Skip("cold starts allocate fresh working sets")
	}

	var previous [][]int64

	for restart := range 3 {
		sources := appendTiming(appendCPU(nil))
		results := make([]Result, len(sources))
		series := make([][]int64, len(sources))
		start := make(chan struct{})

		var group sync.WaitGroup

		for index, source := range sources {
			group.Go(func() {
				var state history

				result := &results[index]
				result.Source = source
				<-start
				result.Err = state.collect(t.Context(), result)
			})
		}

		close(start)
		group.Wait()

		for index := range results {
			result := &results[index]
			values := rawSymbols(result)
			series[index] = values
			clear(result.Data)

			if len(values) < 2 {
				t.Logf("%s: %v", result.Source.Name, result.Err)

				continue
			}

			period, peak := strongestPeriod(values)
			auto := correlation(values, values[1:])

			t.Logf("start=%d %s n=%d Hmcv=%.3f lag1=%.3f peak-match=%.3f@%d err=%v", restart, result.Source.Name, len(values), empiricalMinEntropy(values), auto, peak, period, result.Err)

			if previous != nil {
				t.Logf("%s restart match=%.3f r=%.3f", result.Source.Name, agreement(values, previous[index]), correlation(values, previous[index]))
			}

			for other, peer := range series[:index] {
				if len(peer) > 1 {
					t.Logf("%s/%s r=%.3f", sources[other].Name, result.Source.Name, correlation(peer, values))
				}
			}
		}

		for _, values := range previous {
			clear(values)
		}

		previous = series
	}

	for _, values := range previous {
		clear(values)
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
