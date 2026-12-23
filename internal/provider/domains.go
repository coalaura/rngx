//go:build linux || windows || darwin

package provider

import (
	"context"
	"math"
	"runtime"
	"time"
)

type clockPoint struct {
	midpoint int64
	stamp    int64
	width    int64
}

var clockLanes = []string{"phase-ns", "drift-ns", "fluctuation-ns", "bracket-ns"}

// CPU accounting advances only while scheduled, potentially on several
// CPUs. This is a separate time domain, not an independent oscillator.
// Wall and monotonic APIs can be two conversions of exactly the same ticks.
func clockComparison(ctx context.Context, result *Result) error {
	defer beginWorkload()()

	name, read, cycles := processClock()
	result.Method = name + " vs " + timerName + " (possibly shared timebase)"

	origin := measurementNow()
	state := uint64(1)

	var points [cachedSamples + 2]clockPoint

	for index := range points {
		err := ctx.Err()
		if err != nil {
			return err
		}

		state = workload(state)
		runtime.Gosched()

		start := measurementNow().Sub(origin).Nanoseconds()
		stamp, err := read()
		end := measurementNow().Sub(origin).Nanoseconds()

		if err != nil {
			return err
		}

		points[index] = clockPoint{start + (end-start)/2, int64(stamp), end - start}
	}

	runtime.KeepAlive(state)

	return compareDomains(result, points[:], cycles, origin)
}

func compareDomains(result *Result, points []clockPoint, cycles bool, origin time.Time) error {
	return compareClocks(result, points, cycles, origin, nil)
}

func compareClocks(result *Result, points []clockPoint, cycles bool, origin time.Time, acquired []time.Time) error {
	if len(points) < threadSamples+2 || points[0].width < 0 {
		return errUnresolved
	}

	first := points[0]
	last := points[len(points)-1]

	if first.stamp < 0 || last.stamp <= first.stamp || last.midpoint <= first.midpoint {
		return errUnresolved
	}

	// Process cycles have no fixed conversion to ns. Compare against
	// their mean rate over this window, never the advertised CPU MHz.
	scale := 1.0

	if cycles {
		scale = float64(last.midpoint-first.midpoint) / float64(last.stamp-first.stamp)
	}

	// Remove the average frequency offset even for clocks in the same
	// units. Unequal polling intervals otherwise turn fixed skew into jitter.
	rate := float64(last.stamp-first.stamp)*scale/float64(last.midpoint-first.midpoint) - 1

	result.Data = make([]byte, 0, (len(points)-2)*32)

	var (
		prior    int64
		drift    int64
		resolved int
		masked   int
		distinct int
	)

	for index := 1; index < len(points); index++ {
		point := points[index]
		previous := points[index-1]

		if point.stamp < previous.stamp || point.midpoint < previous.midpoint || point.width < 0 {
			return ErrUnavailable
		}

		phase := int64(float64(point.stamp-first.stamp)*scale) - (point.midpoint - first.midpoint)
		change := phase - prior
		residual := change - int64(math.Round(rate*float64(point.midpoint-previous.midpoint)))
		uncertainty := (point.width+previous.width)/2 + 1

		if point.stamp > previous.stamp && point.midpoint > previous.midpoint {
			resolved++

			if residual > uncertainty || residual < -uncertainty {
				distinct++
			} else if residual > 1 || residual < -1 {
				masked++
			}
		}

		if index > 1 {
			if result.trace != nil {
				result.traceAt = origin.Add(time.Duration(point.midpoint))

				if acquired != nil {
					result.traceAt = acquired[index]
				}
			}

			result.sample(phase, change, residual-drift, point.width)
		}

		prior = phase
		drift = residual
	}

	_, cutoff := timingLimits(result.Samples)

	result.clockResolved = resolved
	result.clockDistinct = distinct
	result.clockMasked = masked

	if resolved < result.Samples*3/4 {
		return errUnresolved
	}

	if distinct < result.Samples/8 {
		// Attribute to the bracket only if it accounts for the shortfall.
		// Even a zero-width bracket retains the one-nanosecond floor.
		if distinct+masked >= result.Samples/8 {
			return errClockBracket
		}

		return errClockRate
	}

	if dominantDuration(result.Data[16:], 32, cutoff) {
		return errVariation
	}

	return nil
}
