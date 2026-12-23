//go:build linux || windows || darwin

package provider

import (
	"context"
	"math/bits"
	"time"
)

type crossStamp struct {
	before, hardware, after uint64
}

func captureNIC(ctx context.Context, result *Result, qpc, hz uint64, read func() (crossStamp, error)) error {
	if qpc == 0 || hz == 0 {
		return errUnresolved
	}

	result.Method = "NIC cross timestamp"

	var (
		points   [threadSamples + 2]clockPoint
		acquired [len(points)]time.Time
		first    crossStamp
		prior    crossStamp
	)

	// Include quantization of both counters in the bracket. Convert only
	// offsets within this acquisition, never absolute QPC or NIC uptimes.
	quantum := int64(999999999/qpc + 999999999/hz + 2)

	for index := range points {
		err := ctx.Err()
		if err != nil {
			return err
		}

		stamp, err := read()
		if err != nil {
			return err
		}

		acquired[index] = measurementNow()

		if index == 0 {
			first = stamp
		}

		if stamp.before == 0 || stamp.before < prior.after || stamp.after < stamp.before || stamp.hardware < prior.hardware || stamp.hardware == 0 {
			return ErrUnavailable
		}

		if stamp.after-first.before > qpc || stamp.hardware-first.hardware > hz {
			return errUnresolved
		}

		start := tickOffset(stamp.before-first.before, qpc)
		end := tickOffset(stamp.after-first.before, qpc)

		points[index] = clockPoint{
			midpoint: start + (end-start)/2,
			stamp:    tickOffset(stamp.hardware-first.hardware, hz),
			width:    end - start + quantum,
		}

		prior = stamp
	}

	return compareClocks(result, points[:], false, time.Time{}, acquired[:])
}

func tickOffset(ticks, hz uint64) int64 {
	high, low := bits.Mul64(ticks, 1e9)
	nanos, _ := bits.Div64(high, low, hz)

	return int64(nanos)
}
