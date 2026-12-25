package provider

import (
	"encoding/binary"
	"fmt"
)

// dwmapi.h packs DWM_TIMING_INFO at one byte on both Win64 targets.
// cDXRefresh is a UINT between the two 64-bit sequence/timestamp pairs.
const (
	dwmTimingSize = 292
	dwmVBlank     = 28
	dwmRefresh    = 36
	dwmCompose    = 48
	dwmFrame      = 56
)

var (
	errDWMLayout      = fmt.Errorf("%w: DWM timing layout", errMeasurement)
	errDWMClock       = fmt.Errorf("%w: QPC unavailable", errMeasurement)
	errDWMMissing     = fmt.Errorf("%w: missing vblank QPC", errMeasurement)
	errDWMFuture      = fmt.Errorf("%w: future vblank QPC", errMeasurement)
	errDWMStale       = fmt.Errorf("%w: stale vblank QPC", errMeasurement)
	errDWMComposition = fmt.Errorf("%w: missing, stale or future composition QPC", errMeasurement)
)

func dwmValues(data []byte, now, hz int64) (counters, error) {
	if len(data) != dwmTimingSize || binary.LittleEndian.Uint32(data) != dwmTimingSize {
		return counters{}, errDWMLayout
	}

	if now <= 0 || hz <= 0 {
		return counters{}, errDWMClock
	}

	// Both are absolute QPC ticks. Compare with the counter after the
	// call, never extrapolate from qpcRefreshPeriod or a future event.
	vblank := binary.LittleEndian.Uint64(data[dwmVBlank:])

	switch {
	case vblank == 0:
		return counters{}, errDWMMissing
	case vblank > uint64(now):
		return counters{}, errDWMFuture
	case uint64(now)-vblank > uint64(hz):
		return counters{}, errDWMStale
	}

	values := counters{binary.LittleEndian.Uint64(data[dwmRefresh:]), vblank}
	compose := binary.LittleEndian.Uint64(data[dwmCompose:])

	if compose != 0 && compose <= uint64(now) && uint64(now)-compose <= uint64(hz) {
		values[2] = binary.LittleEndian.Uint64(data[dwmFrame:])
		values[3] = compose
	}

	return values, nil
}
