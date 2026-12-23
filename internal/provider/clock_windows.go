package provider

import (
	"context"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

type timestampCapabilities struct {
	hz       uint64
	cross    byte
	hardware [11]byte
	software [3]byte
}

var (
	ipHelper            = windows.NewLazySystemDLL("iphlpapi.dll")
	supportedTimestamps = ipHelper.NewProc("GetInterfaceSupportedTimestampCapabilities")
	crossTimestamp      = ipHelper.NewProc("CaptureInterfaceHardwareCrossTimestamp")
)

func appendNICClock(sources []Source, key string, luid uint64) []Source {
	// Earlier versions used a different, system-reserved ABI.
	if windows.RtlGetVersion().BuildNumber < 20348 || frequency <= 0 || supportedTimestamps.Find() != nil || crossTimestamp.Find() != nil {
		return sources
	}

	hz := nicFrequency(luid)
	if hz == 0 {
		return sources
	}

	source := Source{
		Name:    "nic-clock:" + key,
		Group:   "clock",
		Kind:    Observation,
		pollKey: key,
		lanes:   clockLanes,
		observe: func(ctx context.Context, result *Result) error {
			err := ctx.Err()
			if err != nil {
				return err
			}

			if nicFrequency(luid) != hz {
				return ErrUnavailable
			}

			return captureNIC(ctx, result, uint64(frequency), hz, func() (crossStamp, error) {
				var stamp crossStamp

				before := performanceValue(queryCounter)
				status, _, _ := syscall.SyscallN(crossTimestamp.Addr(), uintptr(unsafe.Pointer(&luid)), uintptr(unsafe.Pointer(&stamp)))
				after := performanceValue(queryCounter)

				if status != 0 || before <= 0 || after < before || stamp.before < uint64(before) || stamp.after > uint64(after) {
					return crossStamp{}, ErrUnavailable
				}

				return stamp, nil
			})
		},
	}

	return append(sources, source)
}

func nicFrequency(luid uint64) uint64 {
	var caps timestampCapabilities

	status, _, _ := syscall.SyscallN(supportedTimestamps.Addr(), uintptr(unsafe.Pointer(&luid)), uintptr(unsafe.Pointer(&caps)))
	if status != 0 || caps.cross != 1 {
		return 0
	}

	return caps.hz
}
