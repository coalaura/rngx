package provider

import (
	"context"
	"errors"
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

func (scan *discovery) appendNICClock(sources []Source, key string, luid uint64) []Source {
	// Earlier versions used a different, system-reserved ABI.
	if windows.RtlGetVersion().BuildNumber < 20348 || frequency <= 0 || supportedTimestamps.Find() != nil || crossTimestamp.Find() != nil {
		scan.failed("nic-clock:", "clock", errAPI)

		return sources
	}

	hz, err := nicFrequency(luid)
	if err != nil {
		scan.failed("nic-clock:", "clock", err)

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

			current, err := nicFrequency(luid)
			if err != nil {
				return err
			}

			if current != hz {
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

func nicFrequency(luid uint64) (uint64, error) {
	var caps timestampCapabilities

	status, _, _ := syscall.SyscallN(supportedTimestamps.Addr(), uintptr(unsafe.Pointer(&luid)), uintptr(unsafe.Pointer(&caps)))
	if status != 0 {
		return 0, syscall.Errno(status)
	}

	if caps.cross != 1 || caps.hz == 0 {
		return 0, errors.ErrUnsupported
	}

	return caps.hz, nil
}
