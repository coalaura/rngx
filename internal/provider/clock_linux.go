package provider

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

func referenceClock() (int64, error) {
	return clockTime(unix.CLOCK_MONOTONIC_RAW)
}

func clockTime(clockID int32) (int64, error) {
	var stamp unix.Timespec

	err := unix.ClockGettime(clockID, &stamp)

	return stamp.Nano(), err
}

func hardwareClock(path string) func(context.Context, *Result) error {
	return func(ctx context.Context, result *Result) error {
		device, err := openDevice(path, "/sys/class/ptp/"+filepath.Base(path), os.O_RDONLY)
		if err != nil {
			return err
		}

		defer device.Close()

		fd := int(device.Fd())

		result.Method = "PTP precise"
		result.Data = make([]byte, 0, 16*32)

		for range 16 {
			err = ctx.Err()
			if err != nil {
				return err
			}

			started := time.Now()

			if result.Method == "PTP precise" {
				stamp, err := unix.IoctlPtpSysOffsetPrecise(fd)
				if err == nil {
					if !validStamp(stamp.Device) || !validStamp(stamp.Realtime) || !validStamp(stamp.Monoraw) {
						return errors.New("invalid precise timestamp")
					}

					result.sample(nanos(stamp.Device), nanos(stamp.Realtime), nanos(stamp.Monoraw), time.Since(started).Nanoseconds())

					continue
				}

				if result.Samples > 0 {
					return err
				}

				result.Method = "PTP extended"
				started = time.Now()
			}

			if result.Method == "PTP extended" {
				extended, err := unix.IoctlPtpSysOffsetExtended(fd, 1)
				if err == nil {
					row := extended.Ts[0]
					if extended.Samples != 1 || !validStamp(row[0]) || !validStamp(row[1]) || !validStamp(row[2]) || nanos(row[2]) < nanos(row[0]) {
						return errors.New("invalid extended timestamp")
					}

					result.sample(nanos(row[1]), nanos(row[0]), nanos(row[2]), time.Since(started).Nanoseconds())

					continue
				}

				if result.Samples > 0 {
					return err
				}

				result.Method = "PTP bracketed"
			}

			before, err := referenceClock()
			if err != nil {
				return err
			}

			stamp, err := clockTime((^int32(fd) << 3) | 3)
			if err != nil {
				return err
			}

			after, err := referenceClock()
			if err != nil {
				return err
			}

			result.sample(stamp, before, after, after-before)
		}

		for offset := 32; offset < len(result.Data); offset += 32 {
			if !bytes.Equal(result.Data[:8], result.Data[offset:offset+8]) {
				return nil
			}
		}

		return ErrInactive
	}
}

func validStamp(stamp unix.PtpClockTime) bool {
	return stamp.Sec >= 0 && stamp.Sec < 9223372036 && stamp.Nsec < 1e9
}

func nanos(stamp unix.PtpClockTime) int64 {
	return stamp.Sec*1e9 + int64(stamp.Nsec)
}
