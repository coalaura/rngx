package provider

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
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
	var (
		noPrecise  atomic.Bool
		noExtended atomic.Bool
	)

	return func(ctx context.Context, result *Result) error {
		device, err := openDevice(path, "/sys/class/ptp/"+filepath.Base(path), os.O_RDONLY)
		if err != nil {
			return err
		}

		defer device.Close()

		fd := int(device.Fd())

		var (
			points   [threadSamples + 2]clockPoint
			acquired [len(points)]time.Time
		)

		result.Method = "PTP precise"

		if noPrecise.Load() {
			result.Method = "PTP extended"
		}

		for index := range points {
			err = ctx.Err()
			if err != nil {
				return err
			}

			if result.Method == "PTP precise" {
				stamp, err := unix.IoctlPtpSysOffsetPrecise(fd)
				if err == nil {
					if !validStamp(stamp.Device) || !validStamp(stamp.Realtime) || !validStamp(stamp.Monoraw) {
						return errors.New("invalid precise timestamp")
					}

					acquired[index] = time.Now()
					points[index] = clockPoint{midpoint: nanos(stamp.Monoraw), stamp: nanos(stamp.Device)}

					continue
				}

				if index > 0 {
					return err
				}

				if unsupported(err) {
					noPrecise.Store(true)
				}

				result.Method = "PTP extended"
			}

			if result.Method == "PTP extended" && noExtended.Load() {
				result.Method = "PTP bracketed"
			}

			if result.Method == "PTP extended" {
				extended, err := unix.IoctlPtpSysOffsetExtended(fd, 1)
				if err == nil {
					row := extended.Ts[0]
					if extended.Samples != 1 || !validStamp(row[0]) || !validStamp(row[1]) || !validStamp(row[2]) || nanos(row[2]) < nanos(row[0]) {
						return errors.New("invalid extended timestamp")
					}

					acquired[index] = time.Now()
					before := nanos(row[0])
					width := nanos(row[2]) - before
					points[index] = clockPoint{before + width/2, nanos(row[1]), width}

					continue
				}

				if index > 0 {
					return err
				}

				if unsupported(err) {
					noExtended.Store(true)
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

			acquired[index] = time.Now()
			points[index] = clockPoint{before + (after-before)/2, stamp, after - before}
		}

		return compareClocks(result, points[:], false, time.Time{}, acquired[:])
	}
}

func validStamp(stamp unix.PtpClockTime) bool {
	return stamp.Sec >= 0 && stamp.Sec < 9223372036 && stamp.Nsec < 1e9
}

func nanos(stamp unix.PtpClockTime) int64 {
	return stamp.Sec*1e9 + int64(stamp.Nsec)
}
