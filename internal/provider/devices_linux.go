package provider

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

var sensorPatterns = []string{
	"/sys/class/hwmon/hwmon*/temp*_input",
	"/sys/class/hwmon/hwmon*/power*_input",
	"/sys/class/hwmon/hwmon*/power*_average",
	"/sys/class/hwmon/hwmon*/energy*_input",
	"/sys/class/thermal/thermal_zone*/temp",
	"/sys/class/power_supply/*/power_now",
	"/sys/class/power_supply/*/current_now",
	"/sys/class/powercap/*/energy_uj",
}

func appendDevices(sources []Source) []Source {
	sources = append(sources, hardwareSource(currentDriver()))

	managed, _ := filepath.Glob("/dev/tpmrm[0-9]*")
	devices, _ := filepath.Glob("/dev/tpm[0-9]*")

	for _, device := range devices {
		index := strings.TrimPrefix(device, "/dev/tpm")

		_, err := os.Stat("/dev/tpmrm" + index)
		if os.IsNotExist(err) {
			managed = append(managed, device)
		}
	}

	for _, device := range managed {
		sources = append(sources, Source{Name: device, Group: "tpm", Kind: Generated, Read: tpmRandom(device)})
	}

	clocks, _ := filepath.Glob("/dev/ptp[0-9]*")

	for _, path := range clocks {
		sources = append(sources, Source{Name: path, Group: "clock", Kind: Observation, Read: hardwareClock(path)})
	}

	for _, pattern := range sensorPatterns {
		paths, _ := filepath.Glob(pattern)

		for _, path := range paths {
			sources = append(sources, Source{Name: path, Group: "telemetry", Kind: Observation, Read: telemetry(path)})
		}
	}

	return sources
}

func currentDriver() string {
	data, err := os.ReadFile("/sys/class/misc/hw_random/rng_current")
	if err != nil {
		return ""
	}

	return strings.TrimSpace(string(data))
}

// The kernel can expose another generator through /dev/hwrng. Treat missing
// driver information and known proxies conservatively. A driver name alone
// cannot attest the physical origin of its output.
func hardwareSource(driver string) Source {
	source := Source{Name: "hwrng", Group: "kernel-hwrng", Kind: Generated, Read: hardwareRandom}

	if driver == "" || driver == "none" {
		return source
	}

	source.Name += ":" + driver
	name := strings.ToLower(driver)

	switch {
	case strings.Contains(name, "tpm"):
		source.Group = "tpm"
	case strings.Contains(name, "virtio"), strings.Contains(name, "hyperv"), strings.Contains(name, "vmware"):
		source.Group = "virtual-rng"
	case strings.Contains(name, "rdrand"), strings.Contains(name, "cpu-rng"):
		source.Group = "cpu-rng"
	default:
		source.Kind = Physical

		source.Read = func(ctx context.Context, batch *Batch) error {
			err := hardwareRandom(ctx, batch)
			if err != nil {
				return err
			}

			if currentDriver() != driver {
				return errors.New("hwrng driver changed")
			}

			return nil
		}
	}

	return source
}

func hardwareRandom(ctx context.Context, batch *Batch) error {
	device, err := os.OpenFile("/dev/hwrng", os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}

	defer device.Close()

	info, err := device.Stat()
	if err != nil {
		return err
	}

	if info.Mode()&os.ModeCharDevice == 0 {
		return errors.New("hwrng is not a character device")
	}

	deadline, valid := ctx.Deadline()
	if valid {
		_ = device.SetReadDeadline(deadline)
	}

	_, err = io.ReadFull(device, batch[:])

	return err
}

func tpmRandom(path string) func(context.Context, *Batch) error {
	return func(ctx context.Context, batch *Batch) error {
		device, err := os.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			return err
		}

		defer device.Close()

		return getRandom(ctx, device, batch)
	}
}

func referenceClock() (int64, error) {
	return clockTime(unix.CLOCK_MONOTONIC_RAW)
}

func hardwareClock(path string) func(context.Context, *Batch) error {
	return func(ctx context.Context, batch *Batch) error {
		device, err := os.Open(path)
		if err != nil {
			return err
		}

		defer device.Close()

		// Linux FD_TO_CLOCKID for dynamic POSIX clocks.
		clockID := (^int32(device.Fd()) << 3) | 3

		return compareClocks(ctx, batch, func() (int64, error) {
			return clockTime(clockID)
		})
	}
}

func clockTime(clockID int32) (int64, error) {
	var stamp unix.Timespec

	err := unix.ClockGettime(clockID, &stamp)
	if err != nil {
		return 0, err
	}

	return stamp.Nano(), nil
}

func telemetry(path string) func(context.Context, *Batch) error {
	return func(ctx context.Context, batch *Batch) error {
		file, err := os.Open(path)
		if err != nil {
			return err
		}

		defer file.Close()

		var buffer [64]byte

		ticker := time.NewTicker(20 * time.Millisecond)
		defer ticker.Stop()

		for index := range len(batch) / 8 {
			if index > 0 {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-ticker.C:
				}
			}

			count, err := file.ReadAt(buffer[:], 0)
			if err != nil && !errors.Is(err, io.EOF) {
				return err
			}

			value, err := strconv.ParseInt(strings.TrimSpace(string(buffer[:count])), 10, 64)
			if err != nil {
				return fmt.Errorf("invalid sensor value from %s", path)
			}

			batch.put(index, value)
		}

		return nil
	}
}
