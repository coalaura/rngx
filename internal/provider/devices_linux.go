package provider

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

func appendDevices(sources []Source) []Source {
	driver := currentDriver()
	if driver != "" && driver != "none" {
		sources = append(sources, hardwareSource(driver))
	}

	for index := range 4 {
		suffix := strconv.Itoa(index)
		path := "/dev/tpmrm" + suffix

		_, err := os.Stat(path)
		if os.IsNotExist(err) {
			path = "/dev/tpm" + suffix
			_, err = os.Stat(path)
		}

		if err == nil {
			sources = append(sources, Source{Name: path, Group: "tpm", Kind: Generated, Exclusion: "TPM GetRandom is generated output", Read: tpmRandom(path)})
		}

		path = "/dev/ptp" + suffix

		_, err = os.Stat(path)
		if err == nil {
			sources = append(sources, Source{Name: path, Group: "clock", Kind: Observation, lanes: clockLanes, observe: hardwareClock(path)})
		}
	}

	return appendSensors(appendGraphics(appendActivity(sources)))
}

func attribute(path string) string {
	value, _ := readAttribute(path)

	return value
}

func readAttribute(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}

	defer file.Close()

	var buffer [128]byte

	count, err := file.Read(buffer[:])
	if err != nil {
		return "", err
	}

	if count == len(buffer) {
		return "", errors.New("oversized attribute")
	}

	return strings.TrimSpace(string(buffer[:count])), nil
}

func currentDriver() string {
	return attribute("/sys/class/misc/hw_random/rng_current")
}

func exclusiveDriver(driver string) bool {
	// The kernel's hwrng read buffer can be shared across driver switches.
	return attribute("/sys/class/misc/hw_random/rng_available") == driver
}

func hardwareSource(driver string) Source {
	source := Source{Name: "hwrng", Group: "kernel-hwrng", Kind: Supplemental}

	if driver != "" && driver != "none" {
		source.Name += ":" + driver
	}

	name := strings.ToLower(driver)

	switch {
	case strings.Contains(name, "tpm"):
		source.Group = "tpm"
	case name == "hw_random", strings.Contains(name, "virtio"), strings.Contains(name, "hyperv"), strings.Contains(name, "vmware"):
		source.Group = "virtual-rng"
	case strings.Contains(name, "rdrand"), strings.Contains(name, "cpu-rng"), strings.Contains(name, "rdseed"), strings.Contains(name, "rndr"):
		source.Group = "cpu-rng"
	case driver == "stm32-rng" && (runtime.GOARCH == "arm" || runtime.GOARCH == "arm64") && exclusiveDriver(driver):
		// Linux stm32-rng returns the SoC RNG data register. Require a
		// platform binding as well as an exact name, never a substring.
		binding := "/sys/bus/platform/drivers/stm32-rng"

		entries := directory(binding)
		_, hypervisor := os.Stat("/sys/firmware/devicetree/base/hypervisor")

		if os.IsNotExist(hypervisor) {
			for _, entry := range entries {
				_, err := os.Readlink(binding + "/" + entry)
				if strings.HasSuffix(entry, ".rng") && err == nil {
					source.Kind = Physical
					source.Origin = SoCSeed
					source.Group = "soc-rng"
				}
			}
		}
	}

	physical := source.Kind == Physical
	if !physical {
		source.Exclusion = "unqualified hardware RNG driver or binding"

		if driver == "" || driver == "none" {
			source.Exclusion = "no active hardware RNG driver visible"
		}
	}

	valid := func() bool {
		return currentDriver() == driver && (!physical || exclusiveDriver(driver))
	}

	source.Read = func(ctx context.Context, batch *Batch) error {
		if driver == "" || driver == "none" || !valid() {
			return ErrUnavailable
		}

		err := hardwareRandom(ctx, batch)
		if err != nil {
			return err
		}

		if !valid() {
			return ErrUnavailable
		}

		return nil
	}

	return source
}

func openDevice(path, identity string, flags int) (*os.File, error) {
	device, err := os.OpenFile(path, flags|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}

	var stat unix.Stat_t

	err = unix.Fstat(int(device.Fd()), &stat)
	if err != nil || stat.Mode&unix.S_IFMT != unix.S_IFCHR {
		device.Close()

		return nil, errors.New("invalid character device")
	}

	number := uint64(stat.Rdev)

	actual := fmt.Sprintf("%d:%d", unix.Major(number), unix.Minor(number))
	if actual != attribute(identity+"/dev") {
		device.Close()

		return nil, errors.New("unverified device identity")
	}

	return device, nil
}

func hardwareRandom(ctx context.Context, batch *Batch) error {
	device, err := openDevice("/dev/hwrng", "/sys/class/misc/hw_random", os.O_RDONLY)
	if err != nil {
		return err
	}

	defer device.Close()

	remaining := batch[:]

	for attempt := 0; len(remaining) > 0 && attempt < 96; attempt++ {
		err = ctx.Err()
		if err != nil {
			return err
		}

		count, err := unix.Read(int(device.Fd()), remaining)
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			time.Sleep(time.Millisecond)

			continue
		}

		if err != nil {
			return err
		}

		if count == 0 {
			return io.ErrUnexpectedEOF
		}

		remaining = remaining[count:]
	}

	if len(remaining) != 0 {
		return ErrUnavailable
	}

	return nil
}

func tpmRandom(path string) func(context.Context, *Batch) error {
	return func(ctx context.Context, batch *Batch) error {
		class := "tpm"

		if strings.HasPrefix(path, "/dev/tpmrm") {
			class = "tpmrm"
		}

		identity := "/sys/class/" + class + "/" + strings.TrimPrefix(path, "/dev/")

		device, err := openDevice(path, identity, os.O_RDWR)
		if err != nil {
			return err
		}

		defer device.Close()

		// Linux TPM nonblocking writes queue a command asynchronously.
		err = unix.SetNonblock(int(device.Fd()), false)
		if err != nil {
			return err
		}

		return getRandom(ctx, device, batch)
	}
}
