package provider

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	drmResources = 0xc04064a0 // DRM_IOCTL_MODE_GETRESOURCES
	drmSequence  = 0xc018643b // DRM_IOCTL_CRTC_GET_SEQUENCE
)

// drm_mode_card_res. Only request the CRTC identifiers, never framebuffers.
type cardResources struct {
	framebuffers uint64
	ids          *uint32
	connectors   uint64
	encoders     uint64
	frames       uint32
	count        uint32
	_            [6]uint32
}

type crtcSequence struct {
	id       uint32
	active   uint32
	sequence uint64
	stamp    int64
}

func (scan *discovery) appendGraphics(sources []Source, base string) []Source {
	names, err := directoryNames(base)
	if err != nil {
		scan.failed("gpu:", "graphics", err)
		scan.failed("display:", "graphics", err)

		return sources
	}

	seen := make(map[string]bool, maxActivityDevices)

	var (
		cards int
		nodes int
	)

	// Sorted card nodes take precedence. Render-only devices can still
	// expose a passive busy gauge without a KMS device.
	for _, name := range names {
		number, card := strings.CutPrefix(name, "card")
		if !card {
			number = strings.TrimPrefix(name, "renderD")
			if number == name {
				continue
			}
		}

		_, err := strconv.ParseUint(number, 10, 16)
		if err != nil {
			continue
		}

		nodes++

		if card {
			cards++
		}

		root := base + "/" + name

		device, err := filepath.EvalSymlinks(root + "/device")
		if err == nil && seen[device] {
			continue
		}

		if err == nil {
			err = gpuReady(device)
		}

		if err != nil {
			scan.failed("gpu:", "graphics", err)

			if card {
				scan.failed("display:", "graphics", err)
			}

			continue
		}

		seen[device] = true
		key := "telemetry:" + device

		probe := &activity{
			name:    "gpu:" + name,
			group:   "graphics",
			device:  key,
			method:  "GPU busy percentage",
			gauge:   true,
			minimum: 10 * time.Millisecond,
			labels:  []string{"busy-percent"},
			read:    gpuReader(device),
		}

		err = initializeGraphics(func() error {
			_, failure := probe.read()

			return failure
		})

		if err != nil {
			scan.failed(probe.name, probe.group, err)
		} else {
			sources = append(sources, probe.source())
		}

		if card {
			var display *activity

			err = initializeGraphics(func() error {
				var failure error

				display, failure = displayProbe(root, name, device, key)

				return failure
			})

			if err != nil {
				scan.failed("display:", "graphics", err)
			} else {
				sources = append(sources, display.source())
			}
		}

		if len(seen) == maxActivityDevices {
			break
		}
	}

	if nodes == 0 {
		scan.failed("gpu:", "graphics", errors.ErrUnsupported)
	}

	if cards == 0 {
		scan.failed("display:", "graphics", errors.ErrUnsupported)
	}

	return sources
}

func gpuReady(device string) error {
	state, err := readAttribute(device + "/power/runtime_status")
	if err != nil && !os.IsNotExist(err) {
		return err
	}

	if err == nil && state != "active" && state != "unsupported" {
		return errDeviceIdle
	}

	return nil
}

func gpuReader(device string) func() (counters, error) {
	path := device + "/gpu_busy_percent"

	var buffer [32]byte

	return func() (counters, error) {
		err := gpuReady(device)
		if err != nil {
			return counters{}, err
		}

		text, err := readStat(path, buffer[:])
		if err != nil {
			return counters{}, err
		}

		value, err := strconv.ParseUint(string(text), 10, 8)
		if err != nil || value > 100 {
			return counters{}, errMeasurement
		}

		return counters{value}, nil
	}
}

func displayProbe(root, name, device, key string) (*activity, error) {
	if unsafe.Sizeof(cardResources{}) != 64 {
		return nil, errAPI
	}

	err := gpuReady(device)
	if err != nil {
		return nil, err
	}

	path := "/dev/dri/" + name

	file, err := openDevice(path, root, os.O_RDONLY)
	if err != nil {
		return nil, err
	}

	defer file.Close()

	var ids [32]uint32

	resources := cardResources{ids: &ids[0], count: uint32(len(ids))}
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, file.Fd(), drmResources, uintptr(unsafe.Pointer(&resources)))

	if errno != 0 {
		return nil, errno
	}

	if resources.count > uint32(len(ids)) {
		return nil, errMeasurement
	}

	failure := errDeviceIdle

	// Cloned outputs can share scanout and the vblank clock. Select one
	// active CRTC per GPU; GET_SEQUENCE never queues or waits for a flip.
	for _, id := range ids[:resources.count] {
		_, err := scanout(file.Fd(), id)
		if err != nil {
			if !errors.Is(err, errDeviceIdle) {
				failure = err
			}

			continue
		}

		probe := &activity{
			name:    "display:" + name,
			group:   "graphics",
			device:  key,
			method:  "DRM CRTC sequence",
			minimum: 8 * time.Millisecond,
			labels:  []string{"refreshes", "vblank-ns"},
			display: true,
			read: func() (counters, error) {
				err := gpuReady(device)
				if err != nil {
					return counters{}, err
				}

				file, err := openDevice(path, root, os.O_RDONLY)
				if err != nil {
					return counters{}, err
				}

				defer file.Close()

				return scanout(file.Fd(), id)
			},
		}

		return probe, nil
	}

	return nil, failure
}

func scanout(fd uintptr, id uint32) (counters, error) {
	point := crtcSequence{id: id}

	_, _, errno := unix.Syscall(unix.SYS_IOCTL, fd, drmSequence, uintptr(unsafe.Pointer(&point)))
	if errno != 0 {
		return counters{}, errno
	}

	now, err := clockTime(unix.CLOCK_MONOTONIC)
	if err != nil {
		return counters{}, err
	}

	return scanoutValues(point, id, now)
}

func scanoutValues(point crtcSequence, id uint32, now int64) (counters, error) {
	if point.active == 0 {
		return counters{}, errDeviceIdle
	}

	if id == 0 || point.id != id || point.active != 1 || point.stamp <= 0 || now < point.stamp || now-point.stamp > int64(time.Second) {
		return counters{}, errMeasurement
	}

	return counters{point.sequence, uint64(point.stamp)}, nil
}
