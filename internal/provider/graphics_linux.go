package provider

import (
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

func appendGraphics(sources []Source) []Source {
	seen := make(map[string]bool, maxActivityDevices)

	for _, name := range directory("/sys/class/drm") {
		number, ok := strings.CutPrefix(name, "card")
		if !ok {
			continue
		}

		_, err := strconv.ParseUint(number, 10, 16)
		if err != nil {
			continue
		}

		root := "/sys/class/drm/" + name

		device, err := filepath.EvalSymlinks(root + "/device")
		if err != nil || seen[device] || !gpuAwake(device) {
			continue
		}

		seen[device] = true
		key := "telemetry:" + device

		sources = appendProbe(sources, &activity{
			name:    "gpu:" + name,
			group:   "graphics",
			device:  key,
			method:  "GPU busy percentage",
			gauge:   true,
			minimum: 10 * time.Millisecond,
			labels:  []string{"busy-percent"},
			read:    gpuReader(device),
		})

		sources = appendDisplay(sources, root, name, device, key)

		if len(seen) == maxActivityDevices {
			break
		}
	}

	return sources
}

func gpuAwake(device string) bool {
	state := attribute(device + "/power/runtime_status")

	return state == "" || state == "active" || state == "unsupported"
}

func gpuReader(device string) func() (counters, error) {
	path := device + "/gpu_busy_percent"

	var buffer [32]byte

	return func() (counters, error) {
		if !gpuAwake(device) {
			return counters{}, ErrUnavailable
		}

		text, err := readStat(path, buffer[:])
		if err != nil {
			return counters{}, err
		}

		value, err := strconv.ParseUint(string(text), 10, 8)
		if err != nil || value > 100 {
			return counters{}, ErrUnavailable
		}

		return counters{value}, nil
	}
}

func appendDisplay(sources []Source, root, name, device, key string) []Source {
	if unsafe.Sizeof(cardResources{}) != 64 {
		return sources
	}

	path := "/dev/dri/" + name

	file, err := openDevice(path, root, os.O_RDONLY)
	if err != nil {
		return sources
	}

	defer file.Close()

	var ids [32]uint32

	resources := cardResources{ids: &ids[0], count: uint32(len(ids))}
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, file.Fd(), drmResources, uintptr(unsafe.Pointer(&resources)))

	if errno != 0 || resources.count > uint32(len(ids)) {
		return sources
	}

	// Cloned outputs can share scanout and the vblank clock. Select one
	// active CRTC per GPU; GET_SEQUENCE never queues or waits for a flip.
	for _, id := range ids[:resources.count] {
		_, err := scanout(file.Fd(), id)
		if err != nil {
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
				if !gpuAwake(device) {
					return counters{}, ErrUnavailable
				}

				file, err := openDevice(path, root, os.O_RDONLY)
				if err != nil {
					return counters{}, err
				}

				defer file.Close()

				return scanout(file.Fd(), id)
			},
		}

		return append(sources, probe.source())
	}

	return sources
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
	if id == 0 || point.id != id || point.active != 1 || point.stamp <= 0 || now < point.stamp || now-point.stamp > int64(time.Second) {
		return counters{}, ErrUnavailable
	}

	return counters{point.sequence, uint64(point.stamp)}, nil
}
