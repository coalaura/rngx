package provider

import (
	"encoding/binary"
	"strconv"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const dwmTimingSize = 292

// PERFORMANCE_INFORMATION from psapi.h. All memory sizes are page counts.
type performanceInfo struct {
	size                              uint32
	commit, limit, peak               uintptr
	physical, available, cache        uintptr
	kernel, paged, nonpaged, pageSize uintptr
	handles, processes, threads       uint32
}

var (
	performanceInfoProc = kernel.NewProc("K32GetPerformanceInfo")
	compositionProc     = windows.NewLazySystemDLL("dwmapi.dll").NewProc("DwmGetCompositionTimingInfo")
)

func (scan *discovery) appendWindowsActivity(sources []Source) []Source {
	sources = scan.appendProbe(sources, &activity{
		name:    "memory-pages",
		group:   "memory",
		method:  "GetPerformanceInfo",
		labels:  []string{"available", "committed", "cached", "kernel-paged"},
		gauge:   true,
		minimum: 10 * time.Millisecond,
		read:    windowsMemory,
	})

	sources = scan.appendComposition(sources, compositionTiming)

	return scan.appendWindowsDisks(scan.appendWindowsLinks(sources))
}

func (scan *discovery) appendComposition(sources []Source, read func() (counters, error)) []Source {
	var initial counters

	err := initializeGraphics(func() error {
		var failure error

		initial, failure = read()

		return failure
	})

	if err != nil {
		scan.failed("display:dwm", "graphics", err)

		return sources
	}

	probe := &activity{
		name:    "display:dwm",
		group:   "graphics",
		method:  "DWM composition timing",
		labels:  []string{"refreshes", "vblank-qpc", "frames", "compose-qpc"},
		minimum: 8 * time.Millisecond,
		display: true,
	}

	// DWM can expose a live refresh clock without composition events.
	// Keep the selected pairs fixed for the lifetime of this probe.
	if initial[3] == 0 {
		scan.failed("display.composition", "graphics", errDeviceIdle)
		probe.labels = probe.labels[:2]

		probe.read = func() (counters, error) {
			values, err := read()

			return counters{values[0], values[1]}, err
		}
	} else {
		probe.read = func() (counters, error) {
			values, err := read()
			if err == nil && values[3] == 0 {
				return counters{}, errMeasurement
			}

			return values, err
		}
	}

	return append(sources, probe.source())
}

func windowsMemory() (counters, error) {
	err := performanceInfoProc.Find()
	if err != nil {
		return counters{}, errAPI
	}

	var data performanceInfo

	size := unsafe.Sizeof(data)
	data.size = uint32(size)

	ok, _, failure := syscall.SyscallN(performanceInfoProc.Addr(), uintptr(unsafe.Pointer(&data)), size)
	if ok == 0 {
		return counters{}, failure
	}

	if uintptr(data.size) != size || data.pageSize == 0 || data.physical == 0 || data.available > data.physical {
		return counters{}, ErrUnavailable
	}

	return counters{uint64(data.available), uint64(data.commit), uint64(data.cache), uint64(data.paged)}, nil
}

func compositionTiming() (counters, error) {
	err := compositionProc.Find()
	if err != nil {
		return counters{}, errAPI
	}

	// DWM_TIMING_INFO has one-byte packing, including unaligned QPC fields.
	var data [dwmTimingSize]byte

	binary.LittleEndian.PutUint32(data[:], uint32(len(data)))

	status, _, _ := syscall.SyscallN(compositionProc.Addr(), 0, uintptr(unsafe.Pointer(&data)))

	err = dwmStatus(uint32(status))
	if err != nil {
		return counters{}, err
	}

	return dwmValues(data[:], performanceValue(queryCounter), frequency)
}

func dwmStatus(status uint32) error {
	// The API specifies S_OK, not GetLastError, on success.
	switch status {
	case 0:
		return nil
	case 0x80070005:
		return windows.ERROR_ACCESS_DENIED
	case 0x80263001: // DWM_E_COMPOSITIONDISABLED
		return errDeviceIdle
	case 0x80004001, 0x80070032:
		return errAPI
	default:
		return errInitialization
	}
}

func dwmValues(data []byte, now, hz int64) (counters, error) {
	if len(data) != dwmTimingSize || binary.LittleEndian.Uint32(data) != dwmTimingSize || now <= 0 || hz <= 0 {
		return counters{}, errMeasurement
	}

	vblank := binary.LittleEndian.Uint64(data[28:])
	compose := binary.LittleEndian.Uint64(data[48:])

	if vblank == 0 || vblank > uint64(now) || uint64(now)-vblank > uint64(hz) || compose > uint64(now) {
		return counters{}, errMeasurement
	}

	if compose == 0 || uint64(now)-compose > uint64(hz) {
		return counters{binary.LittleEndian.Uint64(data[36:]), vblank}, nil
	}

	return counters{binary.LittleEndian.Uint64(data[36:]), vblank, binary.LittleEndian.Uint64(data[56:]), compose}, nil
}

func (scan *discovery) appendWindowsLinks(sources []Source) []Source {
	var table *windows.MibIfTable2

	err := windows.GetIfTable2Ex(windows.MibIfTableNormal, &table)
	if err != nil || table == nil {
		scan.failed("", "network", err)

		return sources
	}

	defer windows.FreeMibTable(unsafe.Pointer(table))

	rows := unsafe.Slice(&table.Table[0], min(table.NumEntries, 256))
	seen := make(map[uint64]bool, maxActivityDevices)
	addresses := make(map[[6]byte]bool, maxActivityDevices)
	indices := make(map[uint32]bool, maxActivityDevices)

	for index := range rows {
		row := &rows[index]
		luid := row.InterfaceLuid
		address := [6]byte(row.PermanentPhysicalAddress[:])

		if !usableWindowsLink(row) || seen[luid] || addresses[address] || indices[row.InterfaceIndex] {
			continue
		}

		seen[luid] = true
		addresses[address] = true
		indices[row.InterfaceIndex] = true

		number := row.InterfaceIndex
		identity := row.InterfaceGuid
		key := "network:" + strconv.FormatUint(uint64(number), 10)

		probe := &activity{
			name:    key,
			device:  key,
			group:   "network",
			method:  "IP Helper interface statistics",
			labels:  []string{"rx-packets", "tx-packets", "rx-bytes", "tx-bytes"},
			minimum: 10 * time.Millisecond,
			read: func() (counters, error) {
				current := windows.MibIfRow2{InterfaceLuid: luid}

				err := windows.GetIfEntry2Ex(windows.MibIfTableNormal, &current)
				if err != nil {
					return counters{}, err
				}

				if !usableWindowsLink(&current) || current.InterfaceIndex != number || current.InterfaceGuid != identity || [6]byte(current.PermanentPhysicalAddress[:]) != address {
					return counters{}, ErrUnavailable
				}

				return packetTotals(current.InUcastPkts, current.InNUcastPkts, current.OutUcastPkts, current.OutNUcastPkts, current.InOctets, current.OutOctets)
			},
		}

		sources = append(sources, probe.source())
		sources = scan.appendNICClock(sources, key, luid)

		if len(seen) == maxActivityDevices {
			break
		}
	}

	if len(seen) == 0 {
		scan.failed("", "network", errDeviceIdle)
	}

	return sources
}

func usableWindowsLink(row *windows.MibIfRow2) bool {
	if row.Type != windows.IF_TYPE_ETHERNET_CSMACD && row.Type != windows.IF_TYPE_IEEE80211 {
		return false
	}

	// Hardware interface, not a filter, connector present, media connected.
	if row.InterfaceAndOperStatusFlags != 0x05 || row.MediaConnectState != 1 || row.OperStatus != windows.IfOperStatusUp {
		return false
	}

	return row.InterfaceIndex != 0 && row.InterfaceLuid != 0 && row.PhysicalAddressLength == 6 && [6]byte(row.PermanentPhysicalAddress[:]) != [6]byte{}
}

func packetTotals(rx, otherRx, tx, otherTx, received, sent uint64) (counters, error) {
	if rx+otherRx < rx || tx+otherTx < tx {
		return counters{}, ErrUnavailable
	}

	return counters{rx + otherRx, tx + otherTx, received, sent}, nil
}
