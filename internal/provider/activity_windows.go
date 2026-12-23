package provider

import (
	"encoding/binary"
	"strconv"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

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

func appendWindowsActivity(sources []Source) []Source {
	sources = appendProbe(sources, &activity{
		name:    "memory-pages",
		group:   "memory",
		method:  "GetPerformanceInfo",
		labels:  []string{"available", "committed", "cached", "kernel-paged"},
		gauge:   true,
		minimum: 10 * time.Millisecond,
		read:    windowsMemory,
	})

	sources = appendProbe(sources, &activity{
		name:    "display:dwm",
		group:   "graphics",
		method:  "DWM composition timing",
		labels:  []string{"refreshes", "vblank-qpc", "frames", "compose-qpc"},
		minimum: 8 * time.Millisecond,
		display: true,
		read:    compositionTiming,
	})

	return appendWindowsDisks(appendWindowsLinks(sources))
}

func windowsMemory() (counters, error) {
	err := performanceInfoProc.Find()
	if err != nil {
		return counters{}, err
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
		return counters{}, err
	}

	// DWM_TIMING_INFO has one-byte packing, including unaligned QPC fields.
	var data [292]byte

	binary.LittleEndian.PutUint32(data[:], uint32(len(data)))

	status, _, _ := syscall.SyscallN(compositionProc.Addr(), 0, uintptr(unsafe.Pointer(&data)))
	if int32(status) != 0 {
		return counters{}, ErrUnavailable
	}

	return dwmValues(data[:], performanceValue(queryCounter), frequency)
}

func dwmValues(data []byte, now, hz int64) (counters, error) {
	if len(data) != 292 || binary.LittleEndian.Uint32(data) != 292 || now <= 0 || hz <= 0 {
		return counters{}, ErrUnavailable
	}

	vblank := binary.LittleEndian.Uint64(data[28:])
	compose := binary.LittleEndian.Uint64(data[48:])

	if vblank == 0 || vblank > uint64(now) || uint64(now)-vblank > uint64(hz) || compose == 0 || compose > uint64(now) {
		return counters{}, ErrUnavailable
	}

	return counters{binary.LittleEndian.Uint64(data[36:]), vblank, binary.LittleEndian.Uint64(data[56:]), compose}, nil
}

func appendWindowsLinks(sources []Source) []Source {
	var table *windows.MibIfTable2

	err := windows.GetIfTable2Ex(windows.MibIfTableNormal, &table)
	if err != nil || table == nil {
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

				if err != nil || !usableWindowsLink(&current) || current.InterfaceIndex != number || current.InterfaceGuid != identity || [6]byte(current.PermanentPhysicalAddress[:]) != address {
					return counters{}, ErrUnavailable
				}

				return packetTotals(current.InUcastPkts, current.InNUcastPkts, current.OutUcastPkts, current.OutNUcastPkts, current.InOctets, current.OutOctets)
			},
		}

		sources = append(sources, probe.source())
		sources = appendNICClock(sources, key, luid)

		if len(seen) == maxActivityDevices {
			break
		}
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
