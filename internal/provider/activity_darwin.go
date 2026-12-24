package provider

import (
	"encoding/binary"
	"strconv"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// HOST_VM_INFO64, through revision 2. Count is in Mach integer_t units.
type vmStatistics struct {
	free, active, inactive, wired               uint32
	zeroed, reactivated, pageins, pageouts      uint64
	faults, copies, lookups, hits, purges       uint64
	purgeable, speculative                      uint32
	decompressed, compressed, swapins, swapouts uint64
	compressor, throttled, external, internal   uint32
	uncompressed, swapped                       uint64
}

type routeLink struct {
	index   uint16
	address [6]byte
	values  counters
}

var (
	machHostAddr       uintptr
	hostStatisticsAddr uintptr
	sysctlAddr         uintptr

	// Keep one host send right for the lifetime of the process.
	hostPort = sync.OnceValue(func() uintptr {
		port, _, _ := callLibSystem(machHostAddr, 0, 0, 0)

		return port
	})
)

//go:cgo_import_dynamic rngx_mach_host_self mach_host_self "/usr/lib/libSystem.B.dylib"
//go:cgo_import_dynamic rngx_host_statistics64 host_statistics64 "/usr/lib/libSystem.B.dylib"
//go:cgo_import_dynamic rngx_sysctl sysctl "/usr/lib/libSystem.B.dylib"
//go:linkname callDarwin syscall.syscall6
//go:uintptrescapes
func callDarwin(fn, first, second, third, fourth, fifth, sixth uintptr) (uintptr, uintptr, syscall.Errno)

func (scan *discovery) appendMachMemory(sources []Source) []Source {
	sources = scan.appendProbe(sources, machProbe("memory-pages", true, []string{"free", "active", "inactive", "wired"}))
	sources = scan.appendProbe(sources, machProbe("memory-paging", false, []string{"pageins", "pageouts", "reactivated", "purged"}))

	return scan.appendProbe(sources, machProbe("memory-compression", false, []string{"compressed", "decompressed", "swapins", "swapouts"}))
}

func machProbe(name string, gauge bool, labels []string) *activity {
	return &activity{
		name:    name,
		group:   "memory",
		device:  "mach-vm",
		method:  "Mach host_statistics64",
		gauge:   gauge,
		minimum: 20 * time.Millisecond,
		labels:  labels,
		read: func() (counters, error) {
			var data vmStatistics

			count := uint32(unsafe.Sizeof(data) / 4)
			status, _, _ := callDarwin(hostStatisticsAddr, hostPort(), 4, uintptr(unsafe.Pointer(&data)), uintptr(unsafe.Pointer(&count)), 0, 0)

			if int32(status) != 0 || count < 24 {
				return counters{}, ErrUnavailable
			}

			switch name {
			case "memory-pages":
				return counters{uint64(data.free), uint64(data.active), uint64(data.inactive), uint64(data.wired)}, nil
			case "memory-paging":
				return counters{data.pageins, data.pageouts, data.reactivated, data.purges}, nil
			case "memory-compression":
				if count >= 32 {
					return counters{data.compressed, data.decompressed, data.swapins, data.swapouts}, nil
				}
			}

			return counters{}, ErrUnavailable
		},
	}
}

func (scan *discovery) appendDarwinLinks(sources []Source) []Source {
	buffer := make([]byte, 128<<10)

	links, err := routeStatistics(buffer, 0)
	if err != nil {
		scan.failed("", "network", err)

		return sources
	}

	before := len(sources)

	for _, link := range links {
		if link.index == 0 {
			continue
		}

		key := "network:" + strconv.Itoa(int(link.index))
		scratch := make([]byte, 16<<10)

		probe := &activity{
			name:    key,
			device:  key,
			group:   "network",
			method:  "Darwin route iflist2",
			minimum: 10 * time.Millisecond,
			labels:  []string{"rx-packets", "tx-packets", "rx-bytes", "tx-bytes"},
			read: func() (counters, error) {
				current, err := routeStatistics(scratch, link.index)
				if err != nil || current[0].index != link.index || current[0].address != link.address {
					return counters{}, ErrUnavailable
				}

				return current[0].values, nil
			},
		}

		sources = append(sources, probe.source())
	}

	if len(sources) == before {
		scan.failed("", "network", errDeviceIdle)
	}

	return sources
}

func routeStatistics(buffer []byte, index uint16) ([maxActivityDevices]routeLink, error) {
	// Routing messages may also contain addresses unrelated to the counters.
	defer clear(buffer)

	mib := [...]int32{unix.CTL_NET, unix.AF_ROUTE, 0, 0, unix.NET_RT_IFLIST2, int32(index)}

	size := uintptr(len(buffer))
	_, _, errno := callDarwin(sysctlAddr, uintptr(unsafe.Pointer(&mib)), uintptr(len(mib)), uintptr(unsafe.Pointer(&buffer[0])), uintptr(unsafe.Pointer(&size)), 0, 0)

	if errno != 0 || size > uintptr(len(buffer)) {
		return [maxActivityDevices]routeLink{}, ErrUnavailable
	}

	return parseRoutes(buffer[:size])
}

func parseRoutes(buffer []byte) ([maxActivityDevices]routeLink, error) {
	var links [maxActivityDevices]routeLink

	for len(buffer) > 0 {
		if len(buffer) < 4 || buffer[2] != unix.RTM_VERSION {
			return links, ErrUnavailable
		}

		length := int(binary.LittleEndian.Uint16(buffer))
		if length < 4 || length > len(buffer) {
			return links, ErrUnavailable
		}

		message := buffer[:length]
		buffer = buffer[length:]

		if message[3] != unix.RTM_IFINFO2 {
			continue
		}

		if length < unix.SizeofIfMsghdr2 {
			return links, ErrUnavailable
		}

		header := (*unix.IfMsghdr2)(unsafe.Pointer(&message[0]))

		link, ok := ethernetLink(header, message[unix.SizeofIfMsghdr2:])
		if !ok {
			continue
		}

		for position := range links {
			if links[position].index == link.index || links[position].address == link.address {
				break
			}

			if links[position].index == 0 {
				links[position] = link

				break
			}
		}
	}

	return links, nil
}

func ethernetLink(header *unix.IfMsghdr2, address []byte) (routeLink, bool) {
	if header.Index == 0 || header.Data.Type != unix.IFT_ETHER || header.Addrs != unix.RTA_IFP {
		return routeLink{}, false
	}

	if header.Flags&(unix.IFF_UP|unix.IFF_RUNNING|unix.IFF_LOOPBACK|unix.IFF_POINTOPOINT) != unix.IFF_UP|unix.IFF_RUNNING {
		return routeLink{}, false
	}

	if len(address) < 8 || address[1] != unix.AF_LINK || address[6] != 6 || binary.LittleEndian.Uint16(address[2:]) != header.Index {
		return routeLink{}, false
	}

	// Require an en<N> link. Excludes bridges, tunnels and peer-to-peer
	// Wi-Fi views that can report the same underlying traffic.
	end := 8 + int(address[5])
	if end < 11 || end+6 > int(address[0]) || int(address[0]) > len(address) || string(address[8:10]) != "en" {
		return routeLink{}, false
	}

	_, err := strconv.ParseUint(string(address[10:end]), 10, 16)
	if err != nil {
		return routeLink{}, false
	}

	data := &header.Data
	link := routeLink{
		index:   header.Index,
		address: [6]byte(address[end:]),
		values:  counters{data.Ipackets, data.Opackets, data.Ibytes, data.Obytes},
	}

	return link, link.address != [6]byte{}
}
