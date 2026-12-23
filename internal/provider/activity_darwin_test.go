package provider

import (
	"encoding/binary"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

func TestDarwinRouteStatistics(t *testing.T) {
	var data [unix.SizeofIfMsghdr2 + 20]byte

	header := (*unix.IfMsghdr2)(unsafe.Pointer(&data))
	header.Msglen = uint16(len(data))
	header.Type = unix.RTM_IFINFO2
	header.Version = unix.RTM_VERSION
	header.Index = 3
	header.Flags = unix.IFF_UP | unix.IFF_RUNNING
	header.Addrs = unix.RTA_IFP
	header.Data = unix.IfData64{Type: unix.IFT_ETHER, Ipackets: 1 << 33, Opackets: 10, Ibytes: 1 << 44, Obytes: 999}

	address := data[unix.SizeofIfMsghdr2:]
	address[0] = byte(len(address))
	address[1] = unix.AF_LINK
	binary.LittleEndian.PutUint16(address[2:], 3)
	address[5] = 3
	address[6] = 6
	copy(address[8:], "en0")
	address[11] = 2

	double := append(data[:], data[:]...)

	links, err := parseRoutes(double)
	if err != nil || links[0].values != (counters{1 << 33, 10, 1 << 44, 999}) || links[1].index != 0 {
		t.Fatal(links, err)
	}

	header.Flags |= unix.IFF_LOOPBACK

	links, err = parseRoutes(data[:])
	if err != nil || links[0].index != 0 {
		t.Fatal("loopback included")
	}

	_, err = parseRoutes(data[:len(data)-1])
	if err == nil {
		t.Fatal("truncated route accepted")
	}
}

func TestMachStatisticsLayout(t *testing.T) {
	var data vmStatistics

	if unsafe.Offsetof(data.pageins) != 32 || unsafe.Offsetof(data.decompressed) != 96 || unsafe.Offsetof(data.swapouts) != 120 || unsafe.Sizeof(data) != 160 {
		t.Fatal("unexpected Mach VM statistics layout")
	}
}

func TestRegistryDiskRestarts(t *testing.T) {
	var aliases Aliases

	discover := func(parents ...uint64) []rawSeries {
		seen := make(map[uint64]*activity, len(parents))
		controllers := make(map[uint64]*activity, len(parents))
		series := make([]rawSeries, 0, len(parents))

		for _, parent := range parents {
			probe := registerDisk(seen, controllers, parent, 0xabcdef1234, func() (counters, error) {
				return counters{}, nil
			})

			if probe == nil {
				continue
			}

			var tap capture

			trial := tap.series(probe.name+"/reads", &Result{Source: probe.source()})
			trial.Alias = publicName(&trial, &aliases)

			series = append(series, trial)
		}

		return series
	}

	first := discover(0x100000001, 0x200000001, 0x100000001)
	reversed := discover(0x200000001, 0x100000001)
	partial := discover(0, 0x200000001, 0x300000001)

	if len(first) != 2 || len(reversed) != 2 || len(partial) != 2 || first[0].Storage.Aliases != 1 {
		t.Fatal("incorrect physical provider deduplication")
	}

	if !first[0].Storage.Controller || !first[1].Storage.Controller || first[0].Device != first[1].Device || first[0].Device != reversed[0].Device {
		t.Fatal("lost shared controller")
	}

	if first[0].Name == first[1].Name || first[0].Name != reversed[1].Name || first[1].Name != partial[0].Name || first[0].Name == partial[1].Name {
		t.Fatal("restart keys depend on enumeration order")
	}

	if reversed[1].Alias != "storage.001.reads" || partial[0].Alias != "storage.002.reads" || partial[1].Alias != "storage.003.reads" {
		t.Fatal("unstable or unsanitized report aliases")
	}
}
