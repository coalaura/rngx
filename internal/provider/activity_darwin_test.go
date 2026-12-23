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
