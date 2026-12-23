package provider

import (
	"encoding/binary"
	"errors"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestWindowsLinkCounters(t *testing.T) {
	row := windows.MibIfRow2{
		InterfaceLuid:               42,
		InterfaceIndex:              7,
		Type:                        windows.IF_TYPE_ETHERNET_CSMACD,
		InterfaceAndOperStatusFlags: 5,
		OperStatus:                  windows.IfOperStatusUp,
		MediaConnectState:           1,
		PhysicalAddressLength:       6,
	}

	row.PermanentPhysicalAddress[0] = 2

	if !usableWindowsLink(&row) {
		t.Fatal("excluded hardware")
	}

	flags := []uint8{0, 4, 7, 0x15}

	for _, status := range flags {
		row.InterfaceAndOperStatusFlags = status

		if usableWindowsLink(&row) {
			t.Fatal("included filter or disconnected interface")
		}
	}

	values, err := packetTotals(5, 6, 8, 11, 999, 1120)
	if err != nil || values != (counters{11, 19, 999, 1120}) {
		t.Fatal(values, err)
	}

	_, err = packetTotals(^uint64(0), 1, 0, 0, 0, 0)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatal("accepted packet overflow")
	}
}

func TestDWMLayout(t *testing.T) {
	var data [292]byte

	binary.LittleEndian.PutUint32(data[:], uint32(len(data)))
	binary.LittleEndian.PutUint64(data[28:], 990)
	binary.LittleEndian.PutUint64(data[36:], 61)
	binary.LittleEndian.PutUint64(data[48:], 980)
	binary.LittleEndian.PutUint64(data[56:], 56)

	values, err := dwmValues(data[:], 1000, 100)
	if err != nil || values != (counters{61, 990, 56, 980}) {
		t.Fatal(values, err)
	}

	_, err = dwmValues(data[:], 2000, 100)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatal("accepted stale refresh")
	}

	if unsafe.Sizeof(performanceInfo{}) != 104 || unsafe.Sizeof(timestampCapabilities{}) != 24 || unsafe.Sizeof(rawDiskItem{}) != 48 {
		t.Fatal("unexpected Win64 ABI")
	}
}

func TestPhysicalDiskInstances(t *testing.T) {
	names := []string{"_Total", "C:", "0#1", "3X", ""}

	for _, name := range names {
		encoded, err := windows.UTF16FromString(name)
		if err != nil {
			t.Fatal(err)
		}

		_, ok := diskNumber(encoded)
		if ok {
			t.Fatal(name)
		}
	}

	encoded, err := windows.UTF16FromString("13 C: D:")
	if err != nil {
		t.Fatal(err)
	}

	number, ok := diskNumber(encoded)
	if !ok || number != 13 {
		t.Fatal(number, ok)
	}

	var query diskQuery

	for lane := range 4 {
		query.record(number, lane, uint64(lane+10))
	}

	if query.samples[0].lanes != 15 || query.samples[0].values != (counters{10, 11, 12, 13}) {
		t.Fatal(query.samples[0])
	}

	query.record(number, 1, 3)

	if query.samples[0].lanes == 15 {
		t.Fatal("ambiguous disk mapping accepted")
	}
}
