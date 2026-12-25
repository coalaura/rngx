package provider

import (
	"encoding/binary"
	"errors"
	"testing"
	"time"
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

func TestDWMDiscovery(t *testing.T) {
	if !errors.Is(dwmStatus(0x80070005), windows.ERROR_ACCESS_DENIED) || !errors.Is(dwmStatus(0x80263001), errDeviceIdle) || dwmStatus(1) == nil || dwmStatus(0) != nil {
		t.Fatal("invalid HRESULT handling")
	}

	var data [292]byte

	binary.LittleEndian.PutUint32(data[:], 292)
	binary.LittleEndian.PutUint64(data[28:], 1000)
	binary.LittleEndian.PutUint64(data[36:], 1<<34)

	var scan discovery

	sources := scan.appendComposition(nil, func() (counters, error) {
		return dwmValues(data[:], 1000, 100)
	})

	if len(sources) != 1 || len(sources[0].burst.labels) != 2 {
		t.Fatal("lost refresh-only timing")
	}

	binary.LittleEndian.PutUint64(data[48:], 990)
	binary.LittleEndian.PutUint64(data[56:], 17)

	values, err := sources[0].burst.read()
	if err != nil || values != (counters{1 << 34, 1000}) {
		t.Fatal("changed selected pairs", values, err)
	}

	binary.LittleEndian.PutUint64(data[28:], 1001)

	_, err = dwmValues(data[:], 1000, 100)
	if !errors.Is(err, errMeasurement) {
		t.Fatal("accepted future timestamp")
	}
}

func TestDWMDiscoveryThenIdle(t *testing.T) {
	var scan discovery

	current := counters{10, 100, 8, 90}

	sources := scan.appendComposition(nil, func() (counters, error) {
		return current, nil
	})

	if len(sources) != 1 || len(sources[0].burst.labels) != 4 {
		t.Fatal("missing DWM pairs")
	}

	current = counters{11, 110}
	values, err := sources[0].burst.read()

	if err != nil || values != current {
		t.Fatal("lost refresh after composition stopped", values, err)
	}
}

func TestPhysicalDiskInstances(t *testing.T) {
	if Rejection(pdhFailure(0xc0000bdb)) != "permission denied" || !errors.Is(pdhFailure(0xc0000bb9), errAPI) || !errors.Is(pdhFailure(0x800007d5), errDeviceIdle) {
		t.Fatal("lost PDH failure category")
	}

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

	query := diskQuery{last: time.Now(), completed: measurementNow()}
	stamp := windows.NsecToFiletime(1700000000123456700)

	for lane := range 4 {
		query.record(number, lane, uint64(lane+10), stamp)
		query.record(number+1, lane, uint64(lane+20), stamp)
	}

	if query.samples[0].lanes != 15 || query.samples[0].values != (counters{10, 11, 12, 13}) {
		t.Fatal(query.samples[0])
	}

	first, err := query.read(number)
	if err != nil || first.stamp.UnixNano() != stamp.Nanoseconds() {
		t.Fatal(first, err)
	}

	_, err = query.read(number)
	if !errors.Is(err, errBackoff) {
		t.Fatal("reused a cached snapshot", err)
	}

	second, err := query.read(number + 1)
	if err != nil || first.completed != second.completed || first.stamp != second.stamp || second.values[0] != 20 {
		t.Fatal(second, err)
	}

	query.record(number, 1, 3, stamp)

	if query.samples[0].lanes == 15 {
		t.Fatal("ambiguous disk mapping accepted")
	}

	query.record(number+2, 0, 3, stamp)
	query.record(number+2, 1, 4, windows.Filetime{})

	if query.samples[2].lanes != 255 {
		t.Fatal("combined counters from different snapshots")
	}
}
