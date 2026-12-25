package provider

import (
	"encoding/binary"
	"errors"
	"testing"
	"time"
)

func TestDWMTimeBounds(t *testing.T) {
	var data [292]byte

	binary.LittleEndian.PutUint32(data[:], 292)
	binary.LittleEndian.PutUint64(data[12:], 123456)
	binary.LittleEndian.PutUint64(data[28:], 900)
	binary.LittleEndian.PutUint64(data[36:], 1<<42)
	binary.LittleEndian.PutUint32(data[44:], 999)
	binary.LittleEndian.PutUint64(data[48:], 1000)
	binary.LittleEndian.PutUint64(data[56:], 1<<38)

	values, err := dwmValues(data[:], 1000, 100)
	if err != nil || values != (counters{1 << 42, 900, 1 << 38, 1000}) {
		t.Fatal(values, err)
	}

	unusable := []uint64{0, 899, 1001, ^uint64(0)}

	for _, compose := range unusable {
		binary.LittleEndian.PutUint64(data[48:], compose)

		values, err = dwmValues(data[:], 1000, 100)
		if err != nil || values != (counters{1 << 42, 900}) {
			t.Fatal("invalid composition contaminated refresh", values, err)
		}
	}

	check := func(record []byte, now, frequency int64, want error) {
		t.Helper()

		values, err := dwmValues(record, now, frequency)
		if values != (counters{}) || !errors.Is(err, want) || !errors.Is(err, errMeasurement) || Rejection(err) == "invalid measurement" {
			t.Fatal(values, err)
		}
	}

	check(data[:291], 1000, 100, errDWMLayout)
	check(data[:], 0, 100, errDWMClock)
	check(data[:], 1000, 0, errDWMClock)
	check(data[:], 1001, 100, errDWMStale)
	check(data[:], 899, 100, errDWMFuture)
	binary.LittleEndian.PutUint64(data[28:], 0)
	check(data[:], 1000, 100, errDWMMissing)
	binary.LittleEndian.PutUint32(data[:], 288)
	check(data[:], 1000, 100, errDWMLayout)
}

func TestDWMCompositionGap(t *testing.T) {
	probe := activity{display: true, labels: []string{"refreshes", "vblank-qpc", "frames", "compose-qpc"}}
	burst := Result{Source: probe.source()}
	now := time.Now()

	snapshots := []counters{
		{10, 100, 8, 90},
		{11, 110, 9, 100},
		{13, 136},
		{14, 146},
		{16, 172, 20, 160},
		{17, 182, 21, 174},
	}

	for index, values := range snapshots {
		poll := Result{Source: burst.Source}

		err := probe.update(&poll, values, now.Add(time.Duration(index)*time.Millisecond))
		if index == 0 && errors.Is(err, errBaseline) {
			continue
		}

		if err != nil {
			t.Fatal(index, err)
		}

		burst.mergeBurst(&poll)
	}

	burst.compactChannels()

	if burst.Samples != 5 || burst.omitted != compositionMask || len(burst.Data) != 5*40+1 || burst.Data[200] != 3 {
		t.Fatal("gap entered conditioned lanes or lost refresh", burst.Samples, burst.omitted)
	}

	if probe.periods != [2]uint64{10, 14} {
		t.Fatal("failed to resume from fresh endpoints", probe.periods)
	}
}

func TestDWMCompositionBaseline(t *testing.T) {
	probe := activity{display: true, labels: []string{"refreshes", "vblank-qpc", "frames", "compose-qpc"}}
	burst := Result{Source: probe.source()}
	now := time.Now()

	snapshots := []counters{
		{10, 100, 8, 90},
		{11, 110, 9, 100},
		{13, 136, 11, 126},
	}

	for index, values := range snapshots {
		poll := Result{Source: burst.Source}
		poll.Err = probe.update(&poll, values, now.Add(time.Duration(index)*time.Millisecond))

		burst.mergeBurst(&poll)
	}

	burst.compactChannels()

	if burst.Samples != 2 || burst.omitted != 0 || len(burst.Data) != 2*56 {
		t.Fatal("baseline suppressed fresh pairs", burst.Samples, burst.omitted)
	}
}
