package provider

import (
	"context"
	"encoding/binary"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestActivityDiscovery(t *testing.T) {
	root := t.TempDir()

	block := map[string]string{"dev": "8:0", "wwid": "disk", "stat": "1 0 0 3 2 0 0 4 5 6 7", "device/id": "1"}

	fixture(t, root+"/a", block)

	block["dev"] = "8:1"

	fixture(t, root+"/alias", block)

	block["wwid"] = "different"
	block["slaves/a"] = ""

	fixture(t, root+"/stack", block)

	delete(block, "slaves/a")
	delete(block, "device/id")

	fixture(t, root+"/loop0", block)

	probes := discoverActivity(nil, root, false)
	if len(probes) != 1 || probes[0].name != "storage:a" {
		t.Fatalf("block devices: %v", probes)
	}

	values, err := probes[0].read()
	if err != nil || values != (counters{1, 2, 3, 4}) {
		t.Fatal(values, err)
	}

	net := map[string]string{"ifindex": "1", "type": "772", "operstate": "unknown", "statistics/rx_packets": "2", "statistics/tx_packets": "3", "statistics/rx_bytes": "250", "statistics/tx_bytes": "310"}

	fixture(t, root+"/loopback", net)

	net["type"] = "1"
	net["ifindex"] = "2"

	fixture(t, root+"/eth0", net)
	fixture(t, root+"/eth1", net)

	net["ifindex"] = "3"
	net["iflink"] = "2"

	fixture(t, root+"/vlan", net)

	delete(net, "iflink")

	net["operstate"] = "down"

	fixture(t, root+"/offline", net)

	probes = discoverActivity(nil, root, true)
	if len(probes) != 1 || probes[0].name != "network:eth0" {
		t.Fatalf("interfaces: %v", probes)
	}

	values, err = probes[0].read()
	if err != nil || values != (counters{2, 3, 250, 310}) {
		t.Fatal(values, err)
	}

	net["operstate"] = "up"

	fixture(t, root+"/eth0", net)

	_, err = probes[0].read()
	if !errors.Is(err, ErrUnavailable) {
		t.Fatal("accepted replacement interface", err)
	}

	for index := range maxActivityDevices + 1 {
		net["ifindex"] = strconv.Itoa(5 + index)
		fixture(t, root+"/nic"+net["ifindex"], net)
	}

	probes = discoverActivity(nil, root, true)
	if len(probes) != maxActivityDevices {
		t.Fatal(len(probes))
	}
}

func TestActivityTransitions(t *testing.T) {
	probe := new(activity)
	result := Result{Source: probe.source()}
	start := time.Unix(1, 0)
	baseline := counters{10, 4, 50, 20}

	for index := range 12 {
		err := probe.update(&result, baseline, start.Add(time.Duration(index)*time.Second))
		if !errors.Is(err, ErrInactive) || len(result.Data) != 0 {
			t.Fatal("idle accepted", err)
		}
	}

	if probe.backoff != activityCeiling {
		t.Fatal(probe.backoff)
	}

	err := probe.update(&result, counters{11, 6, 51, 24}, start.Add(12*time.Second))
	if err != nil || result.Samples != 1 || probe.backoff != activityCeiling/2 {
		t.Fatal(result, err)
	}

	expected := []int64{12e9, 0, 1e9, 1, 2, 1, 4}

	for index, want := range expected {
		got := int64(binary.LittleEndian.Uint64(result.Data[8*index:]))
		if got != want {
			t.Fatal(index, got, want)
		}
	}

	result.Data = nil

	err = probe.update(&result, counters{11, 7, 51, 28}, start.Add(14*time.Second))
	if err != nil || int64(binary.LittleEndian.Uint64(result.Data[8:])) != -10e9 {
		t.Fatal("change interval", err)
	}

	result.Data = nil

	resets := []counters{{12, 8, 1, 30}, {math.MaxUint64, 9, 3, 31}, {0, 10, 3, 33}}

	for index, reset := range resets {
		err = probe.update(&result, reset, start.Add(time.Duration(index+15)*time.Second))
		if !errors.Is(err, ErrInactive) || result.Data != nil || probe.interval != 0 {
			t.Fatal(reset, err)
		}
	}

	err = probe.update(&result, counters{1, 10, 4, 33}, probe.last)
	if !errors.Is(err, ErrInactive) || result.Data != nil {
		t.Fatal("coarse clock", err)
	}
}

func TestActivityHealth(t *testing.T) {
	var (
		probe   activity
		state   history
		packets uint64
	)

	source := probe.source()
	start := time.Unix(1, 0)

	source.observe = func(_ context.Context, result *Result) error {
		packets++

		return probe.update(result, counters{packets, 0, packets * 64, 0}, start.Add(time.Duration(packets)*time.Second))
	}

	// An idle baseline can recover. Identical bursts at an identical
	// cadence produce an exact record replay, which must stay quarantined.
	want := []error{ErrInactive, nil, ErrQuarantined, ErrQuarantined}

	for index, expected := range want {
		err := state.collect(t.Context(), &Result{Source: source})
		if !errors.Is(err, expected) {
			t.Fatal(index, err)
		}
	}
}

func TestActivityFailures(t *testing.T) {
	bad := []string{"", "1 2 3", "1 2 3 4 -5 6 7 8 9 10 11", "1 2 3 4 5 6 7 18446744073709551616 9 10 11"}

	for _, text := range bad {
		_, err := parseBlock([]byte(text))
		if !errors.Is(err, ErrUnavailable) {
			t.Fatal(text, err)
		}
	}

	probe := &activity{last: time.Now().Add(-time.Second)}
	result := Result{Source: probe.source()}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	err := probe.observe(ctx, &result)
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}

	probe.read = func() (counters, error) {
		return counters{}, ErrUnavailable
	}

	err = probe.observe(t.Context(), &result)
	if !errors.Is(err, ErrUnavailable) || !probe.last.IsZero() {
		t.Fatal("kept stale baseline", err)
	}

	clock := func() uint64 {
		return 1
	}

	err = measureChecked(t.Context(), &result, clock, 128, func() bool {
		return false
	})

	if !errors.Is(err, ErrUnavailable) || result.Samples != 0 {
		t.Fatal("sampled failed read", err)
	}
}

func fixture(t *testing.T, path string, fields map[string]string) {
	t.Helper()

	for name, text := range fields {
		file := path + "/" + name

		err := os.MkdirAll(filepath.Dir(file), 0700)
		if err != nil {
			t.Fatal(err)
		}

		err = os.WriteFile(file, []byte(text+"\n"), 0600)
		if err != nil {
			t.Fatal(err)
		}
	}
}

func BenchmarkRawActivity(b *testing.B) {
	benchmarkTiming(b, appendReadLatency(nil))

	for _, probe := range activityDevices() {
		b.Run(probe.name, func(b *testing.B) {
			b.ReportAllocs()

			source := probe.source()

			var (
				active int
				failed int
			)

			for b.Loop() {
				// Charge every poll, bypassing only the idle throttle.
				probe.backoff = 0

				result := Result{Source: source}

				err := source.observe(b.Context(), &result)
				if err == nil {
					active++
				} else if !errors.Is(err, ErrInactive) {
					failed++
				}

				clear(result.Data)
			}

			b.ReportMetric(100*float64(active)/float64(b.N), "active-%")
			b.ReportMetric(100*float64(failed)/float64(b.N), "failed-%")
		})
	}
}
