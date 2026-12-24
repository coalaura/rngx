package provider

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"
)

func discoverActivity(probes []*activity, root string, network bool) []*activity {
	return new(discovery).discoverActivity(probes, root, network)
}

func TestNetworkBackoff(t *testing.T) {
	root := t.TempDir()
	fixture(t, root, map[string]string{"ifindex": "2", "statistics/rx_packets": "2", "statistics/tx_packets": "3", "statistics/rx_bytes": "250", "statistics/tx_bytes": "310"})

	synctest.Test(t, func(t *testing.T) {
		sequence := []error{unix.EAGAIN, unix.EINTR, nil, unix.ENOBUFS, unix.EAGAIN, unix.EAGAIN}
		calls := 0
		probe := activity{method: "test"}

		probe.useNetwork(root, "eth0", 2, func(uint32, string) (counters, error) {
			calls++

			return counters{1}, sequence[calls-1]
		})

		delays := []int{1, 2, 1, 1, 2, 1}

		for index, delay := range delays {
			err := probe.observe(t.Context(), new(Result))
			if !errors.Is(err, ErrInactive) || calls != index+1 || time.Until(probe.nextPoll()) != time.Duration(delay)*activityFloor {
				t.Fatal(index, err, calls, probe.nextPoll())
			}

			probe.observe(t.Context(), new(Result))
			time.Sleep(time.Until(probe.nextPoll()))
		}

		if probe.method != "test, sysfs" || probe.prior[0] != 2 {
			t.Fatal("did not reset baseline after exhaustion")
		}
	})
}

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

func TestStorageTopology(t *testing.T) {
	root := t.TempDir()

	names := []string{"a", "b", "c", "d"}

	for index, name := range names {
		block := map[string]string{"dev": "8:" + strconv.Itoa(index), "stat": "1 0 0 3 2 0 0 4 5 6 7", "device/id": "1"}

		if index < 2 {
			block["holders/md0"] = ""
		}

		if name == "d" {
			delete(block, "stat")
		}

		fixture(t, root+"/"+name, block)
	}

	err := os.Link(root+"/c/stat", root+"/d/stat")
	if err != nil {
		t.Fatal(err)
	}

	probes := discoverActivity(nil, root, false)
	if len(probes) != 3 || probes[0].device != probes[1].device || probes[0].device == probes[2].device {
		t.Fatal("expected two shared members, one independent disk and no stat alias")
	}
}

func TestPartitionedStorageStack(t *testing.T) {
	root := t.TempDir()

	stats := "1 0 0 3 2 0 0 4 5 6 7"
	names := []string{"private-a", "private-alias", "private-b", "private-c", "private-d"}

	for index, name := range names {
		block := map[string]string{
			"dev":       "8:" + strconv.Itoa(index),
			"stat":      stats,
			"device/id": "private",
			"wwid":      "unknown",
		}

		if index < 2 {
			block["wwid"] = "private-wwid"
		}

		if index == 2 || index == 3 {
			block["nsid"] = strconv.Itoa(index)
			block["device/wwid"] = "private-controller"
			delete(block, "wwid")
		}

		fixture(t, root+"/"+name, block)
	}

	fixture(t, root+"/private-alias/private-alias1", map[string]string{"partition": "1", "holders/dm-1": ""})
	fixture(t, root+"/private-b/private-b1", map[string]string{"partition": "1"})
	fixture(t, root+"/dm-1", map[string]string{"holders/md0": "", "slaves/private-alias1": ""})
	fixture(t, root+"/md0", map[string]string{"md/level": "raid1", "slaves/private-b1": "", "holders/dm-2": ""})
	fixture(t, root+"/dm-2", map[string]string{"slaves/private-c": "", "holders/dm-1": ""})

	disks := discoverActivity(nil, root, false)
	if len(disks) != 4 || disks[0].storage.Aliases != 1 || disks[3].device == disks[0].device {
		t.Fatal("only a confirmed alias should collapse; matching write counts are insufficient")
	}

	for _, disk := range disks[:3] {
		info := disk.storage
		if disk.device != disks[0].device || !info.Stack || !info.Partition || !info.Mirror {
			t.Fatal("lost stacked dependency", info)
		}
	}

	source := disks[0].source()
	trial := new(capture).series(source.Name, &Result{Source: source})

	var report assessmentReport

	report.Collectors = append(report.Collectors, acquisitionOf(&trial, 1, 1))

	series := make([]rawSeries, len(disks))

	for index, disk := range disks {
		source := disk.source()
		series[index] = new(capture).series(source.Name+"/writes", &Result{Source: source})
		series[index].Role = "counter delta"
		series[index].Alias = "storage." + strconv.Itoa(index+1) + ".writes"
	}

	report.compareWindow(make(map[pairKey]*relationship), make([]summary, len(series)), series, series, 1)

	if report.Relationships[0].SharedBacking != 1 || report.Relationships[2].SharedBacking != 0 {
		t.Fatal("wrong block stack association")
	}

	data, err := json.Marshal(report)
	if err != nil || strings.Contains(string(data), "private") || !strings.Contains(string(data), "stack_component_has_mirror") {
		t.Fatal("invalid topology disclosure")
	}
}

func TestStorageSharedController(t *testing.T) {
	root := t.TempDir()
	controller := t.TempDir()

	fixture(t, controller, map[string]string{"wwid": "controller"})

	for index := range 2 {
		name := root + "/disk" + strconv.Itoa(index)

		fixture(t, name, map[string]string{"dev": "8:" + strconv.Itoa(index), "stat": "1 0 0 3 2 0 0 4 5 6 7"})

		err := os.Symlink(controller, name+"/device")
		if err != nil {
			t.Fatal(err)
		}
	}

	disks := discoverActivity(nil, root, false)
	if len(disks) != 2 || disks[0].device != disks[1].device || disks[0].backing == disks[1].backing || !disks[0].storage.Controller || !disks[1].storage.Controller || disks[0].storage.Stack {
		t.Fatal("controller sharing is not a namespace alias")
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

func TestCachedUnavailable(t *testing.T) {
	var registry Registry

	reason := errors.New("preadv2 NOWAIT unavailable")
	results := registry.Collect(t.Context(), []Source{cachedSource(reason)})
	result := results[0]

	if result.Source.Name != "storage:cached-read" || !errors.Is(result.Err, ErrUnavailable) || !errors.Is(result.Err, reason) || result.Data != nil {
		t.Fatal(result)
	}
}

func TestActivitySeries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var registry Registry

		values := []uint64{10, 12, 12, 17, 1, 4, 8}
		index := 0
		probe := &activity{name: "disk", group: "storage", device: "disk:1"}

		probe.read = func() (counters, error) {
			value := values[min(index, len(values)-1)]
			index++

			return counters{value, 0, value * 10, 0}, nil
		}

		sibling := func(context.Context, *Result) error {
			time.Sleep(6 * time.Millisecond)

			return ErrInactive
		}

		start := time.Now()
		sources := []Source{probe.source(), {Name: "sibling", Kind: Observation, observe: sibling}}

		var observed []counters

		sources[0].observe = func(ctx context.Context, result *Result) error {
			result.tracePoll = func(_ time.Time, _ time.Duration, _, delta counters, reset bool) {
				if !reset {
					observed = append(observed, delta)
				}
			}

			return probe.observe(ctx, result)
		}

		results := registry.Collect(t.Context(), sources)
		defer Clear(results)

		result := results[0]
		if time.Since(start) != 6*time.Millisecond || result.Err != nil || result.Samples != 4 || len(result.Data) != 4*56 {
			t.Fatalf("elapsed=%v samples=%d err=%v", time.Since(start), result.Samples, result.Err)
		}

		// Idle poll doubles the spacing. The reset starts a new interval
		// without losing the completed prefix or bridging the discontinuity.
		expected := [][7]int64{{500000, 0, 500000, 2, 0, 20, 0}, {1500000, 1000000, 1000000, 5, 0, 50, 0}, {500000, 0, 500000, 3, 0, 30, 0}, {500000, 0, 500000, 4, 0, 40, 0}}

		for event, record := range expected {
			for lane, want := range record {
				got := int64(binary.LittleEndian.Uint64(result.Data[event*56+lane*8:]))
				if got != want {
					t.Fatalf("event %d lane %d: %d != %d", event, lane, got, want)
				}
			}
		}

		if len(observed) <= result.Samples {
			t.Fatal("missing idle polls")
		}

		changes := []uint64{2, 0, 5, 3, 4}

		for poll, value := range observed {
			var want uint64

			if poll < len(changes) {
				want = changes[poll]
			}

			if value != (counters{want, 0, 10 * want, 0}) {
				t.Fatal("incorrect poll capture", observed)
			}
		}
	})
}

func TestActivityPollIdentity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var registry Registry

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		started := make(chan struct{})
		release := make(chan struct{})
		defer close(release)

		slow := &activity{name: "slow", group: "network", device: "nic:1"}

		slow.read = func() (counters, error) {
			close(started)
			<-release

			return counters{}, nil
		}

		fast := &activity{name: "fast", group: "network", device: "nic:2"}

		fast.read = func() (counters, error) {
			<-started
			cancel()

			return counters{}, nil
		}

		start := time.Now()
		results := registry.Collect(ctx, []Source{slow.source(), fast.source()})

		if !time.Now().Equal(start) || !errors.Is(results[0].Err, context.Canceled) {
			t.Fatal("stalled peer blocked independent poll", results)
		}

		alias := slow.source()
		alias.Name = "alias"

		result := registry.Collect(t.Context(), []Source{alias})[0]
		if !errors.Is(result.Err, ErrUnavailable) {
			t.Fatal("in-flight device was not reserved", result.Err)
		}
	})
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

	for _, probe := range new(discovery).activityDevices() {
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
