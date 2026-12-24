package provider

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"
)

type testTPM struct {
	bytes.Buffer
	requests []uint16
}

func (device *testTPM) Write(command []byte) (int, error) {
	requested := binary.BigEndian.Uint16(command[10:])
	device.requests = append(device.requests, requested)

	return len(command), nil
}

func (device *testTPM) Read(reply []byte) (int, error) {
	return device.Buffer.Read(reply[:44])
}

func TestTPMShortReplies(t *testing.T) {
	var (
		device testTPM
		batch  Batch
	)

	header := []byte{0x80, 1, 0, 0, 0, 44, 0, 0, 0, 0, 0, 32}

	device.Buffer.Write(header)
	device.Buffer.Write(bytes.Repeat([]byte{1}, 32))
	device.Buffer.Write(header)
	device.Buffer.Write(bytes.Repeat([]byte{2}, 32))

	err := getRandom(t.Context(), &device, &batch)
	if err != nil {
		t.Fatal(err)
	}

	if len(device.requests) != 2 || device.requests[0] != 64 || device.requests[1] != 32 || batch[31] != 1 || batch[32] != 2 {
		t.Fatalf("incorrect partial TPM reads: %v", device.requests)
	}

	header[11] = 31

	device.Buffer.Write(header)
	device.Buffer.Write(bytes.Repeat([]byte{3}, 32))

	err = getRandom(t.Context(), &device, &batch)
	if err == nil || batch[0] != 1 {
		t.Fatal("accepted inconsistent TPM reply size")
	}
}

func TestProxyDrivers(t *testing.T) {
	drivers := []string{"", "none", "tpm-rng-0", "virtio_rng.0", "hw_random", "unknown", "stm32-rng-proxy", "rdseed"}

	for _, driver := range drivers {
		source := hardwareSource(driver)
		if source.Kind == Physical {
			t.Errorf("driver %q qualified for physical output", driver)
		}
	}
}

func TestSensorUpdates(t *testing.T) {
	probe := sensor{path: t.TempDir() + "/fan1_input", interval: time.Second}

	var readings []int64

	result := Result{Source: Source{nextPoll: probe.nextPoll}}

	result.trace = func(value int64, _ []byte) {
		readings = append(readings, value)
	}

	write := func(value string) {
		err := os.WriteFile(probe.path, []byte(value), 0600)
		if err != nil {
			t.Fatal(err)
		}
	}

	write("1000\n")

	err := probe.observe(t.Context(), &result)
	if !errors.Is(err, ErrInactive) {
		t.Fatal(err)
	}

	err = probe.read(&result)
	if !errors.Is(err, ErrInactive) || probe.interval != 2*time.Second {
		t.Fatal("unchanged reading accepted")
	}

	write("1020")

	err = probe.observe(t.Context(), &result)
	if !errors.Is(err, ErrInactive) || result.Samples != 0 {
		t.Fatal("polled before sensor update interval")
	}

	probe.last = probe.last.Add(-probe.interval)

	err = probe.observe(t.Context(), &result)
	if err != nil || result.Samples != 1 || binary.LittleEndian.Uint64(result.Data[8:]) != 1020 || probe.interval != time.Second {
		t.Fatal("missing update")
	}

	write("oops")

	err = probe.read(&result)
	if err == nil || result.Samples != 1 {
		t.Fatal("malformed sensor data accepted")
	}

	if !slices.Equal(readings, []int64{1000, 1000, 1020}) {
		t.Fatalf("unexpected raw readings: %v", readings)
	}

	write("1030")

	result.windowStart = probe.last.Add(time.Nanosecond)

	err = probe.read(&result)
	if !errors.Is(err, errBaseline) || result.Samples != 1 || probe.minimum != time.Second {
		t.Fatal("change crossed assessment window", err)
	}
}

func TestSensorOverlap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "power1_input")

	write := func(value string) {
		err := os.WriteFile(path, []byte(value), 0600)
		if err != nil {
			t.Error(err)
		}
	}

	write("10")

	synctest.Test(t, func(t *testing.T) {
		probe := sensor{path: path, interval: time.Millisecond}

		other := func(_ context.Context, result *Result) error {
			time.Sleep(2 * time.Millisecond)
			write("11")
			time.Sleep(4 * time.Millisecond)
			result.sample(1)

			return nil
		}

		sources := []Source{
			{Name: path + "-other", Kind: Observation, observe: other},
			{Name: path, Kind: Observation, observe: probe.observe, nextPoll: probe.nextPoll},
		}

		start := time.Now()

		var registry Registry

		results := registry.Collect(t.Context(), sources)
		defer Clear(results)

		result := results[1]
		if result.Err != nil || result.Samples != 1 || binary.LittleEndian.Uint64(result.Data[8:]) != 11 {
			t.Fatalf("no change during concurrent work: %v", result.Err)
		}

		if time.Since(start) != 6*time.Millisecond || probe.last.Sub(start) != 3*time.Millisecond || probe.interval != time.Millisecond {
			t.Fatal("unexpected polling schedule")
		}

		start = time.Now()
		result = registry.Collect(t.Context(), sources[1:])[0]

		if !errors.Is(result.Err, ErrInactive) || result.Data != nil || !time.Now().Equal(start) {
			t.Fatal("waited for an idle sensor or reused a change")
		}
	})
}

func TestInactiveSensorRecovery(t *testing.T) {
	probe := activity{telemetry: true, minimum: 250 * time.Millisecond}
	start := time.Unix(1, 0)

	err := probe.update(new(Result), counters{4}, start)
	if !errors.Is(err, errBaseline) {
		t.Fatal(err)
	}

	for index := range 10 {
		result := new(Result)

		err = probe.update(result, counters{4}, start.Add(time.Duration(index+1)*sensorCeiling))
		if Rejection(err) != "unchanged sensor" || result.Data != nil || probe.backoff > sensorCeiling {
			t.Fatal(err, probe.backoff)
		}
	}

	if probe.backoff != sensorCeiling || sensorBackoff(time.Hour, time.Hour) != time.Hour {
		t.Fatal("lost sensor bound or device floor")
	}

	for index := range 4 {
		result := new(Result)

		err = probe.update(result, counters{uint64(index + 5)}, start.Add(time.Duration(index+11)*sensorCeiling))
		if err != nil || result.Samples != 1 {
			t.Fatal("missed recovery", err)
		}
	}

	if probe.backoff != probe.minimum {
		t.Fatal("did not return to device cadence", probe.backoff)
	}
}

func TestPerformanceWarmup(t *testing.T) {
	set := &workingSet{size: 64 << 10, line: 64}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err := set.prepare(ctx)
	if !errors.Is(err, context.Canceled) || set.links != nil {
		t.Fatal("canceled setup published a working set")
	}

	_, err = set.prepare(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	first := &set.links[0]

	duration, err := set.prepare(t.Context())
	if err != nil || duration != 0 || first != &set.links[0] {
		t.Fatal("steady state repeated initialization")
	}

	probe := performanceProbe{set: set}

	constant := func() (uint64, error) {
		return 42, nil
	}

	// Neither the wall clock nor the cursor can rescue a stuck PMU.
	err = probe.measure(t.Context(), new(Result), unix.PERF_COUNT_HW_BRANCH_MISSES, constant)
	if !errors.Is(err, errTimer) {
		t.Fatal(err)
	}
}

func TestSensorAliases(t *testing.T) {
	root := t.TempDir()
	paths := []string{"thermal/zone/temp", "hwmon/chip/temp1_input", "hwmon/chip/temp2_input", "power_supply/BAT/voltage_now", "hwmon/battery/in0_input", "powercap/pkg:0/energy_uj", "powercap/pkg:0:1/energy_uj"}

	for _, path := range paths {
		file := filepath.Join(root, path)

		err := os.MkdirAll(filepath.Dir(file), 0700)
		if err != nil {
			t.Fatal(err)
		}

		err = os.WriteFile(file, []byte("42"), 0600)
		if err != nil {
			t.Fatal(err)
		}
	}

	links := map[string]string{"hwmon/chip/device": "thermal/zone", "hwmon/battery/device": "power_supply/BAT", "hwmon/chip/energy1_input": paths[5], "hwmon/alias": "hwmon/chip"}

	for link, target := range links {
		err := os.Symlink(filepath.Join(root, target), filepath.Join(root, link))
		if err != nil {
			t.Fatal(err)
		}
	}

	sources := new(discovery).discoverSensors(nil, root)
	if len(sources) != 5 {
		t.Fatalf("expected two temperatures, two energy domains and one voltage: %v", sources)
	}

	groups := make(map[string]int)

	for _, source := range sources {
		groups[source.Group]++
	}

	if len(groups) != 3 || groups["telemetry:"+filepath.Join(root, "thermal/zone")] != 2 || groups["telemetry:"+filepath.Join(root, "powercap/pkg:0")] != 2 {
		t.Fatal(groups)
	}
}

func TestSensorDiscovery(t *testing.T) {
	root := t.TempDir()
	parent := t.TempDir()

	for index := range 3 {
		path := filepath.Join(root, "hwmon", fmt.Sprint(index))

		err := os.MkdirAll(path, 0700)
		if err != nil {
			t.Fatal(err)
		}

		if index < 2 {
			err = os.Symlink(parent, filepath.Join(path, "device"))
			if err != nil {
				t.Fatal(err)
			}
		}

		files := []string{"update_interval", "fan1_input", "temp_input"}

		if index == 0 {
			for channel := range maxSensors {
				files = append(files, fmt.Sprintf("temp%d_input", channel))
			}
		}

		for _, name := range files {
			err = os.WriteFile(filepath.Join(path, name), []byte("50"), 0600)
			if err != nil {
				t.Fatal(err)
			}
		}
	}

	sources := new(discovery).discoverSensors([]Source{{Name: "existing"}}, root)[1:]
	if len(sources) != maxSensors || len(sources) <= maxWorkers {
		t.Fatalf("discovered %d sensors", len(sources))
	}

	if sources[0].Group != sources[1].Group || sources[0].Group != sources[4].Group || sources[0].Group == sources[2].Group || sources[2].Group != sources[3].Group {
		t.Fatal("incorrect physical grouping or family starvation")
	}

	if !strings.HasSuffix(sources[2].Name, "2/fan1_input") || !strings.HasSuffix(sources[3].Name, "2/temp_input") {
		t.Fatal("late device crowded out by earlier channels")
	}

	var result Result

	err := sources[0].observe(t.Context(), &result)
	if !errors.Is(err, ErrInactive) || !strings.Contains(result.Method, "50ms") {
		t.Fatal("missing update interval")
	}
}

func BenchmarkRawTelemetry(b *testing.B) {
	ctx := b.Context()

	sources := new(discovery).discoverSensors(appendTiming(nil), "/sys/class")
	sensors := 0

	for index := range sources {
		if sources[index].nextPoll != nil {
			sensors++
		}
	}

	if sensors == 0 {
		b.Skip("no sensors discovered")
	}

	b.ReportAllocs()

	var (
		registry Registry
		changes  int
		inactive int
		failed   int
	)

	for b.Loop() {
		results := registry.Collect(ctx, sources)

		for index := range results {
			result := &results[index]
			if result.Source.nextPoll == nil {
				continue
			}

			if result.Err == nil {
				changes += result.Samples
			} else if errors.Is(result.Err, ErrInactive) {
				inactive++
			} else {
				failed++
			}
		}

		Clear(results)
	}

	b.ReportMetric(float64(changes)/b.Elapsed().Seconds(), "changes/s")
	b.ReportMetric(100*float64(inactive)/float64(b.N*sensors), "inactive-%")
	b.ReportMetric(100*float64(failed)/float64(b.N*sensors), "failed-%")
}
