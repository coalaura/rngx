package provider

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSystemStat(t *testing.T) {
	text := "cpu 90 23\nintr 43 2 3\nctxt 299\nprocesses 5\nsoftirq 655 2 3\n"

	values, err := parseSystem([]byte(text))
	if err != nil || values != (counters{43, 655, 299, 5}) {
		t.Fatalf("stat: %v %v", values, err)
	}

	invalid := []string{text + "ctxt 1\n", text[:26], "intr -1\n" + text}

	for _, input := range invalid {
		_, err = parseSystem([]byte(input))
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("accepted %q", input)
		}
	}
}

func TestPerfRecord(t *testing.T) {
	var data [24]byte

	order := binary.NativeEndian
	order.PutUint64(data[:], 4567)
	order.PutUint64(data[8:], 150)

	invalid := []uint64{0, 149, 151}

	for _, running := range invalid {
		order.PutUint64(data[16:], running)

		_, err := parseEvent(data[:])
		if !errors.Is(err, ErrInactive) {
			t.Fatalf("running %d: %v", running, err)
		}
	}

	order.PutUint64(data[16:], 150)

	count, err := parseEvent(data[:])
	if err != nil || count != 4567 {
		t.Fatalf("event: %d %v", count, err)
	}

	_, err = parseEvent(data[:23])
	if !errors.Is(err, ErrUnavailable) {
		t.Fatal("short event")
	}
}

func TestPowerSources(t *testing.T) {
	root := t.TempDir()

	files := map[string]string{
		"cpufreq/policy0/scaling_cur_freq":  "2600000",
		"cpufreq/policy0/stats/total_trans": "35",
		"cpu0/cpuidle/state0/time":          "56565",
		"cpu0/cpuidle/state0/usage":         "9",
		"powercap/package/energy_uj":        "9834",
		"power_supply/battery/power_now":    "-400",
	}

	for name, text := range files {
		path := filepath.Join(root, name)

		err := os.MkdirAll(filepath.Dir(path), 0700)
		if err != nil {
			t.Fatal(err)
		}

		err = os.WriteFile(path, []byte(text+"\n"), 0600)
		if err != nil {
			t.Fatal(err)
		}
	}

	var scan discovery

	sources := scan.discoverSensors(scan.appendPower(nil, root), root)

	expected := map[string]counters{
		"frequency:policy0":                      {2600000},
		"transitions:policy0":                    {35},
		"idle:state0":                            {56565, 9},
		root + "/powercap/package/energy_uj":     {9834},
		root + "/power_supply/battery/power_now": {1<<62 - 400},
	}

	for _, source := range sources {
		values, err := source.burst.read()
		if err != nil || expected[source.Name] != values {
			t.Fatalf("%s: %v %v", source.Name, values, err)
		}

		delete(expected, source.Name)
	}

	if len(expected) != 0 {
		t.Fatalf("missing %v", expected)
	}
}

func BenchmarkPowerTelemetry(b *testing.B) {
	sources := new(discovery).discoverSensors(nil, "/sys/class")

	for _, source := range sources {
		if source.burst != nil {
			benchmarkSystem(b, []Source{source})
		}
	}
}
