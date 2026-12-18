package provider

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

type sensor struct {
	path     string
	interval time.Duration
	last     time.Time
	value    int64
}

var sensorFamilies = []string{"energy", "power", "in", "curr", "fan", "temp", "voltage", "current", "charge", "capacity"}

func (probe *sensor) observe(ctx context.Context, result *Result) error {
	result.Method = "sensor change, interval " + probe.interval.String()

	if time.Since(probe.last) < probe.interval {
		return ErrInactive
	}

	first := probe.last.IsZero()
	err := probe.read(result)

	if !first || !errors.Is(err, ErrInactive) || probe.interval > 5*time.Millisecond {
		return err
	}

	select {
	case <-time.After(probe.interval):
		return probe.read(result)
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (probe *sensor) read(result *Result) error {
	start := time.Now()
	text := attribute(probe.path)
	end := time.Now()

	if text == "" {
		return ErrUnavailable
	}

	value, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return errors.New("invalid sensor value")
	}

	previous := probe.last
	old := probe.value

	probe.last = end
	probe.value = value

	if previous.IsZero() || old == value {
		return ErrInactive
	}

	result.sample(old, value, end.Sub(previous).Nanoseconds(), end.Sub(start).Nanoseconds())

	return nil
}

func directory(path string) []string {
	file, err := os.Open(path)
	if err != nil {
		return nil
	}

	defer file.Close()

	names, _ := file.Readdirnames(256)
	slices.Sort(names)

	return names
}

func sensorFamily(name string) string {
	switch name {
	case "temp", "capacity":
		return name
	case "energy_uj":
		return "energy"
	}

	prefix, suffix, _ := strings.Cut(name, "_")

	switch suffix {
	case "input", "average", "now", "avg":
		return strings.TrimRight(prefix, "0123456789")
	}

	return ""
}

func appendSensors(sources []Source) []Source {
	// Round-robin across families so many temperature probes cannot
	// crowd out energy counters, fans or battery measurements.
	families := make(map[string][]sensor, len(sensorFamilies))
	classes := []string{"powercap", "power_supply", "hwmon", "thermal"}

	for _, class := range classes {
		base := "/sys/class/" + class

		for _, device := range directory(base) {
			path := filepath.Join(base, device)
			interval, _ := strconv.ParseUint(attribute(path+"/update_interval"), 10, 32)

			for _, name := range directory(path) {
				family := sensorFamily(name)
				if !slices.Contains(sensorFamilies, family) || len(families[family]) >= maxSources {
					continue
				}

				delay := time.Duration(interval) * time.Millisecond

				if interval == 0 && name != "energy_uj" {
					delay = 250 * time.Millisecond
				}

				probe := sensor{path: filepath.Join(path, name), interval: max(delay, 2*time.Millisecond)}
				families[family] = append(families[family], probe)
			}
		}
	}

	for index := range maxSources {
		for _, family := range sensorFamilies {
			if index < len(families[family]) && len(sources) < maxSources {
				probe := &families[family][index]
				sources = append(sources, Source{Name: probe.path, Group: "telemetry", Kind: Observation, observe: probe.observe})
			}
		}
	}

	return sources
}
