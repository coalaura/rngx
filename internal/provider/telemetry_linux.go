package provider

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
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
	group    string
	minimum  time.Duration
	interval time.Duration
	last     time.Time
	changed  time.Time
	digest   [32]byte
}

type candidate struct {
	path     string
	group    string
	interval time.Duration
	rank     int
}

var sensorFamilies = []string{"energy", "power", "in", "curr", "fan", "temp", "voltage", "current", "charge", "capacity"}

func (probe *sensor) observe(ctx context.Context, result *Result) error {
	result.Method = "sensor change, interval " + probe.interval.String()

	err := ctx.Err()
	if err != nil {
		return err
	}

	if time.Since(probe.last) < probe.interval {
		return ErrInactive
	}

	return probe.read(result)
}

func (probe *sensor) nextPoll() time.Time {
	return probe.last.Add(probe.interval)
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

	// Retain only an equality check across calls, not the reading.
	var encoded [8]byte

	binary.LittleEndian.PutUint64(encoded[:], uint64(value))
	// Assessment includes baseline and unchanged readings as well.
	if result.trace != nil {
		result.trace(value, nil)
	}

	digest := sha256.Sum256(encoded[:])
	clear(encoded[:])

	previous := probe.last
	probe.last = end

	if previous.IsZero() {
		probe.minimum = probe.interval
		probe.changed = end
		probe.digest = digest

		return ErrInactive
	}

	// Cached or coarsely quantized readings can change much less often
	// than the advertised rate. Back off until a distinct value appears,
	// then approach the device floor again on consecutive changes.
	if digest == probe.digest {
		ceiling := max(probe.minimum, 250*time.Millisecond)
		probe.interval = min(2*probe.interval, ceiling)

		return ErrInactive
	}

	result.sample(end.Sub(probe.changed).Nanoseconds(), value, end.Sub(previous).Nanoseconds(), end.Sub(start).Nanoseconds())
	probe.digest = digest
	probe.changed = end
	probe.interval = max(probe.minimum, probe.interval/2)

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
	return discoverSensors(sources, "/sys/class")
}

func sensorGroup(path string) string {
	device, err := filepath.EvalSymlinks(filepath.Join(path, "device"))
	if err != nil {
		device, err = filepath.EvalSymlinks(path)
		if err != nil {
			device = path
		}
	}

	return "telemetry:" + device
}

// Keep only the best maxSensors candidates per family. Rank by channel
// number within the physical device, counting aliases together. A late
// device's first channel can displace an early device's last channel.
func addCandidate(family []candidate, path, name, group string, interval time.Duration) []candidate {
	rank := 0

	for index := range family {
		if family[index].group == group {
			rank++
		}
	}

	index := len(family)

	for index > 0 && family[index-1].rank > rank {
		index--
	}

	if index == maxSensors {
		return family
	}

	if len(family) == maxSensors {
		family = family[:maxSensors-1]
	}

	item := candidate{path: filepath.Join(path, name), group: group, interval: interval, rank: rank}

	return slices.Insert(family, index, item)
}

func discoverSensors(sources []Source, root string) []Source {
	// Round-robin across families so many temperature probes cannot
	// crowd out energy counters, fans or battery measurements.
	families := make(map[string][]candidate, len(sensorFamilies))
	classes := []string{"powercap", "power_supply", "hwmon", "thermal"}

	for _, class := range classes {
		base := filepath.Join(root, class)

		for _, device := range directory(base) {
			path := filepath.Join(base, device)
			group := sensorGroup(path)
			interval, _ := strconv.ParseUint(attribute(path+"/update_interval"), 10, 32)
			delay := max(time.Duration(interval)*time.Millisecond, time.Millisecond)

			for _, name := range directory(path) {
				family := sensorFamily(name)
				if !slices.Contains(sensorFamilies, family) {
					continue
				}

				families[family] = addCandidate(families[family], path, name, group, delay)
			}
		}
	}

	limit := len(sources) + maxSensors

	for index := range maxSensors {
		for _, family := range sensorFamilies {
			if index < len(families[family]) && len(sources) < limit {
				item := &families[family][index]

				if family == "energy" || family == "power" {
					probe := powerProbe(item.path, family, family == "power", item.path)
					probe.minimum = item.interval
					probe.group = item.group

					sources = append(sources, probe.source())

					continue
				}

				probe := &sensor{path: item.path, group: item.group, interval: item.interval}
				sources = append(sources, Source{Name: probe.path, Group: probe.group, Kind: Observation, observe: probe.observe, nextPoll: probe.nextPoll})
			}
		}
	}

	return sources
}
