package provider

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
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

type sensorDevice struct {
	class, group string
}

type attributeID struct {
	device, inode uint64
}

var sensorFamilies = []string{"energy", "power", "in", "curr", "fan", "temp", "voltage", "current", "charge", "capacity"}

func (probe *sensor) observe(ctx context.Context, result *Result) error {
	result.technique = "sensor change"
	result.pollInterval = probe.interval
	result.Method = result.technique + ", interval " + probe.interval.String()

	err := ctx.Err()
	if err != nil {
		return err
	}

	if time.Since(probe.last) < probe.interval {
		return errBackoff
	}

	return probe.read(result)
}

func (probe *sensor) nextPoll() time.Time {
	return probe.last.Add(probe.interval)
}

func (probe *sensor) read(result *Result) error {
	start := time.Now()
	text, err := readAttribute(probe.path)
	end := time.Now()

	if err != nil {
		return err
	}

	value, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return errMeasurement
	}

	// Retain only an equality check across calls, not the reading.
	var encoded [8]byte

	binary.LittleEndian.PutUint64(encoded[:], uint64(value))

	// Assessment includes baseline and unchanged readings as well.
	if result.trace != nil {
		result.traceAt = end
		result.trace(value, nil)
	}

	digest := sha256.Sum256(encoded[:])
	clear(encoded[:])

	previous := probe.last
	probe.last = end

	if previous.IsZero() || previous.Before(result.windowStart) {
		if previous.IsZero() {
			probe.minimum = probe.interval
		}

		probe.changed = end
		probe.digest = digest

		return errBaseline
	}

	// Cached or coarsely quantized readings can change much less often
	// than the advertised rate. Back off until a distinct value appears,
	// then approach the device floor again on consecutive changes.
	if digest == probe.digest {
		probe.interval = sensorBackoff(probe.interval, probe.minimum)

		return errUnchanged
	}

	result.sample(end.Sub(probe.changed).Nanoseconds(), value, end.Sub(previous).Nanoseconds(), end.Sub(start).Nanoseconds())
	probe.digest = digest
	probe.changed = end
	probe.interval = max(probe.minimum, probe.interval/2)

	return nil
}

func directory(path string) []string {
	names, _ := directoryNames(path)

	return names
}

func directoryNames(path string) ([]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}

	defer file.Close()

	names, err := file.Readdirnames(256)
	slices.Sort(names)

	if errors.Is(err, io.EOF) {
		err = nil
	}

	return names, err
}

func backingDevice(path string) string {
	device, err := filepath.EvalSymlinks(filepath.Join(path, "device"))
	if err == nil {
		return device
	}

	parent := filepath.Dir(path)

	switch filepath.Base(parent) {
	case "hwmon", "power_supply":
		return filepath.Dir(parent)
	}

	return path
}

// Only translate the standard single-channel bridges when hwmon is
// attached directly to the exporting class device. Sibling drivers on
// the same bus may use the same labels and channel numbers independently.
func bridgedAttribute(class, name string) string {
	switch class {
	case "thermal":
		if name == "temp1_input" {
			return "temp"
		}
	case "power_supply":
		switch name {
		case "temp1_input":
			return "temp"
		case "in0_input":
			return "voltage_now"
		case "curr1_input":
			return "current_now"
		case "power1_input":
			return "power_now"
		}
	}

	return ""
}

func attributeIdentity(path string) attributeID {
	var stat unix.Stat_t

	err := unix.Stat(path, &stat)
	if err != nil {
		return attributeID{}
	}

	return attributeID{device: uint64(stat.Dev), inode: uint64(stat.Ino)}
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

func (scan *discovery) discoverSensors(sources []Source, root string) []Source {
	// Round-robin across families so many temperature probes cannot
	// crowd out energy counters, fans or battery measurements.
	families := make(map[string][]candidate, len(sensorFamilies))
	classes := []string{"powercap", "power_supply", "thermal", "hwmon"}
	devices := make(map[string]sensorDevice)
	seen := make(map[attributeID]bool, maxSensors)
	before := len(scan.issues)

	for _, class := range classes {
		base := filepath.Join(root, class)

		names, err := directoryNames(base)
		if err != nil {
			if !os.IsNotExist(err) {
				scan.failed("", "telemetry:", err)
			}

			continue
		}

		for _, device := range names {
			path := filepath.Join(base, device)

			canonical, err := filepath.EvalSymlinks(path)
			if err != nil {
				scan.failed("", "telemetry:", err)

				continue
			}

			backing := backingDevice(canonical)
			if backing == root {
				backing = canonical
			}

			parent := devices[backing]
			group := "telemetry:" + backing

			if parent.group != "" {
				group = parent.group
			} else if class == "powercap" && backing == canonical && strings.Contains(device, ":") {
				// Nested domains share a package, not a counter.
				packageID, domain, _ := strings.Cut(device, ":")
				zone, _, _ := strings.Cut(domain, ":")

				group = "telemetry:" + filepath.Join(base, packageID+":"+zone)
			}

			devices[canonical] = sensorDevice{class: class, group: group}
			interval, _ := strconv.ParseUint(attribute(path+"/update_interval"), 10, 32)
			delay := max(time.Duration(interval)*time.Millisecond, time.Millisecond)

			attributes, err := directoryNames(path)
			if err != nil {
				scan.failed("", "telemetry:", err)

				continue
			}

			for _, name := range attributes {
				family := sensorFamily(name)
				if !slices.Contains(sensorFamilies, family) {
					continue
				}

				identity := attributeIdentity(filepath.Join(path, name))
				if identity.inode == 0 || seen[identity] {
					continue
				}

				seen[identity] = true

				if class == "hwmon" {
					alias := bridgedAttribute(parent.class, name)
					if alias != "" && seen[attributeIdentity(filepath.Join(backing, alias))] {
						continue
					}
				}

				families[family] = addCandidate(families[family], path, name, group, delay)
			}
		}
	}

	if len(families) == 0 && len(scan.issues) == before {
		scan.failed("", "telemetry:", os.ErrNotExist)
	}

	limit := len(sources) + maxSensors

	for index := range maxSensors {
		for _, family := range sensorFamilies {
			if index < len(families[family]) && len(sources) < limit {
				item := &families[family][index]

				if family == "energy" || family == "power" {
					probe := powerProbe(item.path, family, family == "power", item.path)
					probe.minimum = item.interval
					probe.telemetry = true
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
