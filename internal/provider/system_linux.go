package provider

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
)

func (scan *discovery) appendNative(sources []Source) []Source {
	sources = scan.appendUsage(sources)
	sources = scan.appendKernelActivity(sources)
	sources = scan.appendProbe(sources, &activity{
		name:   "interrupts",
		device: "kernel-interrupts",
		group:  "cpu-timing",
		method: "/proc/stat, interrupt and scheduler deltas",
		labels: []string{"irq", "softirq", "switches", "forks"},
		read:   procReader(),
	})

	sources = scan.appendPower(sources, "/sys/devices/system/cpu")

	return scan.appendPerformance(sources)
}

func procReader() func() (counters, error) {
	// procfs can split an otherwise complete stat file across reads.
	buffer := make([]byte, 128<<10)

	return func() (counters, error) {
		text, err := readSystemStat(buffer)
		if err != nil {
			return counters{}, err
		}

		return parseSystem(text)
	}
}

func readSystemStat(buffer []byte) ([]byte, error) {
	return readProc("/proc/stat", buffer)
}

func readProc(path string, buffer []byte) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}

	defer file.Close()

	count, err := io.ReadFull(file, buffer)
	if err == nil {
		return nil, io.ErrShortBuffer
	}

	if !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, err
	}

	return buffer[:count], nil
}

func parseSystem(text []byte) (counters, error) {
	var values counters

	keys := [...]string{"intr ", "softirq ", "ctxt ", "processes "}
	found := 0

	for line := range bytes.Lines(text) {
		for index, key := range keys {
			if !bytes.HasPrefix(line, []byte(key)) {
				continue
			}

			field, _, _ := bytes.Cut(bytes.TrimSpace(line[len(key):]), []byte(" "))

			value, err := strconv.ParseUint(string(field), 10, 64)
			if err != nil || found&(1<<index) != 0 {
				return counters{}, ErrUnavailable
			}

			values[index] = value
			found |= 1 << index
		}
	}

	if found != 15 {
		return counters{}, ErrUnavailable
	}

	return values, nil
}

func powerProbe(name, label string, gauge bool, paths ...string) *activity {
	labels := []string{label}

	if len(paths) == 2 {
		labels = append(labels, "entries")
	}

	return &activity{
		name:   name,
		group:  "cpu-timing",
		method: strings.Join(paths, ", ") + " deltas",
		labels: labels,
		gauge:  gauge,
		read: func() (counters, error) {
			var (
				values counters
				buffer [32]byte
			)

			for index, path := range paths {
				text, err := readStat(path, buffer[:])
				if err != nil {
					return counters{}, err
				}

				if label == "power" {
					// Battery current direction can make power_now negative.
					value, err := strconv.ParseInt(string(text), 10, 63)
					if err != nil {
						return counters{}, err
					}

					values[index] = uint64(value + 1<<62)

					continue
				}

				value, err := strconv.ParseUint(string(text), 10, 63)
				if err != nil {
					return counters{}, err
				}

				values[index] = value
			}

			return values, nil
		},
	}
}

func (scan *discovery) appendPower(sources []Source, root string) []Source {
	// Sample representative policies rather than every logical CPU.
	policies := directory(root + "/cpufreq")
	if len(policies) == 0 {
		policies = []string{"cpu0"}
	}

	selected := 0

	for _, policy := range policies[:min(len(policies), 8)] {
		path := root + "/cpufreq/" + policy

		if policy == "cpu0" {
			path = root + "/cpu0/cpufreq"
		}

		before := len(sources)

		frequency := path + "/cpuinfo_cur_freq"
		if attribute(frequency) == "" {
			frequency = path + "/scaling_cur_freq"
		}

		sources = scan.appendProbe(sources, powerProbe("frequency:"+policy, "kHz", true, frequency))
		sources = scan.appendProbe(sources, powerProbe("transitions:"+policy, "transitions", false, path+"/stats/total_trans"))

		if len(sources) > before {
			selected++
		}

		if selected == 2 {
			break
		}
	}

	for index := range 4 {
		state := "state" + strconv.Itoa(index)
		path := root + "/cpu0/cpuidle/" + state

		sources = scan.appendProbe(sources, powerProbe("idle:"+state, "residency-us", false, path+"/time", path+"/usage"))
	}

	return sources
}
