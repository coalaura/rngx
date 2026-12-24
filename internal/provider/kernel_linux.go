package provider

import (
	"bytes"
	"math"
	"strconv"
	"time"
)

func (scan *discovery) appendKernelActivity(sources []Source) []Source {
	sources = scan.appendProbe(sources, vmProbe("memory-pages", true, "nr_free_pages", "nr_anon_pages", "nr_dirty", "nr_writeback"))
	sources = scan.appendProbe(sources, vmProbe("memory-paging", false, "pgpgin", "pgpgout", "pgsteal_kswapd", "pgsteal_direct"))
	sources = scan.appendProbe(sources, vmProbe("memory-swap", false, "pswpin", "pswpout"))
	sources = scan.appendProbe(sources, vmProbe("memory-compression", false, "zswpin", "zswpout", "zswpwb"))

	resources := [...]string{"cpu", "memory", "io"}

	for _, resource := range resources {
		path := "/proc/pressure/" + resource
		labels := []string{"some-us", "full-us"}

		// System CPU full stall time is undefined and reported as zero.
		if resource == "cpu" {
			labels = labels[:1]
		}

		var buffer [512]byte

		sources = scan.appendProbe(sources, &activity{
			name:    "pressure-" + resource,
			group:   "pressure",
			method:  "PSI cumulative stalls",
			labels:  labels,
			minimum: 10 * time.Millisecond,
			read: func() (counters, error) {
				text, err := readStat(path, buffer[:])
				if err != nil {
					return counters{}, err
				}

				return pressureTotals(text, len(labels))
			},
		})
	}

	return scan.appendProbe(sources, &activity{
		name:    "softirqs",
		group:   "cpu-timing",
		device:  "kernel-interrupts",
		method:  "per-category softirqs",
		labels:  []string{"timer", "net-rx", "net-tx", "block"},
		minimum: 5 * time.Millisecond,
		read:    softirqReader(),
	})
}

func vmProbe(name string, gauge bool, keys ...string) *activity {
	var buffer [16 << 10]byte

	return &activity{
		name:    name,
		group:   "memory",
		device:  "vmstat",
		method:  "vmstat",
		labels:  keys,
		gauge:   gauge,
		minimum: 20 * time.Millisecond,
		read: func() (counters, error) {
			text, err := readProc("/proc/vmstat", buffer[:])
			if err != nil {
				return counters{}, err
			}

			return vmValues(text, keys)
		},
	}
}

func vmValues(text []byte, keys []string) (counters, error) {
	var (
		values counters
		found  int
	)

	for line := range bytes.Lines(text) {
		name, field, _ := bytes.Cut(line, []byte(" "))

		for index, key := range keys {
			if string(name) != key {
				continue
			}

			value, err := strconv.ParseUint(string(bytes.TrimSpace(field)), 10, 64)
			if err != nil || found&(1<<index) != 0 {
				return counters{}, ErrUnavailable
			}

			found |= 1 << index
			values[index] = value
		}
	}

	if found != 1<<len(keys)-1 {
		return counters{}, ErrUnavailable
	}

	return values, nil
}

func pressureTotals(text []byte, count int) (counters, error) {
	var (
		values counters
		found  int
	)

	for line := range bytes.Lines(text) {
		name, rest, _ := bytes.Cut(line, []byte(" "))
		index := 0

		switch string(name) {
		case "some":
		case "full":
			if count == 1 {
				continue
			}

			index = 1
		default:
			return counters{}, ErrUnavailable
		}

		if found&(1<<index) != 0 {
			return counters{}, ErrUnavailable
		}

		for field := range bytes.FieldsSeq(rest) {
			number, ok := bytes.CutPrefix(field, []byte("total="))
			if !ok {
				continue
			}

			value, err := strconv.ParseUint(string(number), 10, 64)
			if err != nil || found&(1<<index) != 0 {
				return counters{}, ErrUnavailable
			}

			values[index] = value
			found |= 1 << index
		}

		if found&(1<<index) == 0 {
			return counters{}, ErrUnavailable
		}
	}

	if found != 1<<count-1 || values[1] > values[0] {
		return counters{}, ErrUnavailable
	}

	return values, nil
}

func softirqReader() func() (counters, error) {
	buffer := make([]byte, 128<<10)

	var layout string

	return func() (counters, error) {
		text, err := readProc("/proc/softirqs", buffer)
		if err != nil {
			return counters{}, err
		}

		header, rows, _ := bytes.Cut(text, []byte("\n"))
		if layout != "" && string(header) != layout {
			layout = ""

			return counters{}, ErrUnavailable
		}

		if layout == "" {
			layout = string(header)
		}

		return softirqValues(rows, bytes.Count(header, []byte("CPU")))
	}
}

func softirqValues(rows []byte, processors int) (counters, error) {
	var (
		values counters
		found  int
	)

	for line := range bytes.Lines(rows) {
		key, fields, _ := bytes.Cut(line, []byte(":"))

		var lane int

		switch string(bytes.TrimSpace(key)) {
		case "TIMER":
		case "NET_RX":
			lane = 1
		case "NET_TX":
			lane = 2
		case "BLOCK":
			lane = 3
		default:
			continue
		}

		count := 0

		for field := range bytes.FieldsSeq(fields) {
			value, err := strconv.ParseUint(string(field), 10, 32)
			if err != nil || value > math.MaxUint64-values[lane] {
				return counters{}, ErrUnavailable
			}

			values[lane] += value
			count++
		}

		if count != processors || count == 0 || found&(1<<lane) != 0 {
			return counters{}, ErrUnavailable
		}

		found |= 1 << lane
	}

	if found != 15 {
		return counters{}, ErrUnavailable
	}

	return values, nil
}
