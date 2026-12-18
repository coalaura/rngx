package provider

import (
	"bytes"
	"context"
	"math"
	"os"
	"strconv"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const (
	activityFloor      = 500 * time.Microsecond
	activityCeiling    = 16 * time.Millisecond
	maxActivityDevices = 4
)

// First two lanes count completions or packets; the other two are
// cumulative service milliseconds or bytes, respectively.
type counters [4]uint64

type activity struct {
	mu       sync.Mutex
	name     string
	group    string
	method   string
	read     func() (counters, error)
	prior    counters
	last     time.Time
	changed  time.Time
	interval time.Duration
	backoff  time.Duration
}

func (probe *activity) source() Source {
	return Source{Name: probe.name, Group: probe.group, Kind: Observation, observe: probe.observe, nextPoll: probe.nextPoll}
}

func (probe *activity) nextPoll() time.Time {
	probe.mu.Lock()
	defer probe.mu.Unlock()

	return probe.last.Add(probe.backoff)
}

func (probe *activity) observe(ctx context.Context, result *Result) error {
	result.Method = probe.method

	if !probe.mu.TryLock() {
		return ErrUnavailable
	}

	defer probe.mu.Unlock()

	err := ctx.Err()
	if err != nil {
		return err
	}

	if time.Since(probe.last) < probe.backoff {
		return ErrInactive
	}

	current, err := probe.read()
	if err != nil {
		probe.last = time.Time{}

		return err
	}

	return probe.update(result, current, time.Now())
}

func (probe *activity) update(result *Result, current counters, now time.Time) error {
	previous := probe.last
	prior := probe.prior

	probe.last = now
	probe.prior = current

	reset := previous.IsZero() || !now.After(previous)

	var delta counters

	for index, value := range current {
		delta[index] = value - prior[index]
		if value < prior[index] || delta[index] > math.MaxInt64 {
			reset = true
		}
	}

	if reset || delta[0]+delta[1] > math.MaxInt64 {
		probe.changed = now
		probe.interval = 0
		probe.backoff = activityFloor

		return ErrInactive
	}

	// Trace the actual burst sizes including idle polls. A timer tick or
	// byte update alone is not evidence of another completed operation.
	if result.trace != nil {
		result.trace(int64(delta[0]+delta[1]), nil)
	}

	if delta[0]|delta[1] == 0 {
		probe.backoff = min(probe.backoff*2, activityCeiling)

		return ErrInactive
	}

	// These are intervals between *observed* changes. Poll spacing bounds
	// the resolution; neither kernel batching nor caching is removed.
	interval := now.Sub(probe.changed)

	var fluctuation time.Duration

	if probe.interval != 0 {
		fluctuation = interval - probe.interval
	}

	result.Data = make([]byte, 0, 7*8)
	result.sample(int64(interval), int64(fluctuation), int64(now.Sub(previous)), int64(delta[0]), int64(delta[1]), int64(delta[2]), int64(delta[3]))

	probe.interval = interval
	probe.changed = now
	probe.backoff = max(activityFloor, probe.backoff/2)

	return nil
}

func appendActivity(sources []Source) []Source {
	for _, probe := range activityDevices() {
		sources = append(sources, probe.source())
	}

	return appendReadLatency(sources)
}

func activityDevices() []*activity {
	probes := make([]*activity, 0, 2*maxActivityDevices)
	probes = discoverActivity(probes, "/sys/block", false)

	return discoverActivity(probes, "/sys/class/net", true)
}

// Keep a single dependency group per family. Even separate controllers,
// paths, NICs and guest devices can share backing storage or traffic.
func discoverActivity(probes []*activity, root string, network bool) []*activity {
	group := "storage"
	identity := "/dev"
	method := "block completions and service ms, change intervals ns"

	if network {
		group = "network"
		identity = "/ifindex"
		method = "rx/tx packets and bytes, change intervals ns"
	}

	names := directory(root)
	seen := make(map[string]bool, 2*maxActivityDevices)
	limit := len(probes) + maxActivityDevices

	for _, name := range names {
		path := root + "/" + name

		key := attribute(path + identity)
		if key == "" || seen[key] {
			continue
		}

		alias := ""
		probe := &activity{name: group + ":" + name, group: group, method: method}

		if network {
			state := attribute(path + "/operstate")
			if name == "lo" || attribute(path+"/type") == "772" || (state != "up" && state != "unknown") {
				continue
			}

			link := attribute(path + "/iflink")
			if link != "" && link != "0" {
				alias = link
			}

			probe.read = networkReader(path, key)
		} else {
			// /sys/block lists whole disks. Exclude software stacks,
			// loopbacks and RAM disks; allow hardware-backed guest disks.
			_, err := os.Stat(path + "/device")
			if err != nil || len(directory(path+"/slaves")) != 0 || attribute(path+"/partition") != "" {
				continue
			}

			alias = attribute(path + "/wwid")

			probe.read = blockReader(path, key)
		}

		if alias != "" && seen[alias] {
			continue
		}

		_, err := probe.read()
		if err != nil {
			continue
		}

		seen[key] = true
		seen[alias] = true

		probes = append(probes, probe)

		if len(probes) == limit {
			break
		}
	}

	return probes
}

func networkReader(path, index string) func() (counters, error) {
	identity := path + "/ifindex"
	stats := path + "/statistics/"
	paths := [...]string{stats + "rx_packets", stats + "tx_packets", stats + "rx_bytes", stats + "tx_bytes"}

	// Each reader belongs to one probe, which serializes access.
	var buffer [32]byte

	return func() (counters, error) {
		var values counters

		for lane, file := range paths {
			value, err := strconv.ParseUint(string(readStat(file, buffer[:])), 10, 64)
			if err != nil {
				return counters{}, ErrUnavailable
			}

			values[lane] = value
		}

		if string(readStat(identity, buffer[:])) != index {
			return counters{}, ErrUnavailable
		}

		return values, nil
	}
}

func blockReader(path, device string) func() (counters, error) {
	identity := path + "/dev"
	stats := path + "/stat"

	// Modern kernels expose up to 17 space-padded fields.
	var buffer [512]byte

	return func() (counters, error) {
		if string(readStat(identity, buffer[:])) != device {
			return counters{}, ErrUnavailable
		}

		return parseBlock(readStat(stats, buffer[:]))
	}
}

func readStat(path string, buffer []byte) []byte {
	file, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil
	}

	count, err := unix.Read(file, buffer)
	unix.Close(file)

	if err != nil || count <= 0 || count == len(buffer) {
		return nil
	}

	return bytes.TrimSpace(buffer[:count])
}

func parseBlock(text []byte) (counters, error) {
	var fields [11]uint64

	index := 0

	for field := range bytes.FieldsSeq(text) {
		value, err := strconv.ParseUint(string(field), 10, 64)
		if err != nil {
			return counters{}, ErrUnavailable
		}

		fields[index] = value
		index++

		if index == len(fields) {
			// Skip merged requests, sectors and the in-flight gauge.
			return counters{fields[0], fields[4], fields[3], fields[7]}, nil
		}
	}

	return counters{}, ErrUnavailable
}
