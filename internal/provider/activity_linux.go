package provider

import (
	"bytes"
	"context"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const (
	activityFloor      = 500 * time.Microsecond
	activityCeiling    = 16 * time.Millisecond
	maxActivityDevices = 4
	networkRoot        = "/sys/class/net"
)

// First two lanes count completions or packets; the other two are
// cumulative service milliseconds or bytes, respectively.
type counters [4]uint64

type activity struct {
	mu       sync.Mutex
	name     string
	group    string
	device   string
	method   string
	read     func() (counters, error)
	prior    counters
	last     time.Time
	changed  time.Time
	interval time.Duration
	backoff  time.Duration
}

func (probe *activity) source() Source {
	return Source{Name: probe.name, Group: probe.group, Kind: Observation, observe: probe.observe, nextPoll: probe.nextPoll, pollKey: probe.device, bursts: true}
}

func (probe *activity) nextPoll() time.Time {
	probe.mu.Lock()
	defer probe.mu.Unlock()

	return probe.last.Add(probe.backoff)
}

func (probe *activity) observe(ctx context.Context, result *Result) error {
	if !probe.mu.TryLock() {
		return ErrUnavailable
	}

	defer probe.mu.Unlock()

	result.Method = probe.method

	err := ctx.Err()
	if err != nil {
		return err
	}

	if time.Since(probe.last) < probe.backoff {
		return ErrInactive
	}

	current, err := probe.read()
	result.Method = probe.method

	if err != nil {
		probe.last = time.Time{}

		return err
	}

	err = ctx.Err()
	if err != nil {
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
	if delta[0]|delta[1] == 0 {
		if result.trace != nil {
			result.trace(0, nil)
		}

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

	if result.Samples >= maxPolls {
		return ErrInactive
	}

	if result.Data == nil {
		result.Data = make([]byte, 0, 7*8)
	}

	result.sample(int64(interval), int64(fluctuation), int64(now.Sub(previous)), int64(delta[0]), int64(delta[1]), int64(delta[2]), int64(delta[3]))

	if result.trace != nil {
		result.trace(int64(delta[0]+delta[1]), result.Data[len(result.Data)-7*8:])
	}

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

	return discoverActivity(probes, networkRoot, true)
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

	if network {
		names = networkOrder(root, names)
	}

	seen := make(map[string]bool, 2*maxActivityDevices)
	limit := len(probes) + maxActivityDevices
	initial := len(probes)

	for _, name := range names {
		path := root + "/" + name

		key := attribute(path + identity)
		if key == "" || seen[key] {
			continue
		}

		device, _ := filepath.EvalSymlinks(path + "/device")
		if device != "" && seen[device] {
			continue
		}

		alias := ""
		probe := &activity{name: group + ":" + name, group: group, method: method, device: group + ":" + key}

		if network {
			index, err := strconv.ParseUint(key, 10, 31)
			if err != nil || index == 0 || !usableLink(path, name) {
				continue
			}

			if device == "" {
				target, _ := filepath.EvalSymlinks(path)
				if strings.Contains(target, "/virtual/net/") || attribute(path+"/tun_flags") != "" {
					// Use a single virtual endpoint only as a last resort.
					if len(probes) != initial {
						continue
					}

					probe.method += ", virtual"
				}
			}

			link := attribute(path + "/iflink")
			if link != "" && link != "0" {
				alias = link
			}

			var request func(uint32, string) (counters, error)

			if root == networkRoot {
				request = linkStats
			}

			probe.useNetwork(path, name, uint32(index), request)
		} else {
			// /sys/block lists whole disks. Exclude software stacks,
			// loopbacks and RAM disks; allow hardware-backed guest disks.
			if device == "" || len(directory(path+"/slaves")) != 0 || attribute(path+"/partition") != "" {
				continue
			}

			alias = attribute(path + "/wwid")
			if alias == "" {
				alias = attribute(path + "/device/wwid")
			}

			if alias != "" {
				alias = "wwid:" + alias
				probe.device = group + ":" + alias
			}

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
		seen[device] = true

		probes = append(probes, probe)

		if len(probes) == limit {
			break
		}
	}

	return probes
}

// Prefer backed devices over virtual views, even if an alias sorts first.
// Keep usable guest endpoints (including veth with an external peer).
func networkOrder(root string, names []string) []string {
	ordered := make([]string, 0, len(names))
	virtual := names[:0]

	for _, name := range names {
		_, err := os.Stat(root + "/" + name + "/device")
		if err == nil {
			ordered = append(ordered, name)
		} else {
			virtual = append(virtual, name)
		}
	}

	return append(ordered, virtual...)
}

func usableLink(path, name string) bool {
	state := attribute(path + "/operstate")
	if name == "lo" || attribute(path+"/type") == "772" || (state != "up" && state != "unknown") {
		return false
	}

	for _, entry := range directory(path) {
		if entry == "bridge" || entry == "bonding" || strings.HasPrefix(entry, "lower_") {
			return false
		}
	}

	return true
}

func (probe *activity) useNetwork(path, name string, index uint32, request func(uint32, string) (counters, error)) {
	fallback := networkReader(path, strconv.FormatUint(uint64(index), 10))

	method := probe.method
	probe.method = method + ", rtnetlink stats64"

	probe.read = func() (counters, error) {
		if request != nil {
			values, err := request(index, name)
			if err == nil {
				return values, nil
			}
		}

		// Do not keep probing a blocked socket or mix the two acquisition
		// methods across a delta. The next valid read is a new baseline.
		probe.method = method + ", sysfs"
		probe.last = time.Time{}
		probe.read = fallback

		return fallback()
	}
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

		if index < len(fields) {
			fields[index] = value
		}

		index++
	}

	if index != 11 && index != 15 && index != 17 {
		return counters{}, ErrUnavailable
	}

	// Skip merged requests, sectors and the in-flight gauge.
	return counters{fields[0], fields[4], fields[3], fields[7]}, nil
}
