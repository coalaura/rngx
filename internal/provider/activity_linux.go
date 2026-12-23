package provider

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	maxActivityDevices = 4
	networkRoot        = "/sys/class/net"
)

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
	stats := make(map[attributeID]bool, maxActivityDevices)
	backing := make(map[string]*activity, maxActivityDevices)
	limit := len(probes) + maxActivityDevices
	initial := len(probes)

	for _, name := range names {
		path := root + "/" + name

		key := attribute(path + identity)
		if key == "" || seen[key] {
			continue
		}

		device, _ := filepath.EvalSymlinks(path + "/device")
		if network && device != "" && seen[device] {
			continue
		}

		var (
			alias string
			stat  attributeID
		)

		probe := &activity{name: group + ":" + name, group: group, method: method, device: group + ":" + key}
		probe.labels = []string{"reads", "writes", "read-ms", "write-ms"}

		if network {
			probe.labels = []string{"rx-packets", "tx-packets", "rx-bytes", "tx-bytes"}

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

			stat = attributeIdentity(path + "/stat")
			if stat != (attributeID{}) && stats[stat] {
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
		if err != nil && !errors.Is(err, ErrInactive) {
			continue
		}

		seen[key] = true
		seen[alias] = true
		seen[device] = true

		if !network {
			stats[stat] = true

			// Distinct namespaces and members of a mirror can share a
			// controller or holder without being aliases. Serialize their
			// polls and expose the dependency, retaining each counter set.
			keys := append(directory(path+"/holders"), device)

			for _, key := range keys {
				other := backing[key]
				if other != nil && other.device != probe.device {
					prior := other.device

					for _, member := range probes[initial:] {
						if member.device == prior {
							member.device = probe.device
						}
					}
				}

				backing[key] = probe
			}
		}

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

	failures := 0

	probe.read = func() (counters, error) {
		if request != nil {
			values, err := request(index, name)
			if err == nil {
				failures = 0

				return values, nil
			}

			// Schedule retries like other polls, without sleeping in a worker.
			failures++
			if transientLink(err) && failures < linkAttempts {
				probe.retry = time.Now().Add(activityFloor << (failures - 1))

				return counters{}, ErrInactive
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
			text, err := readStat(file, buffer[:])
			if err != nil {
				return counters{}, err
			}

			value, err := strconv.ParseUint(string(text), 10, 64)
			if err != nil {
				return counters{}, errors.Join(ErrUnavailable, err)
			}

			values[lane] = value
		}

		current, err := readStat(identity, buffer[:])
		if err != nil {
			return counters{}, err
		}

		if string(current) != index {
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
		current, err := readStat(identity, buffer[:])
		if err != nil {
			return counters{}, err
		}

		if string(current) != device {
			return counters{}, ErrUnavailable
		}

		text, err := readStat(stats, buffer[:])
		if err != nil {
			return counters{}, err
		}

		return parseBlock(text)
	}
}

func readStat(path string, buffer []byte) ([]byte, error) {
	file, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}

	count, err := unix.Read(file, buffer)
	unix.Close(file)

	if err != nil {
		return nil, err
	}

	if count <= 0 || count == len(buffer) {
		return nil, io.ErrUnexpectedEOF
	}

	return bytes.TrimSpace(buffer[:count]), nil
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
