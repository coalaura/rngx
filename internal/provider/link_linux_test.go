package provider

import (
	"encoding/binary"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestLinkStats(t *testing.T) {
	order := binary.NativeEndian
	reply := make([]byte, linkHeader+12+36)
	order.PutUint32(reply, uint32(len(reply)))
	order.PutUint16(reply[4:], unix.RTM_NEWLINK)
	order.PutUint32(reply[8:], linkSequence)
	order.PutUint32(reply[20:], 17)

	attributes := reply[linkHeader:]
	order.PutUint16(attributes, 9)
	order.PutUint16(attributes[2:], unix.IFLA_IFNAME)
	copy(attributes[4:], "eth0")
	order.PutUint16(attributes[12:], 36)
	order.PutUint16(attributes[14:], unix.IFLA_STATS64)

	expected := counters{1<<40 + 1, 2, 1<<50 + 3, 4}

	for index, value := range expected {
		order.PutUint64(attributes[16+index*8:], value)
	}

	values, err := parseLink(reply, 17, "eth0")
	if err != nil || values != expected {
		t.Fatal(values, err)
	}

	reject := func(data []byte) {
		t.Helper()

		_, err := parseLink(data, 17, "eth0")
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("accepted malformed link %x", data)
		}
	}

	for length := range len(reply) {
		order.PutUint32(reply, uint32(length))
		reject(reply[:length])
	}

	order.PutUint32(reply, uint32(len(reply)))
	offsets := []int{0, 4, 8, 20, linkHeader, linkHeader + 4, linkHeader + 8, linkHeader + 12, linkHeader + 14}

	for _, offset := range offsets {
		reply[offset] ^= 0xff
		reject(reply)
		reply[offset] ^= 0xff
	}

	duplicate := append(reply, attributes[12:]...)
	order.PutUint32(duplicate, uint32(len(duplicate)))
	reject(duplicate)
}

func TestNetworkFallback(t *testing.T) {
	path := t.TempDir()
	fixture(t, path, map[string]string{"ifindex": "2", "statistics/rx_packets": "9", "statistics/tx_packets": "8", "statistics/rx_bytes": "7", "statistics/tx_bytes": "6"})

	calls := 0

	request := func(index uint32, name string) (counters, error) {
		calls++

		if index != 2 || name != "test" {
			t.Fatal(index, name)
		}

		if calls == 1 {
			return counters{1, 2, 3, 4}, nil
		}

		return counters{}, unix.EPERM
	}

	probe := new(activity)
	probe.useNetwork(path, "test", 2, request)

	values, err := probe.read()
	if err != nil || values != (counters{1, 2, 3, 4}) {
		t.Fatal(values, err)
	}

	probe.last = time.Now()

	for range 2 {
		values, err = probe.read()
		if err != nil || values != (counters{9, 8, 7, 6}) || calls != 2 || !probe.last.IsZero() || !strings.Contains(probe.method, "sysfs") {
			t.Fatal(values, err, calls, probe.method)
		}
	}

	fixture(t, path, map[string]string{"statistics/rx_bytes": "18446744073709551616"})

	_, err = probe.read()
	if !errors.Is(err, ErrUnavailable) {
		t.Fatal("accepted invalid sysfs counter")
	}
}

func TestNetworkAliases(t *testing.T) {
	root := t.TempDir()
	fields := map[string]string{"ifindex": "3", "iflink": "2", "operstate": "up", "type": "1", "statistics/rx_packets": "1", "statistics/tx_packets": "2", "statistics/rx_bytes": "3", "statistics/tx_bytes": "4"}
	fixture(t, root+"/alias", fields)

	delete(fields, "iflink")
	fields["ifindex"] = "2"
	fields["device/id"] = "nic"
	fixture(t, root+"/eth0", fields)

	delete(fields, "device/id")
	fields["ifindex"] = "4"
	fixture(t, root+"/shared", fields)

	err := os.Symlink(root+"/eth0/device", root+"/shared/device")
	if err != nil {
		t.Fatal(err)
	}

	fields["ifindex"] = "5"
	fields["bridge/id"] = "bridge"
	fixture(t, root+"/br0", fields)

	probes := discoverActivity(nil, root, true)
	if len(probes) != 1 || probes[0].name != "network:eth0" {
		t.Fatal(probes)
	}
}
