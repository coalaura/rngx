package provider

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"testing"
	"time"
)

type testTPM struct {
	bytes.Buffer
	requests []uint16
}

func (device *testTPM) Write(command []byte) (int, error) {
	requested := binary.BigEndian.Uint16(command[10:])
	device.requests = append(device.requests, requested)

	return len(command), nil
}

func (device *testTPM) Read(reply []byte) (int, error) {
	return device.Buffer.Read(reply[:44])
}

func TestTPMShortReplies(t *testing.T) {
	var (
		device testTPM
		batch  Batch
	)

	header := []byte{0x80, 1, 0, 0, 0, 44, 0, 0, 0, 0, 0, 32}

	device.Buffer.Write(header)
	device.Buffer.Write(bytes.Repeat([]byte{1}, 32))
	device.Buffer.Write(header)
	device.Buffer.Write(bytes.Repeat([]byte{2}, 32))

	err := getRandom(t.Context(), &device, &batch)
	if err != nil {
		t.Fatal(err)
	}

	if len(device.requests) != 2 || device.requests[0] != 64 || device.requests[1] != 32 || batch[31] != 1 || batch[32] != 2 {
		t.Fatalf("incorrect partial TPM reads: %v", device.requests)
	}

	header[11] = 31

	device.Buffer.Write(header)
	device.Buffer.Write(bytes.Repeat([]byte{3}, 32))

	err = getRandom(t.Context(), &device, &batch)
	if err == nil || batch[0] != 1 {
		t.Fatal("accepted inconsistent TPM reply size")
	}
}

func TestProxyDrivers(t *testing.T) {
	drivers := []string{"", "none", "tpm-rng-0", "virtio_rng.0", "hw_random", "unknown", "stm32-rng-proxy", "rdseed"}

	for _, driver := range drivers {
		source := hardwareSource(driver)
		if source.Kind == Physical {
			t.Errorf("driver %q qualified for physical output", driver)
		}
	}
}

func TestSensorUpdates(t *testing.T) {
	probe := sensor{path: t.TempDir() + "/fan1_input", interval: time.Second}

	var result Result

	write := func(value string) {
		err := os.WriteFile(probe.path, []byte(value), 0600)
		if err != nil {
			t.Fatal(err)
		}
	}

	write("1000\n")

	err := probe.observe(t.Context(), &result)
	if !errors.Is(err, ErrInactive) {
		t.Fatal(err)
	}

	write("1020")

	err = probe.observe(t.Context(), &result)
	if !errors.Is(err, ErrInactive) || result.Samples != 0 {
		t.Fatal("polled before sensor update interval")
	}

	probe.last = probe.last.Add(-probe.interval)

	err = probe.observe(t.Context(), &result)
	if err != nil || result.Samples != 1 || binary.LittleEndian.Uint64(result.Data[8:]) != 1020 {
		t.Fatal("missing update")
	}

	write("oops")

	err = probe.read(&result)
	if err == nil || result.Samples != 1 {
		t.Fatal("malformed sensor data accepted")
	}
}
