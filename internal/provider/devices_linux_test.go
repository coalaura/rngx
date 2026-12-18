package provider

import (
	"bytes"
	"encoding/binary"
	"testing"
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
	drivers := []string{"", "none", "tpm-rng-0", "virtio_rng.0"}

	for _, driver := range drivers {
		source := hardwareSource(driver)
		if source.Kind == Physical {
			t.Errorf("driver %q qualified for physical output", driver)
		}
	}
}
