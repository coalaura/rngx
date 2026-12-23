package provider

import (
	"errors"
	"testing"
	"time"
	"unsafe"
)

func TestPressureTotals(t *testing.T) {
	text := "some avg10=1.00 avg60=2.00 avg300=0.10 total=48291\nfull avg10=0.00 total=81\n"

	values, err := pressureTotals([]byte(text), 2)
	if err != nil || values != (counters{48291, 81}) {
		t.Fatal(values, err)
	}

	values, err = pressureTotals([]byte(text), 1)
	if err != nil || values != (counters{48291}) {
		t.Fatal("included undefined CPU full duration", values, err)
	}

	bad := []string{"some total=1", "some total=1 total=2\nfull total=0", "some total=1\nfull total=3", "some total=1\nsome total=2\nfull total=0", "some total=-1\nfull total=1", "some avg10=1\nsome total=2\nfull total=0"}

	for _, input := range bad {
		_, err = pressureTotals([]byte(input), 2)
		if !errors.Is(err, ErrUnavailable) {
			t.Fatal("accepted invalid PSI", input)
		}
	}
}

func TestDetailedSoftirqs(t *testing.T) {
	rows := " TIMER: 5 7\n NET_RX: 3 6\n NET_TX: 0 2\n BLOCK: 0 42\n RCU: 20 30\n"

	values, err := softirqValues([]byte(rows), 2)
	if err != nil || values != (counters{12, 9, 2, 42}) {
		t.Fatal(values, err)
	}

	invalid := []string{rows + "BLOCK: 1 1", rows[:21], rows + "TIMER: 1", "TIMER: -4 5\n" + rows}

	for _, text := range invalid {
		_, err := softirqValues([]byte(text), 2)
		if !errors.Is(err, ErrUnavailable) {
			t.Fatal("accepted incomplete or repeated CPU columns", text)
		}
	}

	_, err = softirqValues([]byte(rows), 3)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatal("accepted CPU layout mismatch")
	}
}

func TestVMStatSelection(t *testing.T) {
	keys := []string{"pgpgin", "pgpgout", "pgsteal_kswapd", "pgsteal_direct"}
	text := "pgsteal_anon 5\npgpgout 8\npgsteal_direct 14\npgpgin 3\npgsteal_kswapd 17\n"

	values, err := vmValues([]byte(text), keys)
	if err != nil || values != (counters{3, 8, 17, 14}) {
		t.Fatal(values, err)
	}

	bad := []string{text + "pgpgin 99\n", text + "pgpgout foo\n", "pgpgin 4\n", text[:len(text)-3]}

	for _, input := range bad {
		_, err = vmValues([]byte(input), keys)
		if !errors.Is(err, ErrUnavailable) {
			t.Fatal("accepted incomplete vmstat", input)
		}
	}
}

func TestGPUBusy(t *testing.T) {
	root := t.TempDir()
	read := gpuReader(root)

	fixture(t, root, map[string]string{"gpu_busy_percent": "42", "power/runtime_status": "active"})

	values, err := read()
	if err != nil || values != (counters{42}) {
		t.Fatal(values, err)
	}

	fixture(t, root, map[string]string{"gpu_busy_percent": "101"})

	_, err = read()
	if err == nil {
		t.Fatal("out-of-range busy reading")
	}

	fixture(t, root, map[string]string{"gpu_busy_percent": "40", "power/runtime_status": "suspended"})

	_, err = read()
	if err == nil {
		t.Fatal("read suspended GPU")
	}
}

func TestDRMScanout(t *testing.T) {
	point := crtcSequence{id: 7, active: 1, sequence: 1 << 35, stamp: 1 << 40}
	if unsafe.Sizeof(point) != 24 || unsafe.Sizeof(cardResources{}) != 64 {
		t.Fatal("DRM ioctl layout mismatch")
	}

	values, err := scanoutValues(point, 7, point.stamp+10)
	if err != nil || values != (counters{1 << 35, 1 << 40}) {
		t.Fatal(values, err)
	}

	times := []int64{point.stamp - 1, point.stamp + int64(2*time.Second)}

	for _, now := range times {
		_, err = scanoutValues(point, 7, now)
		if !errors.Is(err, ErrUnavailable) {
			t.Fatal("accepted future or stale vblank")
		}
	}

	_, err = scanoutValues(point, 8, point.stamp)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatal("accepted different CRTC")
	}

	point.active = 0

	_, err = scanoutValues(point, 7, point.stamp)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatal("accepted inactive CRTC")
	}
}
