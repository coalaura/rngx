package provider

import (
	"errors"
	"testing"
)

func TestRenderOnlyGraphics(t *testing.T) {
	root := t.TempDir()
	path := root + "/renderD128/device"
	fixture(t, path, map[string]string{"gpu_busy_percent": "0", "power/runtime_status": "active"})

	var scan discovery

	sources := scan.appendGraphics(nil, root)
	if len(sources) != 1 || sources[0].Name != "gpu:renderD128" || len(scan.issues) != 1 || scan.issues[0].Collector != "display" {
		t.Fatal(sources, scan.issues)
	}

	fixture(t, path, map[string]string{"gpu_busy_percent": "101"})

	_, err := sources[0].burst.read()
	if !errors.Is(err, errMeasurement) {
		t.Fatal(err)
	}

	fixture(t, path, map[string]string{"power/runtime_status": "suspended"})

	_, err = sources[0].burst.read()
	if !errors.Is(err, errDeviceIdle) {
		t.Fatal("attempted suspended GPU", err)
	}

	if len(scan.appendGraphics(nil, root)) != 0 {
		t.Fatal("discovered suspended GPU")
	}
}
