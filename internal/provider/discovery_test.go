package provider

import (
	"errors"
	"fmt"
	"io/fs"
	"testing"
	"testing/synctest"
)

func TestDiscoveryDiagnostics(t *testing.T) {
	var scan discovery

	failures := map[error]string{
		errors.ErrUnsupported: "unsupported hardware",
		errAPI:                "API unavailable",
		fs.ErrPermission:      "permission denied",
		errMeasurement:        "invalid measurement",
		errDeviceIdle:         "inactive device",
		errors.New("private"): "initialization failed",
	}

	for failure, reason := range failures {
		err := fmt.Errorf("private path: %w", failure)

		scan.failed("gpu:private", "graphics", err)
		scan.failed("gpu:another", "graphics", err)

		issue := scan.issues[len(scan.issues)-1]
		if issue.Collector != "gpu" || issue.Reason != reason {
			t.Fatal(issue)
		}
	}

	if len(scan.issues) != len(failures) {
		t.Fatal(scan.issues)
	}
}

func TestBoundedInitialization(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		calls := 0

		err := initializeGraphics(func() error {
			calls++
			if calls < 3 {
				return errMeasurement
			}

			return nil
		})

		if err != nil || calls != 3 {
			t.Fatal(calls, err)
		}

		cases := map[error]int{errDeviceIdle: 1, fs.ErrPermission: 1, errAPI: 1, errInitialization: 3}

		for failure, attempts := range cases {
			calls = 0

			err = initializeGraphics(func() error {
				calls++

				return failure
			})

			if !errors.Is(err, failure) || calls != attempts {
				t.Fatal(calls, err)
			}
		}
	})
}
