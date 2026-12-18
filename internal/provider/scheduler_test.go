package provider

import (
	"context"
	"errors"
	"runtime"
	"testing"
	"time"
)

func TestSchedulerCancellation(t *testing.T) {
	want := 4

	if runtime.GOOS == "js" || runtime.GOOS == "wasip1" {
		want--
	}

	sources := appendScheduler(nil)
	if len(sources) != want {
		t.Fatal(sources)
	}

	for _, source := range sources {
		if source.Kind != Observation || source.Group != "cpu-timing" {
			t.Fatal(source)
		}

		ctx, cancel := context.WithCancel(t.Context())

		result := Result{Source: source}
		done := make(chan error, 1)

		result.trace = func(int64, []byte) {
			cancel()
		}

		go func() {
			done <- source.observe(ctx, &result)
		}()

		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) || result.Samples != 1 {
				t.Fatal(source.Name, err, result.Samples)
			}
		case <-time.After(time.Second):
			t.Fatal(source.Name, "worker did not exit")
		}
	}
}
