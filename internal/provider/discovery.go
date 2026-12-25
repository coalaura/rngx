package provider

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"runtime"
	"slices"
	"strconv"
	"syscall"
	"time"
)

type DiscoveryIssue struct {
	Collector string `json:"collector"`
	Reason    string `json:"reason"`
}

type discovery struct {
	issues []DiscoveryIssue
}

var (
	errAPI            = fmt.Errorf("%w: API unavailable", ErrUnavailable)
	errMeasurement    = fmt.Errorf("%w: invalid measurement", ErrUnavailable)
	errDeviceIdle     = fmt.Errorf("%w: inactive device", ErrUnavailable)
	errInitialization = fmt.Errorf("%w: initialization failed", ErrUnavailable)
)

func (scan *discovery) failed(name, group string, err error) {
	label, _ := measurement(name, group)

	issue := DiscoveryIssue{Collector: label, Reason: discoveryReason(err)}
	if !slices.Contains(scan.issues, issue) {
		scan.issues = append(scan.issues, issue)
	}
}

func (scan *discovery) sources() []Source {
	sources := make([]Source, 0, maxWorkers+maxSensors)
	sources = appendCPU(sources)

	if runtime.GOOS == "linux" && runtime.GOARCH == "arm64" && len(sources) == 0 {
		scan.failed("rndr", "cpu-rng", errors.ErrUnsupported)
		scan.failed("rndrrs", "cpu-rng", errors.ErrUnsupported)
	}

	sources = appendTiming(sources)

	if runtime.GOMAXPROCS(0) < 2 || runtime.NumCPU() < 2 {
		scan.failed("cache-transfer", "cpu-timing", errors.ErrUnsupported)
	}

	sources = scan.appendSystem(sources)
	sources = scan.appendDevices(sources)

	for index := range sources {
		source := &sources[index]
		if source.disabled != nil {
			scan.failed(source.Name, source.Group, source.disabled)
		}
	}

	return sources
}

func DiscoverWithDiagnostics(ctx context.Context) ([]Source, []DiscoveryIssue) {
	discoverOnce.Do(func() {
		go func() {
			var scan discovery

			discovered = scan.sources()
			discoveryIssues = scan.issues
			close(discoveryDone)
		}()
	})

	select {
	case <-discoveryDone:
		return slices.Clone(discovered), slices.Clone(discoveryIssues)
	case <-ctx.Done():
		return fallbackCPU(), []DiscoveryIssue{{Collector: "discovery", Reason: Rejection(ctx.Err())}}
	case <-time.After(collectionTimeout):
		return fallbackCPU(), []DiscoveryIssue{{Collector: "discovery", Reason: "timeout"}}
	}
}

func discoveryReason(err error) string {
	switch {
	case errors.Is(err, fs.ErrPermission):
		return "permission denied"
	case errors.Is(err, errAPI), errors.Is(err, syscall.ENOSYS):
		return "API unavailable"
	case unsupported(err), errors.Is(err, syscall.ENODEV):
		return "unsupported hardware"
	case errors.Is(err, fs.ErrNotExist):
		return "interface missing"
	case errors.Is(err, errDeviceIdle), errors.Is(err, ErrInactive):
		return "inactive device"
	case errors.Is(err, errInitialization):
		return "initialization failed"
	case errors.Is(err, errBusy), errors.Is(err, syscall.EBUSY), errors.Is(err, syscall.EAGAIN):
		return "resource contention"
	case errors.Is(err, errDWMLayout):
		return "unexpected DWM timing structure size"
	case errors.Is(err, errDWMClock):
		return "QPC counter or frequency unavailable"
	case errors.Is(err, errDWMMissing):
		return "missing vblank QPC timestamp"
	case errors.Is(err, errDWMFuture):
		return "vblank QPC timestamp after query"
	case errors.Is(err, errDWMStale):
		return "vblank QPC timestamp over one second old"
	case errors.Is(err, errDWMComposition):
		return "composition QPC missing, stale or future; refresh only"
	case errors.Is(err, ErrUnavailable), errors.Is(err, strconv.ErrRange), errors.Is(err, strconv.ErrSyntax):
		return "invalid measurement"
	default:
		return "initialization failed"
	}
}

func initializeGraphics(read func() error) error {
	for attempt := 0; ; attempt++ {
		err := read()
		if err == nil || attempt == 2 {
			return err
		}

		transient := errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EBUSY)
		if !transient && !errors.Is(err, errInitialization) && !errors.Is(err, errMeasurement) {
			return err
		}

		// Give composition or scanout a chance to publish a fresh frame.
		time.Sleep(16 * time.Millisecond)
	}
}
