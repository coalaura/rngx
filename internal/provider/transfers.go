package provider

import (
	"context"
	"runtime"
	"sync/atomic"
	"time"
)

const (
	wakeBudget    = 16 * time.Millisecond
	spinLimit     = 65536
	transferBatch = 4
)

// Keep unrelated writes off the contested line, including on machines
// with 128-byte lines. Thread affinity and physical placement are unknown.
type ownership struct {
	_    [128]byte
	turn atomic.Uint32
	_    [128]byte
}

func (line *ownership) await(turn uint32) bool {
	for range spinLimit {
		current := line.turn.Load()
		if current == turn {
			return true
		}

		if current > turn {
			return false
		}
	}

	return false
}

// Allow dispatch of the other locked thread before timing starts.
func (line *ownership) start(ctx context.Context) bool {
	until := time.Now().Add(2 * time.Millisecond)

	for range 64 {
		if line.await(1) {
			return true
		}

		if ctx.Err() != nil || time.Now().After(until) {
			return false
		}

		runtime.Gosched()
	}

	return false
}

func appendTransfers(sources []Source) []Source {
	sources = append(sources, Source{Name: "timer-wakeup", Group: "cpu-timing", Kind: Observation, observe: timerWakeup})

	if runtime.GOMAXPROCS(0) > 1 && runtime.NumCPU() > 1 {
		sources = append(sources, Source{Name: "cache-transfer", Group: "cpu-timing", Kind: Observation, observe: cacheTransfer})
	}

	return sources
}

func cacheTransfer(ctx context.Context, result *Result) error {
	err := ctx.Err()
	if err != nil {
		return err
	}

	if runtime.GOMAXPROCS(0) < 2 {
		return ErrInactive
	}

	defer beginWorkload()()

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	method, read := counter()
	result.Method = method + ", atomic ownership round trip"
	result.multiplier = transferBatch

	var line ownership

	done := make(chan struct{})

	go func() {
		defer close(done)

		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		if !line.turn.CompareAndSwap(0, 1) {
			return
		}

		// During startup the waiting goroutine may still be parked.
		for range 16 {
			if line.await(2) || line.turn.Load() > 2 {
				break
			}
		}

		for turn := uint32(2); turn <= 2*threadSamples*transferBatch+2; turn += 2 {
			if !line.await(turn) || !line.turn.CompareAndSwap(turn, turn+1) {
				return
			}
		}
	}()

	defer func() {
		line.turn.Store(^uint32(0))
		<-done
	}()

	runtime.Gosched()

	if !line.start(ctx) || !line.turn.CompareAndSwap(1, 2) || !line.await(3) {
		err = ctx.Err()
		if err != nil {
			return err
		}

		return ErrInactive
	}

	turn := uint32(3)

	return measureDeltas(ctx, result, threadSamples, func() (int64, error) {
		before := read()

		for range transferBatch {
			if !line.turn.CompareAndSwap(turn, turn+1) || !line.await(turn+2) {
				return 0, ErrInactive
			}

			turn += 2
		}

		after := read()
		if after < before {
			return 0, errTimer
		}

		return int64(after - before), nil
	})
}

func timerWakeup(ctx context.Context, result *Result) error {
	err := ctx.Err()
	if err != nil {
		return err
	}

	defer beginWorkload()()

	result.Method = timerName + ", wakeup error change"

	start := measurementNow()
	previous := start
	resolution := time.Duration(1<<63 - 1)

	for range 32 {
		now := measurementNow()
		if now.Before(previous) {
			return errTimer
		}

		if now.After(previous) {
			resolution = min(resolution, now.Sub(previous))
		}

		previous = now
	}

	if resolution > time.Microsecond {
		return errUnresolved
	}

	// Re-arm from the actual wakeup. A ticker can deliver old deadlines
	// after coalescing, manufacturing a sequence of catch-up samples.
	delay := max(4*time.Microsecond, 8*resolution)

	timer := time.NewTimer(wakeBudget)
	defer timer.Stop()

	wake := func() (time.Duration, error) {
		due := measurementNow().Add(delay)
		timer.Reset(delay)

		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-timer.C:
		}

		// The channel timestamp describes the scheduled event, not when
		// the goroutine actually ran.
		now := measurementNow()
		if now.Before(due) || now.Sub(start) > wakeBudget {
			return 0, errUnresolved
		}

		result.traceAt = now

		return now.Sub(due), nil
	}

	return wakeChanges(ctx, result, resolution, wake)
}

func wakeChanges(ctx context.Context, result *Result, resolution time.Duration, wake func() (time.Duration, error)) error {
	prior, err := wake()
	if err != nil {
		return err
	}

	// Difference away fixed overshoot and discard sub-resolution changes.
	return measureDeltas(ctx, result, threadSamples, func() (int64, error) {
		current, err := wake()
		if err != nil {
			return 0, err
		}

		change := max(current, prior) - min(current, prior)
		prior = current

		return change.Truncate(resolution).Nanoseconds(), nil
	})
}
