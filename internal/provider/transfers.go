package provider

import (
	"context"
	"runtime"
	"sync/atomic"
	"time"
)

const (
	wakeLimit     = 64 * time.Millisecond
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

	resolution, err := wakeResolution(measurementNow)
	if err != nil {
		return err
	}

	timer := time.NewTimer(wakeLimit)
	defer timer.Stop()

	return acquireWakeups(ctx, result, resolution, measurementNow, func(delay time.Duration) error {
		timer.Reset(delay)

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return nil
		}
	})
}

func wakeResolution(clock func() time.Time) (time.Duration, error) {
	previous := clock()
	resolution := wakeLimit

	// A coarse clock may not tick at all during the first few reads.
	for index := range 4096 {
		now := clock()
		if now.Before(previous) {
			return 0, errTimer
		}

		if now.After(previous) {
			resolution = min(resolution, now.Sub(previous))
		}

		previous = now

		if index >= 31 && resolution < wakeLimit {
			break
		}
	}

	if 8*resolution > wakeLimit/(threadSamples+1) {
		return 0, errUnresolved
	}

	return resolution, nil
}

func acquireWakeups(ctx context.Context, result *Result, resolution time.Duration, clock func() time.Time, wait func(time.Duration) error) error {
	// Re-arm from the actual wakeup. A ticker can deliver old deadlines
	// after coalescing, manufacturing a sequence of catch-up samples.
	delay := max(4*time.Microsecond, 8*resolution)

	// Allow two observed wake intervals per sample, including the anchor.
	// Keep the delay fixed: calibration must not generate a jitter pattern.
	start := time.Now()
	budget := min(wakeLimit, max(8*time.Millisecond, 2*(threadSamples+1)*delay))

	wake := func() (time.Duration, error) {
		if time.Since(start)+delay > budget {
			return 0, errWakeBudget
		}

		due := clock().Add(delay)

		err := wait(delay)
		if err != nil {
			return 0, err
		}

		// The channel timestamp describes the scheduled event, not when
		// the goroutine actually ran.
		now := clock()

		err = ctx.Err()
		if err != nil {
			return 0, err
		}

		if time.Since(start) > budget {
			return 0, errWakeBudget
		}

		if now.Before(due) {
			return 0, errUnresolved
		}

		elapsed := delay + min(now.Sub(due), wakeLimit)
		budget = min(wakeLimit, max(budget, 2*(threadSamples+1)*elapsed))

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
