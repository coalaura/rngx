package provider

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync/atomic"
	"time"
)

const (
	wakeLimit     = 64 * time.Millisecond
	spinLimit     = 65536
	transferBatch = 4
	transferLimit = 12 * time.Millisecond
	transferSpins = 8
	stoppedTurn   = ^uint32(0)
)

// Keep unrelated writes off the contested line, including on machines
// with 128-byte lines. Thread affinity and physical placement are unknown.
type ownership struct {
	_    [128]byte
	turn atomic.Uint32
	_    [128]byte
}

type transferWait struct {
	deadline  time.Time
	remaining int
}

var (
	errTransferStart    = fmt.Errorf("%w: cache peer startup failed", ErrInactive)
	errTransferSpins    = fmt.Errorf("%w: cache spin budget exhausted", ErrInactive)
	errTransferSchedule = fmt.Errorf("%w: cache scheduling contention", ErrInactive)
)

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

// Each side has one slow-path budget for the entire acquisition. Normal
// handoffs need only the atomic load loop. Never reset a sample's clock.
func (budget *transferWait) wait(ctx context.Context, line *ownership, turn uint32) error {
	for !line.await(turn) {
		err := ctx.Err()
		if err != nil {
			return err
		}

		if line.turn.Load() == stoppedTurn || !time.Now().Before(budget.deadline) {
			return errTransferSchedule
		}

		if budget.remaining == 0 {
			return errTransferSpins
		}

		budget.remaining--
		runtime.Gosched()
	}

	return nil
}

func (line *ownership) peer(ctx context.Context, ready chan<- struct{}) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if !line.turn.CompareAndSwap(0, 1) {
		return errTransferStart
	}

	close(ready)

	// Complete one untimed exchange after both locked threads are live.
	startup := transferWait{deadline: time.Now().Add(transferLimit), remaining: 64}

	err := startup.wait(ctx, line, 2)
	if err != nil || !line.turn.CompareAndSwap(2, 3) {
		return errTransferStart
	}

	budget := transferWait{deadline: time.Now().Add(transferLimit), remaining: transferSpins}

	for turn := uint32(4); turn <= 2*threadSamples*transferBatch+2; turn += 2 {
		err = budget.wait(ctx, line, turn)
		if err != nil {
			return err
		}

		if !line.turn.CompareAndSwap(turn, turn+1) {
			return errTransferSchedule
		}
	}

	return nil
}

func (line *ownership) start(ctx context.Context, ready <-chan struct{}) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(transferLimit):
		return errTransferStart
	case <-ready:
	}

	if !line.turn.CompareAndSwap(1, 2) {
		return errTransferStart
	}

	startup := transferWait{deadline: time.Now().Add(transferLimit), remaining: 64}

	err := startup.wait(ctx, line, 3)
	if err != nil {
		return errTransferStart
	}

	return nil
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
		return errTransferSchedule
	}

	defer beginWorkload()()

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	method, read := counter()
	result.Method = method + ", atomic ownership round trip"
	result.multiplier = transferBatch

	var line ownership

	ready := make(chan struct{})
	done := make(chan error, 1)

	go func() {
		failure := line.peer(ctx, ready)
		if failure != nil {
			line.turn.Store(stoppedTurn)
		}

		done <- failure
	}()

	err = line.start(ctx, ready)
	if err == nil {
		err = line.measure(ctx, result, read)
	}

	line.turn.Store(stoppedTurn)
	peerErr := <-done

	if errors.Is(err, errTimer) {
		return err
	}

	if ctx.Err() != nil {
		return ctx.Err()
	}

	if peerErr != nil && (err == nil || errors.Is(err, errTransferSchedule)) {
		return peerErr
	}

	return err
}

func (line *ownership) measure(ctx context.Context, result *Result, read func() uint64) error {
	turn := uint32(3)
	budget := transferWait{deadline: time.Now().Add(transferLimit), remaining: transferSpins}

	return measureDeltas(ctx, result, threadSamples, func() (int64, error) {
		before := read()

		for range transferBatch {
			if !line.turn.CompareAndSwap(turn, turn+1) {
				return 0, errTransferSchedule
			}

			err := budget.wait(ctx, line, turn+2)
			if err != nil {
				return 0, err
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
