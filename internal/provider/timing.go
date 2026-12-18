package provider

import (
	"context"
	"math/bits"
	"runtime"
	"time"
)

func jitter(ctx context.Context, batch *Batch) error {
	var state uint64 = 1

	for index := range len(batch) / 8 {
		start := time.Now()

		for range 1024 {
			state = bits.RotateLeft64(state*0x9e3779b97f4a7c15, 17)
		}

		batch.put(index, time.Since(start).Nanoseconds())
	}

	runtime.KeepAlive(state)

	return ctx.Err()
}

// Walk a cycle of dependent loads over a small or large working set. Cache
// sizes vary; neither the level of cache nor a DRAM miss is guaranteed.
func memoryTiming(size int) func(context.Context, *Batch) error {
	return func(ctx context.Context, batch *Batch) error {
		lines := make([]uint32, size/4)
		mask := uint32(len(lines)/16 - 1)

		// A full-period permutation for power-of-two line counts. Touch each
		// line before measuring to avoid timing lazy page allocation.
		for index := uint32(0); index <= mask; index++ {
			lines[index*16] = ((index*1664525 + 1013904223) & mask) * 16
		}

		var cursor uint32

		for index := range len(batch) / 8 {
			start := time.Now()

			for range 1024 {
				cursor = lines[cursor]
			}

			batch.put(index, time.Since(start).Nanoseconds())
		}

		runtime.KeepAlive(cursor)

		return ctx.Err()
	}
}

func clockDrift(ctx context.Context, batch *Batch) error {
	return compareClocks(ctx, batch, referenceClock)
}

func compareClocks(ctx context.Context, batch *Batch, reference func() (int64, error)) error {
	origin := time.Now()

	base, err := reference()
	if err != nil {
		return err
	}

	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()

	for index := range len(batch) / 8 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}

		current, err := reference()
		if err != nil {
			return err
		}

		batch.put(index, current-base-time.Since(origin).Nanoseconds())
	}

	return nil
}
