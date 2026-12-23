package provider

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"

	"golang.org/x/sys/unix"
)

const executable = "/proc/self/exe"

// Measure only the cached read path. Do not fall back to blocking I/O,
// modify access times, evict pages, or search for user files to sample.
func appendReadLatency(sources []Source) []Source {
	return append(sources, cachedSource(checkExecutable()))
}

func cachedSource(reason error) Source {
	source := Source{Name: "storage:cached-read", Group: "storage", Kind: Observation, observe: readLatency}

	if reason == nil {
		return source
	}

	failure := fmt.Errorf("%w: cached executable: %w", ErrUnavailable, reason)

	if unsupported(reason) {
		source.disabled = failure
		source.observe = unsupportedObservation

		return source
	}

	var lock sync.Mutex

	first := true

	source.observe = func(ctx context.Context, result *Result) error {
		err := ctx.Err()
		if err != nil {
			return err
		}

		if !lock.TryLock() {
			return errBusy
		}

		defer lock.Unlock()

		if first {
			first = false
			result.attempted = false // Reporting the discovery probe, not a fresh read.

			return failure
		}

		if reason != nil {
			reason = checkExecutable()
			if reason != nil {
				return fmt.Errorf("%w: cached executable: %w", ErrUnavailable, reason)
			}
		}

		return readLatency(ctx, result)
	}

	return source
}

func unsupportedObservation(ctx context.Context, _ *Result) error {
	err := ctx.Err()
	if err != nil {
		return err
	}

	return errors.ErrUnsupported
}

func checkExecutable() error {
	var stat unix.Stat_t

	err := unix.Stat(executable, &stat)
	if err != nil {
		return fmt.Errorf("stat: %w", err)
	}

	if stat.Mode&unix.S_IFMT != unix.S_IFREG || unix.Major(uint64(stat.Dev)) == 0 {
		return fmt.Errorf("%w: requires a regular file on a block device", errors.ErrUnsupported)
	}

	var filesystem unix.Statfs_t

	err = unix.Statfs(executable, &filesystem)
	if err != nil {
		return fmt.Errorf("statfs: %w", err)
	}

	if filesystem.Type != unix.EXT4_SUPER_MAGIC && filesystem.Type != unix.XFS_SUPER_MAGIC {
		return fmt.Errorf("%w: filesystem %#x (requires ext4 or XFS)", errors.ErrUnsupported, filesystem.Type)
	}

	file, err := openExecutable()
	if err != nil {
		return fmt.Errorf("open NOATIME: %w", err)
	}

	defer unix.Close(file)

	err = cachedRead(file, make([]byte, 1))
	if err != nil {
		return fmt.Errorf("preadv2 NOWAIT: %w", err)
	}

	return nil
}

func openExecutable() (int, error) {
	return unix.Open(executable, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOATIME, 0)
}

func cachedRead(file int, buffer []byte) error {
	count, err := unix.Preadv2(file, [][]byte{buffer}, 0, unix.RWF_NOWAIT)
	if err != nil {
		return err
	}

	if count != len(buffer) {
		return io.ErrUnexpectedEOF
	}

	return nil
}

func readLatency(ctx context.Context, result *Result) error {
	err := ctx.Err()
	if err != nil {
		return err
	}

	file, err := openExecutable()
	if err != nil {
		return fmt.Errorf("%w: open NOATIME: %w", ErrUnavailable, err)
	}

	defer unix.Close(file)

	method, read := counter()
	result.Method = method + ", cached executable preadv2 NOWAIT"

	buffer := make([]byte, 1)

	var failure error

	err = measureChecked(ctx, result, read, cachedSamples, func() bool {
		failure = cachedRead(file, buffer)

		return failure == nil
	})

	if failure != nil {
		return fmt.Errorf("%w: preadv2 NOWAIT: %w", err, failure)
	}

	return err
}
