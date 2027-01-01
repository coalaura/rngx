//go:build !windows

package main

import (
	"context"
	"errors"
	"io"

	"golang.org/x/sys/unix"

	"github.com/coalaura/rngx/internal/pages"
)

func lockPasswords() (pages.Region, error) {
	buffers, err := pages.Allocate(lockedSize)
	if err != nil {
		return nil, err
	}

	err = unix.Mlock(buffers)
	if err == nil {
		err = excludeFromDump(buffers)
	}

	if err != nil {
		buffers.Release()

		return nil, err
	}

	return buffers, nil
}

func unlockPasswords(buffers pages.Region) {
	clear(buffers)

	// Unmapping releases the page lock.
	buffers.Release()
}

func readCharacter(ctx context.Context, descriptor int, buffer, _ []byte) (int, error) {
	poll := []unix.PollFd{{Fd: int32(descriptor), Events: unix.POLLIN}}

	for {
		err := ctx.Err()
		if err != nil {
			return 0, err
		}

		ready, err := unix.Poll(poll, 100)
		if errors.Is(err, unix.EINTR) || err == nil && ready == 0 {
			continue
		}

		if err != nil {
			return 0, err
		}

		count, err := unix.Read(descriptor, buffer[:1])
		if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) {
			continue
		}

		if count == 0 && err == nil {
			return 0, io.EOF
		}

		return count, err
	}
}
