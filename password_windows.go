package main

import (
	"context"
	"errors"
	"io"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/coalaura/rngx/internal/pages"
)

func lockPasswords() (pages.Region, error) {
	buffers, err := pages.Allocate(lockedSize)
	if err != nil {
		return nil, err
	}

	err = windows.VirtualLock(uintptr(unsafe.Pointer(&buffers[0])), lockedSize)
	if err != nil {
		buffers.Release()

		return nil, err
	}

	return buffers, nil
}

func unlockPasswords(buffers pages.Region) {
	clear(buffers)
	windows.VirtualUnlock(uintptr(unsafe.Pointer(&buffers[0])), lockedSize)
	buffers.Release()
}

func readCharacter(ctx context.Context, descriptor int, buffer, scratch []byte) (int, error) {
	// os.File.Read buffers UTF-16 input on the Go heap. Read the console
	// directly into the aligned final four bytes of the locked allocation.
	units := (*[2]uint16)(unsafe.Pointer(&scratch[0]))
	defer clear(scratch)

	for index := range units {
		err := ctx.Err()
		if err != nil {
			return 0, err
		}

		var count uint32

		err = windows.ReadConsole(windows.Handle(descriptor), &units[index], 1, &count, nil)
		if err != nil {
			return 0, err
		}

		if count == 0 {
			return 0, io.EOF
		}

		if index == 0 && !utf16.IsSurrogate(rune(units[0])) {
			return utf8.EncodeRune(buffer, rune(units[0])), nil
		}
	}

	character := utf16.DecodeRune(rune(units[0]), rune(units[1]))
	if character == utf8.RuneError {
		return 0, errors.New("invalid UTF-16 in password")
	}

	return utf8.EncodeRune(buffer, character), nil
}
