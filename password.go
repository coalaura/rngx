package main

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"os"
	"unicode/utf8"

	"golang.org/x/term"
)

const (
	maxPassword   = 1023
	passwordSpace = maxPassword + utf8.UTFMax
	// Leave room for one UTF-16 surrogate pair on Windows.
	lockedSize = 2*passwordSpace + 4
)

func promptPassword(ctx context.Context, buffers []byte) (password []byte, err error) {
	descriptor := int(os.Stdin.Fd())

	// Keep echo disabled across both reads. ReadPassword grows a heap
	// slice and can leave earlier copies behind when it reallocates.
	state, err := term.MakeRaw(descriptor)
	if err != nil {
		return nil, fmt.Errorf("--encrypt requires a terminal on stdin: %w", err)
	}

	defer func() {
		restoreErr := term.Restore(descriptor, state)
		if restoreErr != nil {
			err = errors.Join(err, fmt.Errorf("restore terminal: %w", restoreErr))
		}
	}()

	scratch := buffers[2*passwordSpace:]

	password, err = readPassword(ctx, descriptor, "Password: ", buffers[:passwordSpace], scratch)
	if err != nil {
		return nil, err
	}

	confirmation, err := readPassword(ctx, descriptor, "Confirm password: ", buffers[passwordSpace:2*passwordSpace], scratch)
	if err != nil {
		return nil, err
	}

	match := subtle.ConstantTimeCompare(password, confirmation)
	clear(confirmation)

	if match != 1 {
		return nil, errors.New("passwords do not match")
	}

	return password, ctx.Err()
}

func readPassword(ctx context.Context, descriptor int, prompt string, buffer, scratch []byte) ([]byte, error) {
	_, err := fmt.Fprint(os.Stderr, prompt)
	if err != nil {
		return nil, err
	}

	defer fmt.Fprint(os.Stderr, "\r\n")

	var (
		length   int
		overflow bool
	)

	for {
		err = ctx.Err()
		if err != nil {
			return nil, err
		}

		count, err := readCharacter(ctx, descriptor, buffer[length:], scratch)
		if err != nil {
			return nil, err
		}

		switch buffer[length] {
		case '\r', '\n':
			if overflow {
				return nil, fmt.Errorf("password exceeds %d bytes", maxPassword)
			}

			if length == 0 {
				return nil, errors.New("password cannot be empty")
			}

			return buffer[:length], nil
		case 3, 4, 26: // Ctrl+C, Ctrl+D, Ctrl+Z
			return nil, context.Canceled
		case '\b', 127:
			_, size := utf8.DecodeLastRune(buffer[:length])
			length -= size
		case 21: // Ctrl+U
			clear(buffer[:length])
			length = 0
			overflow = false
		case 0:
			return nil, errors.New("password cannot contain NUL")
		default:
			if length+count > maxPassword {
				// Consume the entire line with echo off, even on overflow.
				overflow = true
			} else {
				length += count
			}
		}
	}
}
