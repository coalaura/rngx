//go:build amd64 || linux

package provider

import (
	"context"
	"encoding/binary"
	"errors"
	"runtime"
)

const instructionAttempts = 1024

func instruction(supported bool, read func() (uint64, bool)) func(context.Context, *Batch) error {
	return func(ctx context.Context, batch *Batch) error {
		if !supported {
			return errors.ErrUnsupported
		}

		for index := range len(batch) / 8 {
			for attempt := 1; ; attempt++ {
				err := ctx.Err()
				if err != nil {
					return err
				}

				value, valid := read()
				if valid {
					binary.LittleEndian.PutUint64(batch[index*8:], value)

					break
				}

				if attempt == instructionAttempts {
					return ErrUnavailable
				}

				runtime.Gosched()
			}
		}

		return nil
	}
}
