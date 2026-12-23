package provider

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"
)

// TPM2_GetRandom (no sessions) can return fewer bytes than requested. Each
// command and each response must be a single transaction on the device.
func getRandom(ctx context.Context, device io.ReadWriter, batch *Batch) error {
	command := [12]byte{0x80, 0x01, 0, 0, 0, 12, 0, 0, 0x01, 0x7b, 0, 0}

	var reply [12 + len(batch)]byte

	defer clear(reply[:])

	remaining := batch[:]
	retries := 0

	for len(remaining) > 0 {
		err := ctx.Err()
		if err != nil {
			return err
		}

		binary.BigEndian.PutUint16(command[10:], uint16(len(remaining)))

		count, err := device.Write(command[:])
		if err != nil {
			return err
		}

		if count != len(command) {
			return io.ErrShortWrite
		}

		count, err = device.Read(reply[:])
		if err != nil {
			return err
		}

		if count < 10 || binary.BigEndian.Uint16(reply[:]) != 0x8001 || binary.BigEndian.Uint32(reply[2:]) != uint32(count) {
			return errors.New("invalid TPM 2.0 response header")
		}

		status := binary.BigEndian.Uint32(reply[6:])
		// TPM_RC_YIELDED, TPM_RC_TESTING and TPM_RC_RETRY.
		if status == 0x908 || status == 0x90a || status == 0x922 {
			if retries >= 3 {
				return ErrUnavailable
			}

			retries++
			time.Sleep(time.Millisecond)

			continue
		}

		if status == 0x143 { // TPM_RC_COMMAND_CODE
			return errors.ErrUnsupported
		}

		if status != 0 {
			return fmt.Errorf("TPM2_GetRandom returned 0x%x", status)
		}

		length := count - 12
		if length <= 0 || length > len(remaining) || int(binary.BigEndian.Uint16(reply[10:])) != length {
			return errors.New("invalid TPM 2.0 random data length")
		}

		copy(remaining, reply[12:count])
		remaining = remaining[length:]
	}

	return nil
}
