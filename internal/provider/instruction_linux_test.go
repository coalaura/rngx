package provider

import (
	"context"
	"encoding/binary"
	"errors"
	"testing"
)

func TestARMDiscovery(t *testing.T) {
	calls := 0

	random := func() (uint64, bool) {
		calls++

		return 0, calls%2 == 0
	}

	reseed := func() (uint64, bool) {
		return 1234, true
	}

	vector := [][2]uintptr{{16, hwcap2RNG}, {atHwcap2, hwcap2RNG >> 1}}

	sources := appendARM(nil, vector, random, reseed)
	if len(sources) != 0 || calls != 0 {
		t.Fatal("advertised without HWCAP2_RNG")
	}

	vector[1][1] |= hwcap2RNG

	sources = appendARM(nil, vector, random, reseed)
	if len(sources) != 2 || calls != 0 || sources[0].Name != "rndr" || sources[1].Name != "rndrrs" {
		t.Fatal(sources, calls)
	}

	for index, source := range sources {
		if source.Kind != Supplemental || source.Group != "cpu-rng" {
			t.Fatal(source)
		}

		var batch Batch

		before := calls

		err := source.Read(t.Context(), &batch)
		if err != nil || calls-before != (1-index)*2*len(batch)/8 || binary.LittleEndian.Uint64(batch[:]) != uint64(1234*index) {
			t.Fatal(err, calls, batch)
		}

		// A successful status is necessary but insufficient: stuck
		// words must still trigger the ordinary hardware quarantine.
		var state history

		err = state.collect(t.Context(), &Result{Source: source})
		if !errors.Is(err, ErrQuarantined) {
			t.Fatal(source.Name, err)
		}
	}
}

func TestInstructionFailure(t *testing.T) {
	var (
		attempts int
		batch    Batch
	)

	read := instruction(true, func() (uint64, bool) {
		attempts++

		return 99, false
	})

	err := read(t.Context(), &batch)
	if !errors.Is(err, ErrUnavailable) || attempts != instructionAttempts || batch != (Batch{}) {
		t.Fatal(err, attempts, batch)
	}

	ctx, cancel := context.WithCancel(t.Context())

	read = instruction(true, func() (uint64, bool) {
		cancel()

		attempts++

		return 1, false
	})

	err = read(ctx, &batch)
	if !errors.Is(err, context.Canceled) || attempts != instructionAttempts+1 {
		t.Fatal(err, attempts)
	}
}
