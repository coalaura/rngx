package provider

import (
	"context"
	"errors"
	"runtime"

	"golang.org/x/sys/cpu"
)

func rdseed() (value uint64, valid bool)

func rdrand() (value uint64, valid bool)

func appendCPU(sources []Source) []Source {
	return append(sources,
		Source{Name: "rdseed", Group: "cpu-rng", Kind: Physical, Read: instruction(cpu.X86.HasRDSEED, rdseed)},
		Source{Name: "rdrand", Group: "cpu-rng", Kind: Generated, Read: instruction(cpu.X86.HasRDRAND, rdrand)},
	)
}

func instruction(supported bool, read func() (uint64, bool)) func(context.Context, *Batch) error {
	return func(ctx context.Context, batch *Batch) error {
		if !supported {
			return ErrUnavailable
		}

		for index := range len(batch) / 8 {
			for attempt := 0; ; attempt++ {
				value, valid := read()
				if valid {
					batch.put(index, int64(value))

					break
				}

				if attempt >= 1023 {
					return errors.New("instruction retry limit reached")
				}

				err := ctx.Err()
				if err != nil {
					return err
				}

				runtime.Gosched()
			}
		}

		return nil
	}
}
