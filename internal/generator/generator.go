// Package generator separates direct conditioned output from seeded expansion.
package generator

import (
	"context"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/coalaura/rngx/internal/provider"
)

const (
	seedSize       = 48
	requestSize    = 64 << 10
	reseedInterval = 1 << 20
)

type Generator struct {
	Sources []provider.Source
	Report  func(provider.Source, error)
}

var ErrNoPhysical = errors.New("no healthy physical source available")

func (generator Generator) Secure(ctx context.Context, output io.Writer, count int64) error {
	if count <= 0 {
		return nil
	}

	results := provider.Collect(ctx, generator.Sources)

	err := ctx.Err()
	if err != nil {
		return err
	}

	if generator.Report != nil {
		for index := range results {
			generator.Report(results[index].Source, results[index].Err)
		}
	}

	return expand(ctx, output, count, results, rand.Reader)
}

// Physical consumes fresh batches for each digest. Drop failed sources for
// the rest of the request, including any with a stalled read still in flight.
func (generator Generator) Physical(ctx context.Context, output io.Writer, count int64) error {
	sources := make([]provider.Source, 0, len(generator.Sources))

	for _, source := range generator.Sources {
		if source.Kind == provider.Physical {
			sources = append(sources, source)
		}
	}

	previous := make(map[string]provider.Batch, len(sources))

	for count > 0 {
		results := provider.Collect(ctx, sources)

		err := ctx.Err()
		if err != nil {
			return err
		}

		sources = sources[:0]

		for index := range results {
			result := &results[index]
			last, seen := previous[result.Source.Name]

			if result.Err == nil && seen && result.Data == last {
				result.Err = errors.New("repeated random batch")
			}

			if generator.Report != nil && (!seen || result.Err != nil) {
				generator.Report(result.Source, result.Err)
			}

			if result.Err == nil {
				previous[result.Source.Name] = result.Data
				sources = append(sources, result.Source)
			}
		}

		if len(sources) == 0 {
			return ErrNoPhysical
		}

		block := condition(results, true)
		length := min(count, int64(len(block)))

		err = write(output, block[:length])
		if err != nil {
			return err
		}

		count -= length
	}

	return nil
}

func expand(ctx context.Context, output io.Writer, count int64, results []provider.Result, random io.Reader) error {
	var material [seedSize + 2*32]byte

	defer clear(material[:])

	_, err := io.ReadFull(random, material[:seedSize])
	if err != nil {
		return fmt.Errorf("OS randomness: %w", err)
	}

	physical := condition(results, true)
	supplemental := condition(results, false)

	copy(material[seedSize:], physical[:])
	copy(material[seedSize+32:], supplemental[:])

	seed, err := hkdf.Key(sha256.New, material[:], nil, "rngx/hmac-drbg/v1", seedSize)
	if err != nil {
		return err
	}

	var state drbg

	state.instantiate(seed)
	clear(seed)

	defer clear(state.key[:])
	defer clear(state.value[:])

	buffer := make([]byte, min(count, requestSize))
	defer clear(buffer)

	remaining := int64(reseedInterval)

	for count > 0 {
		err = ctx.Err()
		if err != nil {
			return err
		}

		if remaining == 0 {
			_, err = io.ReadFull(random, material[:seedSize])
			if err != nil {
				return fmt.Errorf("OS reseed: %w", err)
			}

			state.update(material[:seedSize])
			remaining = reseedInterval
		}

		length := min(count, remaining, requestSize)
		state.generate(buffer[:length])

		err = write(output, buffer[:length])
		if err != nil {
			return err
		}

		remaining -= length
		count -= length
	}

	return nil
}

// Domain separation and length prefixes bind each fixed-width batch to its
// source. No entropy estimate is added across potentially related sources.
func condition(results []provider.Result, physical bool) [32]byte {
	digest := sha3.New256()

	if physical {
		digest.Write([]byte("rngx/physical/v1"))
	} else {
		digest.Write([]byte("rngx/supplemental/v1"))
	}

	var size [8]byte

	for index := range results {
		result := &results[index]
		isPhysical := result.Source.Kind == provider.Physical

		if result.Err != nil || isPhysical != physical {
			continue
		}

		binary.BigEndian.PutUint64(size[:], uint64(len(result.Source.Name)))

		digest.Write(size[:])
		digest.Write([]byte(result.Source.Name))
		digest.Write(result.Data[:])
	}

	var block [32]byte

	copy(block[:], digest.Sum(block[:0]))

	return block
}

func write(output io.Writer, data []byte) error {
	written, err := output.Write(data)
	if err != nil {
		return err
	}

	if written != len(data) {
		return io.ErrShortWrite
	}

	return nil
}
