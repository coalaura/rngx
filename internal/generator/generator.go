// Package generator separates direct conditioned output from seeded expansion.
package generator

import (
	"context"
	"crypto/rand"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"runtime"
	"strings"
	"time"

	"github.com/coalaura/rngx/internal/provider"
)

const (
	seedSize       = 48
	requestSize    = 64 << 10
	reseedInterval = 1 << 20
)

type Generator struct {
	Sources  []provider.Source
	Report   func(provider.Status)
	Consumed func(provider.Status, int) // One input to SHA3, before any output write.
	Stats    *Stats
	registry *provider.Registry
}

// Stats describes one request. OutputBytes counts writes before encoding.
type Stats struct {
	ConsumedBytes, OSSeedBytes, OutputBytes uint64
	Minimum                                 provider.Assurance
	BoundBits, ContributorLosses            int
}

var (
	ErrNoPhysical = errors.New("no qualified physical source available")
	ErrExcluded   = errors.New("excluded from physical selection")

	osRead = make(chan struct{}, 1)
)

func (generator Generator) Secure(ctx context.Context, output io.Writer, count int64) error {
	return generator.expand(ctx, output, count, rand.Reader)
}

// Physical drops failed sources for the rest of the request. An accepted
// window belongs to this request only; never cache leftovers for later.
func (generator Generator) Physical(ctx context.Context, output io.Writer, count int64) error {
	if generator.Stats != nil {
		*generator.Stats = Stats{}
	}

	if count <= 0 {
		return nil
	}

	sources := make([]provider.Source, 0, len(generator.Sources))

	var reasons []string

	for _, source := range generator.Sources {
		if source.PhysicalCandidate() {
			sources = append(sources, source)

			continue
		}

		if source.Kind != provider.Observation {
			reason := source.Exclusion
			if reason == "" {
				reason = "unqualified physical provenance"
			}

			reasons = append(reasons, source.Name+": "+reason)

			if generator.Report != nil {
				generator.Report(provider.Status{Source: source, Err: ErrExcluded})
			}
		}
	}

	if runtime.GOARCH == "arm64" && runtime.GOOS != "linux" {
		reasons = append(reasons, "no verified direct ARM64 hardware seed interface on "+runtime.GOOS)
	}

	var (
		policy   provider.PhysicalPolicy
		previous int
	)

	for count > 0 {
		results := generator.registry.Collect(ctx, sources)

		window, selectionErr := policy.Select(results)
		if generator.Stats != nil && previous > window.Contributors {
			generator.Stats.ContributorLosses += previous - window.Contributors
		}

		previous = window.Contributors
		sources = sources[:0]

		for index := range results {
			result := &results[index]

			if result.Err != nil {
				reasons = append(reasons, result.Source.Name+": "+result.Err.Error())
			} else {
				sources = append(sources, result.Source)
			}

			if generator.Report != nil {
				generator.Report(result.Status)
			}
		}

		if selectionErr != nil {
			err := ctx.Err()
			if err != nil {
				return err
			}

			reasons = append(reasons, selectionErr.Error())

			return fmt.Errorf("%w: %s", ErrNoPhysical, strings.Join(reasons, "; "))
		}

		length := min(count, provider.WindowBytes/provider.InputBytes*32)

		err := generator.writeWindow(ctx, output, length, results, window)
		if err != nil {
			return err
		}

		count -= length
	}

	return nil
}

func (generator Generator) writeWindow(ctx context.Context, output io.Writer, count int64, results []provider.Result, window provider.WindowAssurance) error {
	defer provider.Clear(results)

	var block [32]byte

	for count > 0 {
		generator.condition(block[:], "physical", results, provider.InputBytes)

		length := min(count, int64(len(block)))

		err := ctx.Err()
		if err == nil {
			err = generator.write(output, block[:length], window)
		}

		clear(block[:])

		if err != nil {
			return err
		}

		count -= length
	}

	return nil
}

func (generator Generator) seed(ctx context.Context, state *drbg, random io.Reader, initial bool) error {
	var material [seedSize + 32]byte

	defer clear(material[:])

	domain := "reseed"

	if initial {
		domain = "instantiate"
	}

	results := generator.registry.Collect(ctx, generator.Sources)
	generator.condition(material[seedSize:], domain, results, 0)

	if generator.Report != nil {
		for index := range results {
			generator.Report(results[index].Status)
		}
	}

	err := ctx.Err()
	if err != nil {
		return err
	}

	// 32 OS bytes + 16 OS nonce bytes + fixed-length personalization.
	// At reseed use all 48 OS bytes followed by the additional input.
	err = readSeed(ctx, random, material[:seedSize])
	if err != nil {
		return fmt.Errorf("OS randomness (%s): %w", domain, err)
	}

	if generator.Stats != nil {
		generator.Stats.OSSeedBytes += seedSize
	}

	if initial {
		state.instantiate(material[:])
	} else {
		state.update(material[:])
	}

	return nil
}

func (generator Generator) expand(ctx context.Context, output io.Writer, count int64, random io.Reader) error {
	if generator.Stats != nil {
		*generator.Stats = Stats{}
	}

	if count <= 0 {
		return nil
	}

	var state drbg

	err := generator.seed(ctx, &state, random, true)
	if err != nil {
		return err
	}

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
			err = generator.seed(ctx, &state, random, false)
			if err != nil {
				return err
			}

			remaining = reseedInterval
		}

		length := min(count, remaining, requestSize)
		state.generate(buffer[:length])

		err = ctx.Err()
		if err != nil {
			return err
		}

		err = generator.write(output, buffer[:length], provider.WindowAssurance{})
		clear(buffer[:length])

		if err != nil {
			return err
		}

		remaining -= length
		count -= length
	}

	return nil
}

// Even early in boot a stalled OS reader must not prevent cancellation. Keep
// its slot occupied and never let it write into a canceled caller's buffer.
func readSeed(ctx context.Context, random io.Reader, output []byte) error {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()

	select {
	case osRead <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}

	done := make(chan error)
	seed := new([seedSize]byte)

	go func() {
		_, err := io.ReadFull(random, seed[:])
		<-osRead

		select {
		case done <- err:
		case <-ctx.Done():
			clear(seed[:])
		}
	}()

	select {
	case err := <-done:
		copy(output, seed[:])
		clear(seed[:])

		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Consume one fresh slice per source, or the whole record for seeding.
// Each field is prefixed by its byte length;
// a group identifies possible dependencies, never additive entropy credit.
func (generator Generator) condition(output []byte, domain string, results []provider.Result, take int) {
	digest := sha3.New256()
	defer digest.Reset()

	field := func(data []byte) {
		var size [8]byte

		binary.BigEndian.PutUint64(size[:], uint64(len(data)))

		digest.Write(size[:])
		digest.Write(data)
	}

	field([]byte("rngx/v2"))
	field([]byte(domain))

	for index := range results {
		result := &results[index]
		if result.Err != nil || len(result.Data) == 0 {
			continue
		}

		field([]byte(result.Source.Name))
		field([]byte(result.Source.Group))
		field([]byte(result.Source.Kind))
		field([]byte(result.Method))

		data := result.Data

		if take > 0 {
			data = data[:take]
		}

		field(data)

		if generator.Stats != nil {
			generator.Stats.ConsumedBytes += uint64(len(data))
		}

		if generator.Consumed != nil {
			generator.Consumed(result.Status, len(data))
		}

		clear(data)
		result.Data = result.Data[len(data):]
	}

	digest.Sum(output[:0])
}

func (generator Generator) write(output io.Writer, data []byte, window provider.WindowAssurance) error {
	written, err := output.Write(data)
	stats := generator.Stats

	if stats != nil && written > 0 {
		stats.OutputBytes += uint64(written)

		// Qualified windows have no established bound (zero internally).
		if stats.Minimum == "" || window.BoundBits < stats.BoundBits {
			stats.Minimum = window.Level
			stats.BoundBits = window.BoundBits
		}
	}

	if err != nil {
		return err
	}

	if written != len(data) {
		return io.ErrShortWrite
	}

	return nil
}
