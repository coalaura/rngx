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

// Request keeps one selection and assurance floor across all draws,
// including rejected private scalars.
type Request struct {
	generator Generator
	physical  bool
	policy    provider.PhysicalPolicy
	sources   []provider.Source
	previous  int
	reasons   []string
}

// Stats describes one request. OutputBytes counts writes before encoding.
type Stats struct {
	ConsumedBytes, OSSeedBytes, OutputBytes  uint64
	Minimum                                  provider.Assurance
	BoundBits, BoundBytes, ContributorLosses int
}

var (
	ErrNoPhysical = errors.New("no qualified physical source available")
	ErrExcluded   = errors.New("excluded from physical selection")

	osRead = make(chan struct{}, 1)
)

func (generator Generator) Secure(ctx context.Context, output io.Writer, count int64) error {
	return generator.Request(false).Generate(ctx, output, count)
}

func (generator Generator) Physical(ctx context.Context, output io.Writer, count int64) error {
	return generator.Request(true).Generate(ctx, output, count)
}

func (generator Generator) Request(physical bool) *Request {
	if generator.Stats != nil {
		*generator.Stats = Stats{}
	}

	return &Request{generator: generator, physical: physical}
}

func (request *Request) candidates() error {
	generator := request.generator

	request.sources = make([]provider.Source, 0, len(generator.Sources))

	for _, source := range generator.Sources {
		if source.PhysicalCandidate() {
			if source.InputSize() == 0 {
				request.sources = nil

				return fmt.Errorf("%w: %s: unsupported conditioning requirement", ErrNoPhysical, source.Name)
			}

			request.sources = append(request.sources, source.ForPhysical())

			continue
		}

		if source.Kind != provider.Observation {
			reason := source.Exclusion
			if reason == "" {
				reason = "unqualified physical provenance"
			}

			request.reasons = append(request.reasons, source.Name+": "+reason)

			if generator.Report != nil {
				generator.Report(provider.Status{Source: source, Err: ErrExcluded})
			}
		}
	}

	if runtime.GOARCH == "arm64" && runtime.GOOS != "linux" {
		request.reasons = append(request.reasons, "no verified direct ARM64 hardware seed interface on "+runtime.GOOS)
	}

	return nil
}

func (request *Request) Generate(ctx context.Context, output io.Writer, count int64) error {
	if count <= 0 {
		return nil
	}

	generator := request.generator

	if !request.physical {
		return generator.expand(ctx, output, count, rand.Reader)
	}

	if request.sources == nil {
		err := request.candidates()
		if err != nil {
			return err
		}
	}

	for count > 0 {
		results := generator.registry.Collect(ctx, request.sources)

		window, selectionErr := request.policy.Select(results)
		if generator.Stats != nil && request.previous > window.Contributors {
			generator.Stats.ContributorLosses += request.previous - window.Contributors
		}

		request.previous = window.Contributors
		request.sources = request.sources[:0]

		length := count

		for index := range results {
			result := &results[index]

			if result.Err != nil {
				request.reasons = append(request.reasons, result.Source.Name+": "+result.Err.Error())
			} else {
				request.sources = append(request.sources, result.Source)

				blocks := len(result.Data) / result.Source.InputSize()
				length = min(length, int64(blocks)*32)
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

			request.reasons = append(request.reasons, selectionErr.Error())

			return fmt.Errorf("%w: %s", ErrNoPhysical, strings.Join(request.reasons, "; "))
		}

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
		generator.condition(block[:], "physical", results)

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
	generator.condition(material[seedSize:], domain, results)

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
func (generator Generator) condition(output []byte, domain string, results []provider.Result) {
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

		if domain == "physical" {
			data = data[:result.Source.InputSize()]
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
			stats.BoundBytes = window.BoundBytes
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
