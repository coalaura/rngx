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
	registry *provider.Registry
}

var (
	ErrNoPhysical = errors.New("no qualified physical source available")
	osRead        = make(chan struct{}, 1)
)

func (generator Generator) Secure(ctx context.Context, output io.Writer, count int64) error {
	if count <= 0 {
		return nil
	}

	return generator.expand(ctx, output, count, rand.Reader)
}

// Physical drops failed sources for the rest of the request. An accepted
// window belongs to this request only; never cache leftovers for later.
func (generator Generator) Physical(ctx context.Context, output io.Writer, count int64) error {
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
				generator.Report(provider.Status{Source: source, Err: errors.New(reason)})
			}
		}
	}

	if runtime.GOARCH == "arm64" && runtime.GOOS != "linux" {
		reasons = append(reasons, "no verified direct ARM64 hardware seed interface on "+runtime.GOOS)
	}

	groups := make(map[string]bool, len(sources))

	for count > 0 {
		results := generator.registry.Collect(ctx, sources)
		clear(groups)
		sources = sources[:0]

		for index := range results {
			result := &results[index]
			assurance := result.Assurance()

			switch {
			case result.Err != nil:
			case assurance != provider.Validated && assurance != provider.Qualified, len(result.Data) != provider.WindowBytes:
				result.Err = errors.New("incomplete or unqualified window")
			case groups[result.Source.Group]:
				result.Err = errors.New("dependency group already selected")
			default:
				groups[result.Source.Group] = true
				sources = append(sources, result.Source)
			}

			if result.Err != nil {
				clear(result.Data)
				result.Data = nil
				reasons = append(reasons, result.Source.Name+": "+result.Err.Error())
			}

			if generator.Report != nil {
				generator.Report(result.Status)
			}
		}

		if len(sources) == 0 {
			err := ctx.Err()
			if err != nil {
				return err
			}

			if len(reasons) > 0 {
				return fmt.Errorf("%w: %s", ErrNoPhysical, strings.Join(reasons, "; "))
			}

			return ErrNoPhysical
		}

		length := min(count, provider.WindowBytes/provider.InputBytes*32)

		err := writeWindow(ctx, output, length, results)
		if err != nil {
			return err
		}

		count -= length
	}

	return nil
}

func writeWindow(ctx context.Context, output io.Writer, count int64, results []provider.Result) error {
	defer provider.Clear(results)

	var block [32]byte

	for count > 0 {
		condition(block[:], "physical", results, provider.InputBytes)

		length := min(count, int64(len(block)))

		err := ctx.Err()
		if err == nil {
			err = write(output, block[:length])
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
	condition(material[seedSize:], domain, results, 0)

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

	if initial {
		state.instantiate(material[:])
	} else {
		state.update(material[:])
	}

	return nil
}

func (generator Generator) expand(ctx context.Context, output io.Writer, count int64, random io.Reader) error {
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

		err = write(output, buffer[:length])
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
func condition(output []byte, domain string, results []provider.Result, take int) {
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
		clear(data)
		result.Data = result.Data[len(data):]
	}

	digest.Sum(output[:0])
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
