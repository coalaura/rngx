// Package provider discovers and checks local sources before conditioning.
package provider

import (
	"context"
	"encoding/binary"
	"errors"
	"slices"
	"time"
)

const (
	Physical    Kind = "physical"
	Generated   Kind = "generated"
	Observation Kind = "observation"

	collectionTimeout = time.Second
)

type Kind string

// Group identifies a shared dependency, not a claim of independence.
type Source struct {
	Name  string
	Group string
	Kind  Kind
	Read  func(context.Context, *Batch) error
}

type Batch [64]byte

type Result struct {
	Source Source
	Data   Batch
	Err    error
}

type response struct {
	index int
	data  Batch
	err   error
}

var ErrUnavailable = errors.New("unavailable")

func (batch *Batch) put(index int, value int64) {
	binary.LittleEndian.PutUint64(batch[index*8:], uint64(value))
}

func Discover() []Source {
	sources := []Source{
		{Name: "execution-jitter", Group: "cpu-timing", Kind: Observation, Read: jitter},
		{Name: "cache-timing", Group: "cpu-timing", Kind: Observation, Read: memoryTiming(8 << 10)},
		{Name: "dram-timing", Group: "cpu-timing", Kind: Observation, Read: memoryTiming(32 << 20)},
		{Name: "clock-drift", Group: "clock", Kind: Observation, Read: clockDrift},
	}

	sources = appendCPU(sources)

	return appendDevices(sources)
}

// Collect keeps registry order regardless of scheduling. A stalled driver must
// neither block the other collectors nor write into a returned result.
func Collect(ctx context.Context, sources []Source) []Result {
	ctx, cancel := context.WithTimeout(ctx, collectionTimeout)
	defer cancel()

	results := make([]Result, len(sources))
	replies := make(chan response, len(sources))

	for index, source := range sources {
		results[index].Source = source
		results[index].Err = context.DeadlineExceeded

		go func() {
			reply := response{index: index}
			reply.err = source.Read(ctx, &reply.data)

			if reply.err == nil {
				reply.err = check(source.Kind, &reply.data)
			}

			replies <- reply
		}()
	}

	for range sources {
		select {
		case reply := <-replies:
			results[reply.index].Err = reply.err

			if reply.err == nil {
				results[reply.index].Data = reply.data
			}
		case <-ctx.Done():
			return results
		}
	}

	return results
}

// These are gross failure checks, not estimates of min-entropy. Hardware
// random bytes should be diffuse; sensor and timing words are often biased.
func check(kind Kind, batch *Batch) error {
	var counts [256]byte

	if kind != Observation {
		for _, value := range batch {
			counts[value]++
			if counts[value] >= 12 {
				return errors.New("excessive byte repetition")
			}
		}
	}

	var (
		words   [8]uint64
		changes int
	)

	for index := range words {
		word := binary.LittleEndian.Uint64(batch[index*8:])

		if kind != Observation && slices.Contains(words[:index], word) {
			return errors.New("repeated random word")
		}

		if index > 0 && word != words[index-1] {
			changes++
		}

		words[index] = word
	}

	if changes < 2 {
		return errors.New("insufficient variation")
	}

	return nil
}
