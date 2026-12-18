// Package provider discovers and checks local sources before conditioning.
package provider

import (
	"context"
	"encoding/binary"
	"errors"
	"sync"
	"time"
)

const (
	Physical     Kind = "physical"
	Generated    Kind = "generated"
	Supplemental Kind = "supplemental"
	Observation  Kind = "observation"

	collectionTimeout = time.Second
	maxSources        = 32
)

type Kind string

// Name is a stable process-local identity. Group denotes possible sharing,
// never a guarantee that different groups are independent.
type Source struct {
	Name    string
	Group   string
	Kind    Kind
	Read    func(context.Context, *Batch) error
	observe func(context.Context, *Result) error
}

// Batch is one hardware transaction unit. Observations use variable records.
type Batch [64]byte

type Status struct {
	Source   Source
	Method   string
	Samples  int
	Duration time.Duration
	Err      error
}

type Result struct {
	Status
	Data []byte
}

type response struct {
	index  int
	result Result
}

var (
	ErrUnavailable = errors.New("unavailable")
	ErrInactive    = errors.New("insufficient activity")
	ErrQuarantined = errors.New("quarantined")
	registryMu     sync.Mutex
	registry       = make(map[string]*history)
	workers        = make(chan struct{}, maxSources)
	discoverOnce   sync.Once
	discovered     []Source
	discoveryDone  = make(chan struct{})
)

func (result *Result) sample(values ...int64) {
	for _, value := range values {
		result.Data = binary.LittleEndian.AppendUint64(result.Data, uint64(value))
	}

	result.Samples++
}

func Discover() []Source {
	return DiscoverContext(context.Background())
}

func DiscoverContext(ctx context.Context) []Source {
	discoverOnce.Do(func() {
		go func() {
			discovered = discover()
			close(discoveryDone)
		}()
	})

	select {
	case <-discoveryDone:
		return append([]Source(nil), discovered...)
	case <-ctx.Done():
	case <-time.After(collectionTimeout):
	}

	return appendCPU(nil)
}

func discover() []Source {
	sources := make([]Source, 0, maxSources)
	sources = appendCPU(sources)
	sources = appendTiming(sources)

	return appendDevices(sources)
}

func Clear(results []Result) {
	for index := range results {
		clear(results[index].Data)
		results[index].Data = nil
	}
}

// A syscall may ignore cancellation. Keep its slot and identity reserved until
// it actually returns, and transfer ownership only to a live receiver.
func Collect(ctx context.Context, sources []Source) []Result {
	ctx, cancel := context.WithTimeout(ctx, collectionTimeout)
	defer cancel()

	start := time.Now()
	results := make([]Result, len(sources))
	replies := make(chan response)
	pending := 0

	for index, source := range sources {
		results[index].Source = source

		err := ctx.Err()
		if err != nil {
			results[index].Err = err

			continue
		}

		state := acquire(source.Name)
		if state == nil {
			results[index].Err = ErrUnavailable

			continue
		}

		pending++

		go func() {
			result := Result{Source: source}
			started := time.Now()

			result.Err = state.collect(ctx, &result)
			result.Duration = time.Since(started)

			state.mu.Unlock()

			<-workers

			if result.Err != nil {
				clear(result.Data)
				result.Data = nil
			}

			select {
			case replies <- response{index: index, result: result}:
			case <-ctx.Done():
				clear(result.Data)
			}
		}()
	}

	for range pending {
		select {
		case reply := <-replies:
			results[reply.index] = reply.result
		case <-ctx.Done():
			for index := range results {
				result := &results[index]
				if result.Err == nil && result.Data == nil {
					result.Err = ctx.Err()
					result.Duration = time.Since(start)
				}
			}

			return results
		}
	}

	return results
}

func acquire(name string) *history {
	registryMu.Lock()
	defer registryMu.Unlock()

	state := registry[name]
	if state == nil {
		// Never evict a quarantine to make room for a new identity.
		if len(registry) >= 256 {
			return nil
		}

		state = new(history)
		registry[name] = state
	}

	if !state.mu.TryLock() {
		return nil
	}

	select {
	case workers <- struct{}{}:
		return state
	default:
		state.mu.Unlock()

		return nil
	}
}
