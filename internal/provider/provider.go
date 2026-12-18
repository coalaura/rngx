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
	maxWorkers        = 32
	maxSensors        = 128
	sensorWorkers     = 8
	maxPolls          = 16
)

type Kind string

// Name is a stable process-local identity. Group denotes possible sharing,
// never a guarantee that different groups are independent.
type Source struct {
	Name     string
	Group    string
	Kind     Kind
	Read     func(context.Context, *Batch) error
	observe  func(context.Context, *Result) error
	nextPoll func() time.Time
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
	next   time.Time
}

type poll struct {
	next     time.Time
	attempts int
}

var (
	ErrUnavailable = errors.New("unavailable")
	ErrInactive    = errors.New("insufficient activity")
	ErrQuarantined = errors.New("quarantined")
	registryMu     sync.Mutex
	registry       = make(map[string]*history)
	workers        = make(chan struct{}, maxWorkers)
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
	sources := make([]Source, 0, maxWorkers+maxSensors)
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

	var (
		queue   []poll
		pending int
		polling int
		regular int
		timer   *time.Timer
	)

	for index, source := range sources {
		results[index].Source = source

		if source.nextPoll == nil {
			regular++

			continue
		}

		if queue == nil {
			queue = make([]poll, len(sources))
		}

		queue[index].next = start
	}

	launch := func(index int) bool {
		if pending == maxWorkers || len(workers) == cap(workers) {
			return false
		}

		pending++
		results[index].Err = nil
		state := acquire(sources[index].Name)

		go collectOne(ctx, state, index, sources[index], replies)

		return true
	}

	// Give baseline reads a head start, but reserve capacity for the
	// other collectors. Sleeping sensors never occupy a worker slot.
	cursor := 0

	for ctx.Err() == nil {
		var wake time.Time

		for index := range queue {
			if polling == sensorWorkers {
				break
			}

			job := &queue[index]
			if job.next.IsZero() || job.attempts >= maxPolls {
				continue
			}

			if time.Until(job.next) > 0 {
				if regular > 0 && (wake.IsZero() || job.next.Before(wake)) {
					wake = job.next
				}

				continue
			}

			if !launch(index) {
				break
			}

			job.next = time.Time{}
			job.attempts++

			polling++
		}

		for cursor < len(sources) {
			if sources[cursor].nextPoll == nil && !launch(cursor) {
				break
			}

			cursor++
		}

		if pending == 0 {
			break
		}

		var tick <-chan time.Time

		if !wake.IsZero() {
			if timer == nil {
				timer = time.NewTimer(time.Until(wake))
			} else {
				timer.Reset(time.Until(wake))
			}

			tick = timer.C
		}

		select {
		case reply := <-replies:
			pending--
			index := reply.index

			if sources[index].nextPoll == nil {
				regular--
			} else {
				polling--
				queue[index].next = reply.next
				reply.result.Duration += results[index].Duration
			}

			results[index] = reply.result
		case <-tick:
		case <-ctx.Done():
		}
	}

	if timer != nil {
		timer.Stop()
	}

	for index := range results {
		result := &results[index]
		if result.Err != nil || result.Data != nil {
			continue
		}

		result.Duration = time.Since(start)
		result.Err = ctx.Err()

		if result.Err == nil {
			result.Err = ErrUnavailable
		}
	}

	return results
}

func collectOne(ctx context.Context, state *history, index int, source Source, replies chan<- response) {
	started := time.Now()
	reply := response{index: index, result: Result{Source: source}}
	result := &reply.result

	if state == nil {
		result.Err = ErrUnavailable
	} else {
		result.Err = state.collect(ctx, result)

		if source.nextPoll != nil && errors.Is(result.Err, ErrInactive) {
			reply.next = source.nextPoll()
		}

		state.mu.Unlock()

		<-workers
	}

	result.Duration = time.Since(started)

	if result.Err != nil {
		clear(result.Data)
		result.Data = nil
	}

	select {
	case replies <- reply:
	case <-ctx.Done():
		clear(result.Data)
	}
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
