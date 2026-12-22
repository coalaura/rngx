// Package provider discovers and checks local sources before conditioning.
package provider

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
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
	Name      string
	Group     string
	Kind      Kind
	Origin    Provenance
	Evidence  string // Diagnostic only. Never an entropyBound.
	bound     *entropyBound
	Exclusion string // Why this hardware path cannot supply direct physical output.
	Read      func(context.Context, *Batch) error
	observe   func(context.Context, *Result) error
	nextPoll  func() time.Time
	pollKey   string
	burst     *activity
	lanes     []string
}

// Batch is one hardware transaction unit. Observations use variable records.
type Batch [64]byte

type Status struct {
	Source     Source
	Method     string
	Samples    int
	FreshBytes int
	Duration   time.Duration
	Err        error
}

type Result struct {
	Status
	Data   []byte
	timing *timingHistory
	// Optional synchronous diagnostic tap. The record is borrowed.
	trace     func(int64, []byte)
	traceAt   time.Time // Acquisition time for observations decoded in batches.
	tracePoll func(time.Time, time.Duration, counters, bool)
}

type response struct {
	index  int
	result Result
	next   time.Time
}

type poll struct {
	device   string
	state    *history
	next     time.Time
	attempts int
}

// Registry owns the non-evicting health histories for a set of sources.
// A nil receiver selects the process registry shared by production callers.
type Registry struct {
	mu      sync.Mutex
	states  map[string]*history
	reading map[string]bool
}

var (
	ErrUnavailable  = errors.New("unavailable")
	ErrInactive     = errors.New("insufficient activity")
	ErrQuarantined  = errors.New("quarantined")
	errVariation    = fmt.Errorf("%w: insufficient variation", ErrInactive)
	errBaseline     = fmt.Errorf("%w: baseline", ErrInactive)
	errBackoff      = fmt.Errorf("%w: poll deferred", ErrInactive)
	errUnscheduled  = fmt.Errorf("%w: counter stopped or multiplexed", ErrInactive)
	processRegistry Registry
	workers         = make(chan struct{}, maxWorkers)
	discoverOnce    sync.Once
	discovered      []Source
	discoveryDone   = make(chan struct{})
)

func (result *Result) sample(values ...int64) {
	start := len(result.Data)

	for _, value := range values {
		result.Data = binary.LittleEndian.AppendUint64(result.Data, uint64(value))
	}

	result.Samples++

	if result.trace != nil && result.Source.nextPoll == nil {
		result.trace(values[0], result.Data[start+8:])
	}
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
	sources = appendSystem(sources)

	return appendDevices(sources)
}

func Clear(results []Result) {
	for index := range results {
		clear(results[index].Data)
		results[index].Data = nil
	}
}

func Collect(ctx context.Context, sources []Source) []Result {
	return processRegistry.Collect(ctx, sources)
}

// A syscall may ignore cancellation. Keep its slot and identity reserved until
// it actually returns, and transfer ownership only to a live receiver.
func (registry *Registry) Collect(caller context.Context, sources []Source) []Result {
	return registry.collect(caller, sources, collectionTimeout)
}

func (registry *Registry) collect(caller context.Context, sources []Source, timeout time.Duration) []Result {
	if registry == nil {
		registry = &processRegistry
	}

	ctx, cancel := context.WithTimeout(caller, timeout)
	defer cancel()

	start := time.Now()
	measured := measurementNow()
	results := make([]Result, len(sources))
	replies := make(chan response)

	var (
		queue    []poll
		active   map[string]bool
		rotation int
		pending  int
		polling  int
		regular  int
		timer    *time.Timer
	)

	for index, source := range sources {
		results[index].Source = source

		if source.nextPoll == nil {
			regular++

			continue
		}

		if queue == nil {
			queue = make([]poll, len(sources))
			active = make(map[string]bool, sensorWorkers)
		}

		queue[index].device = source.pollKey

		if queue[index].device == "" {
			queue[index].device = source.Group
		}

		if queue[index].device == "" {
			queue[index].device = source.Name
		}

		queue[index].next = start
	}

	launch := func(index int, device string) bool {
		if pending == maxWorkers || len(workers) == cap(workers) {
			return false
		}

		pending++
		results[index].Err = nil
		state := registry.acquire(sources[index].Name, device)

		if sources[index].burst != nil && state != nil {
			queue[index].state = state
		}

		go registry.collectOne(ctx, state, index, sources[index], device, replies)

		return true
	}

	// Give baseline reads a head start, but reserve capacity for the
	// other collectors. Sleeping sensors never occupy a worker slot.
	cursor := 0

	for ctx.Err() == nil {
		var wake time.Time

		for polling < sensorWorkers && len(queue) > 0 {
			index, next := readyPoll(queue, rotation, active, time.Now())
			if index < 0 {
				if regular > 0 {
					wake = next
				}

				break
			}

			job := &queue[index]
			if regular == 0 && sources[index].burst != nil && job.attempts > 0 {
				job.next = time.Time{}

				continue
			}

			if !launch(index, job.device) {
				break
			}

			active[job.device] = true
			rotation = index + 1

			job.next = time.Time{}
			job.attempts++

			polling++
		}

		for cursor < len(sources) {
			if sources[cursor].nextPoll == nil && !launch(cursor, "") {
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
				delete(active, queue[index].device)
				queue[index].next = reply.next
				reply.result.Duration += results[index].Duration

				if sources[index].burst != nil {
					results[index].mergeBurst(&reply.result)

					continue
				}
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
		if result.Source.burst != nil && result.Data != nil {
			// The internal budget stops acquisition, not validation of the
			// receiver-owned series. The caller can still veto acceptance.
			result.Err = queue[index].state.finishSeries(caller, result.Data)
			if result.Err != nil {
				clear(result.Data)
				result.Data = nil
			}
		}

		if result.Err == nil && result.Data != nil {
			result.FreshBytes = len(result.Data)

			continue
		}

		if result.Err != nil {
			continue
		}

		result.Duration = measurementNow().Sub(measured)
		result.Err = ctx.Err()

		if result.Err == nil {
			result.Err = ErrUnavailable
		}
	}

	return results
}

// Only the receiver owns the accumulated buffer. A cancelled worker can
// finish late without racing Clear or writing into an accepted series.
func (result *Result) mergeBurst(next *Result) {
	if errors.Is(next.Err, ErrInactive) && result.Samples > 0 {
		result.Duration = next.Duration

		return
	}

	if next.Err != nil {
		clear(result.Data)
		*result = *next

		return
	}

	if result.Data == nil {
		result.Data = make([]byte, 0, maxPolls*len(next.Data))
	}

	result.Method = next.Method
	result.Duration = next.Duration
	result.Samples += next.Samples
	result.Data = append(result.Data, next.Data...)
	clear(next.Data)
}

// Prefer untried channels, then rotate among equally ready retries.
func readyPoll(queue []poll, rotation int, active map[string]bool, now time.Time) (int, time.Time) {
	best := -1

	var wake time.Time

	for offset := range queue {
		index := (rotation + offset) % len(queue)

		job := &queue[index]
		if job.next.IsZero() || job.attempts >= maxPolls || active[job.device] {
			continue
		}

		if job.next.After(now) {
			if wake.IsZero() || job.next.Before(wake) {
				wake = job.next
			}

			continue
		}

		if job.attempts == 0 {
			return index, time.Time{}
		}

		if best < 0 || job.attempts < queue[best].attempts {
			best = index
		}
	}

	return best, wake
}

func (registry *Registry) collectOne(ctx context.Context, state *history, index int, source Source, device string, replies chan<- response) {
	started := measurementNow()

	reply := response{index: index, result: Result{Source: source}}
	result := &reply.result

	if state == nil {
		result.Err = ErrUnavailable
	} else {
		if source.burst != nil {
			result.Err = state.observe(ctx, result)
		} else {
			result.Err = state.collect(ctx, result)
		}

		if source.nextPoll != nil && (errors.Is(result.Err, ErrInactive) || source.burst != nil && result.Err == nil) {
			reply.next = source.nextPoll()
		}

		state.mu.Unlock()

		if device != "" {
			registry.mu.Lock()
			delete(registry.reading, device)
			registry.mu.Unlock()
		}

		<-workers
	}

	result.Duration = measurementNow().Sub(started)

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

func (registry *Registry) acquire(name, device string) *history {
	registry.mu.Lock()
	defer registry.mu.Unlock()

	// Hold the physical device across overlapping calls and cancellation.
	if device != "" && (registry.reading[device] || len(registry.reading) >= sensorWorkers) {
		return nil
	}

	if registry.states == nil {
		registry.states = make(map[string]*history)
	}

	state := registry.states[name]
	if state == nil {
		// Never evict a quarantine to make room for a new identity.
		if len(registry.states) >= 256 {
			return nil
		}

		state = new(history)
		registry.states[name] = state
	}

	if !state.mu.TryLock() {
		return nil
	}

	select {
	case workers <- struct{}{}:
		if device != "" {
			if registry.reading == nil {
				registry.reading = make(map[string]bool, sensorWorkers)
			}

			registry.reading[device] = true
		}

		return state
	default:
		state.mu.Unlock()

		return nil
	}
}
