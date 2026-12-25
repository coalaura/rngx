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
	maxHistories      = 256
	admissionGrace    = 10 * time.Millisecond
)

type Kind string

// Name is a stable process-local identity. Group denotes possible sharing,
// never a guarantee that different groups are independent.
type Source struct {
	Name         string
	Group        string
	Kind         Kind
	Origin       Provenance
	Evidence     string // Diagnostic only. Never an entropyBound.
	documented   string
	MinimumInput int // Extra physical input requirement; confers no entropy credit.
	stageBytes   int
	bound        *entropyBound
	Exclusion    string // Why this hardware path cannot supply direct physical output.
	Read         func(context.Context, *Batch) error
	observe      func(context.Context, *Result) error
	working      *workingSet
	disabled     error
	nextPoll     func() time.Time
	pollKey      string
	burst        *activity
	lanes        []string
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
	Data      []byte
	attempted bool
	timing    *timingHistory
	// Optional synchronous diagnostic tap. The record is borrowed.
	trace               func(int64, []byte)
	traceAt             time.Time // Acquisition time for observations decoded in batches.
	windowStart         time.Time // Optional lower bound for both endpoints of a change.
	previousPoll        time.Time // Last traced completion in this window.
	acquisitionInterval time.Duration
	tracePoll           func(end time.Time, latency time.Duration, current, delta counters, reset bool)
	traceAccepted       []*uint8
	omitted             uint8
	technique           string // Stable part of Method, excluding calibration parameters.
	multiplier          int
	pollInterval        time.Duration
	maxPollInterval     time.Duration
	clockResolved       int
	clockMasked         int
	clockDistinct       int
	retryDelay          time.Duration
}

type response struct {
	index  int
	result Result
	next   time.Time
}

type poll struct {
	device    string
	state     *history
	next      time.Time
	attempts  int
	attempted bool
}

// Registry owns the non-evicting health histories for a set of sources.
// A nil receiver selects the process registry shared by production callers.
type Registry struct {
	mu      sync.Mutex
	states  map[string]*history
	reading map[string]bool
}

var (
	ErrUnavailable      = errors.New("unavailable")
	ErrInactive         = errors.New("insufficient activity")
	ErrQuarantined      = errors.New("quarantined")
	errVariation        = fmt.Errorf("%w: insufficient variation", ErrInactive)
	errUnresolved       = fmt.Errorf("%w: insufficient clock resolution", ErrInactive)
	errWakeBudget       = fmt.Errorf("%w: wakeup acquisition budget exhausted", ErrInactive)
	errSharedClock      = fmt.Errorf("%w: shared rate or within bracket uncertainty", ErrInactive)
	errClockRate        = fmt.Errorf("%w: insufficient residual variation", errSharedClock)
	errClockBracket     = fmt.Errorf("%w: bracket uncertainty", errSharedClock)
	errUnchanged        = fmt.Errorf("%w: unchanged sensor", ErrInactive)
	errBaseline         = fmt.Errorf("%w: baseline", ErrInactive)
	errWorkloadBaseline = fmt.Errorf("%w: collector workload", errBaseline)
	errBackoff          = fmt.Errorf("%w: poll deferred", ErrInactive)
	errCooling          = fmt.Errorf("%w: deferred", ErrUnavailable)
	errBusy             = fmt.Errorf("%w: resource contention", ErrUnavailable)
	errCapacity         = fmt.Errorf("%w: worker limit", errBusy)
	errReserved         = fmt.Errorf("%w: device reserved", errBusy)
	errUnscheduled      = fmt.Errorf("%w: counter stopped or multiplexed", ErrInactive)
	processRegistry     Registry
	workers             = make(chan struct{}, maxWorkers)
	discoverOnce        sync.Once
	discovered          []Source
	discoveryIssues     []DiscoveryIssue
	discoveryDone       = make(chan struct{})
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
	sources, _ := DiscoverWithDiagnostics(ctx)

	return sources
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

	launch := func(index int, device string) error {
		if pending == maxWorkers {
			return errCapacity
		}

		state, err := registry.acquire(&sources[index], device)
		if err != nil {
			if !results[index].attempted {
				results[index].Err = err
			}

			return err
		}

		pending++
		results[index].attempted = true
		results[index].Err = nil

		if sources[index].burst != nil {
			queue[index].state = state
		}

		go registry.collectOne(ctx, state, index, sources[index], device, replies)

		return nil
	}

	// Give baseline reads a head start, but reserve capacity for the
	// other collectors. Sleeping sensors never occupy a worker slot.
	cursor := 0

	for ctx.Err() == nil {
		var (
			wake    time.Time
			blocked bool
		)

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

			rotation = index + 1

			err := launch(index, job.device)
			if errors.Is(err, errCapacity) {
				blocked = true

				break
			}

			job.next = time.Time{}

			if errors.Is(err, errReserved) && time.Since(start) < admissionGrace {
				job.next = time.Now().Add(250 * time.Microsecond)

				blocked = true

				continue
			}

			if err != nil {
				continue
			}

			active[job.device] = true

			job.attempts++

			polling++
		}

		for cursor < len(sources) {
			if sources[cursor].nextPoll == nil {
				err := launch(cursor, "")
				if errors.Is(err, errCapacity) {
					blocked = true

					break
				}

				if err != nil {
					regular--
				}
			}

			cursor++
		}

		// Other calls can release capacity without sending us a reply.
		// Retry briefly, never waiting out a stuck syscall or extending ctx.
		retry := blocked && pending < maxWorkers && time.Since(start) < admissionGrace
		if retry {
			wake = time.Now().Add(250 * time.Microsecond)
		} else if pending == 0 {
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
				// One acquisition may include both a real poll and a cadence skip.
				reply.result.attempted = reply.result.attempted || queue[index].attempted
				queue[index].attempted = reply.result.attempted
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
			result.compactChannels()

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
			result.Err = errBusy
		}
	}

	return results
}

// Only the receiver owns the accumulated buffer. A cancelled worker can
// finish late without racing Clear or writing into an accepted series.
func (result *Result) mergeBurst(next *Result) {
	if next.Method != "" {
		if result.technique == "" {
			result.technique = next.Method
		} else if result.technique != next.Method {
			result.technique = "mixed"
		}
	}

	if next.pollInterval > 0 {
		if result.pollInterval == 0 || next.pollInterval < result.pollInterval {
			result.pollInterval = next.pollInterval
		}

		result.maxPollInterval = max(result.maxPollInterval, next.pollInterval)
	}

	result.attempted = next.attempted
	if errors.Is(next.Err, ErrInactive) && result.Samples > 0 {
		result.Duration = next.Duration

		return
	}

	if next.Err != nil {
		clear(result.Data)

		next.technique = result.technique
		next.pollInterval = result.pollInterval
		next.maxPollInterval = result.maxPollInterval

		*result = *next
		result.traceAccepted = nil
		result.omitted = 0

		return
	}

	if result.Data == nil {
		result.Data = make([]byte, 0, maxPolls*len(next.Data))
	}

	result.Method = next.Method
	result.omitted |= next.omitted
	result.traceAccepted = append(result.traceAccepted, next.traceAccepted...)
	result.Duration = next.Duration
	result.Samples += next.Samples
	result.Data = append(result.Data, next.Data...)
	clear(next.Data)
}

// Apply only after the collector's full-record checks, before replay checks.
// The three burst timing fields stay intact. A trailing mask identifies the
// retained lanes in shortened records (full records are word aligned).
func (result *Result) compactChannels() {
	lanes := len(result.Source.lanes)
	prefix := 0

	if result.Source.burst != nil {
		lanes -= 2 // The spacing and read latency traces are outside the counter mask.
		prefix = 3
	}

	stride := (prefix + 4) * 8
	data := result.Data

	if lanes <= 0 || lanes > 4 || result.Samples == 0 || len(data) != result.Samples*stride {
		return
	}

	var mask uint8

	for lane := range lanes {
		if result.omitted&(1<<lane) != 0 {
			continue
		}

		offset := (prefix + lane) * 8

		// Missing display events must not turn a fixed period into a
		// varying channel. Require two different observed periods.
		period := result.Source.burst != nil && result.Source.burst.display && lane%2 == 1
		first := binary.LittleEndian.Uint64(data[offset:])

		if prefix == 0 && result.Samples == 1 && first != 0 {
			mask |= 1 << lane
		}

		for position := offset + stride; position < len(data); position += stride {
			current := binary.LittleEndian.Uint64(data[position:])
			if period && current == 0 {
				continue
			}

			if period && first == 0 {
				first = current
			}

			if current != first {
				mask |= 1 << lane

				break
			}
		}
	}

	if mask == 15 || prefix == 0 && mask == 0 {
		return
	}

	output := data[:0]

	for start := 0; start < len(data); start += stride {
		output = append(output, data[start:start+prefix*8]...)

		for lane := range lanes {
			if mask&(1<<lane) != 0 {
				offset := start + (prefix+lane)*8
				output = append(output, data[offset:offset+8]...)
			}
		}
	}

	result.Data = append(output, mask)
	result.omitted = ^mask & 15

	clear(data[len(result.Data):])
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

	reply := response{index: index, result: Result{Source: source, attempted: true}}
	result := &reply.result

	if source.burst != nil {
		result.Err = state.observe(ctx, result)
	} else {
		result.Err = state.collect(ctx, result)
	}

	result.attempted = result.attempted && !errors.Is(result.Err, errBackoff) && !errors.Is(result.Err, errBusy)
	state.schedule(result)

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

func (state *history) schedule(result *Result) {
	if result.Err == nil {
		state.misses = 0
		state.retry = time.Time{}

		return
	}

	if !result.attempted || state.failure != nil || errors.Is(result.Err, context.Canceled) {
		return
	}

	if unsupported(result.Err) {
		state.unsupported = true

		return
	}

	// Polling sources already adapt their cadence to unchanged readings.
	if result.Source.nextPoll != nil && errors.Is(result.Err, ErrInactive) {
		return
	}

	state.misses = min(state.misses+1, 9)

	if state.misses >= 3 {
		delay := 500 * time.Millisecond << (state.misses - 3)

		// Inconclusive cross-timestamps can recover as the bracket narrows.
		// Keep retrying within a few seconds without occupying a worker.
		if result.Source.Group == "clock" && result.Source.Name != "clock-comparison" && errors.Is(result.Err, errSharedClock) {
			delay = min(delay, 4*time.Second)
		}

		result.retryDelay = delay
		state.retry = time.Now().Add(delay)
	}
}

func (registry *Registry) acquire(source *Source, device string) (*history, error) {
	registry.mu.Lock()
	defer registry.mu.Unlock()

	name := source.Name

	if registry.states == nil {
		registry.states = make(map[string]*history)
	}

	state := registry.states[name]
	if state == nil {
		// Never evict a quarantine to make room for a new identity.
		if len(registry.states) >= maxHistories {
			return nil, errBusy
		}

		state = new(history)
		registry.states[name] = state
	}

	if !state.mu.TryLock() {
		return nil, errBusy
	}

	var denied error

	switch {
	case state.failure != nil:
		denied = state.failure
	case source.disabled != nil:
		denied = source.disabled
	case state.unsupported:
		denied = errors.ErrUnsupported
	case time.Now().Before(state.retry):
		denied = errCooling
	case device != "" && registry.reading[device]:
		denied = errReserved
	case device != "" && len(registry.reading) >= sensorWorkers:
		denied = errCapacity
	}

	if denied != nil {
		state.mu.Unlock()

		return nil, denied
	}

	select {
	case workers <- struct{}{}:
		if device != "" {
			if registry.reading == nil {
				registry.reading = make(map[string]bool, sensorWorkers)
			}

			registry.reading[device] = true
		}

		return state, nil
	default:
		state.mu.Unlock()

		return nil, errCapacity
	}
}
