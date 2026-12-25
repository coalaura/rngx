package provider

import (
	"context"
	"errors"
	"math"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxActivityDevices = 4
	compositionMask    = 1<<2 | 1<<3
	activityFloor      = 500 * time.Microsecond
	activityCeiling    = 256 * time.Millisecond
	sensorCeiling      = 4 * time.Second
)

type counters [4]uint64

type counterSnapshot struct {
	values    counters
	stamp     time.Time // Provider time, used only for intervals between snapshots.
	completed time.Time // Shared query completion on the assessment clock.
}

type storageInfo struct {
	Aliases    int  `json:"aliases_removed,omitempty"`
	Controller bool `json:"shared_controller,omitempty"`
	Partition  bool `json:"stack_component_has_partition,omitempty"`
	Stack      bool `json:"stack_member,omitempty"`
	Mirror     bool `json:"stack_component_has_mirror,omitempty"`
	Incomplete bool `json:"scan_limited,omitempty"`
}

type activity struct {
	mu        sync.Mutex
	name      string
	group     string
	device    string
	storage   *storageInfo
	backing   string
	method    string
	labels    []string
	gauge     bool // non-cumulative readings, e.g. frequency
	display   bool // sequence and timestamp must advance together
	periods   [2]uint64
	process   bool // cumulative accounting for rngx itself
	epoch     uint64
	minimum   time.Duration
	telemetry bool
	read      func() (counters, error)
	snapshot  func() (counterSnapshot, error)
	prior     counters
	last      time.Time
	measured  time.Time
	retry     time.Time
	changed   time.Time
	interval  time.Duration
	backoff   time.Duration
}

// Across registries, including workers that outlive cancellation. The low
// word counts active workloads; the high word detects a whole workload
// between polls. Never subtract an estimated number of events.
var workloadEpoch atomic.Uint64

func beginWorkload() func() {
	workloadEpoch.Add(1<<32 + 1)

	return func() {
		workloadEpoch.Add(^uint64(0))
	}
}

func (probe *activity) source() Source {
	labels := append([]string{"poll-ns", "read-ns"}, probe.labels...)

	return Source{Name: probe.name, Group: probe.group, Kind: Observation, observe: probe.observe, nextPoll: probe.nextPoll, pollKey: probe.device, burst: probe, lanes: labels}
}

func (probe *activity) nextPoll() time.Time {
	probe.mu.Lock()
	defer probe.mu.Unlock()

	if !probe.retry.IsZero() {
		return probe.retry
	}

	return probe.last.Add(max(probe.backoff, probe.minimum))
}

func (probe *activity) observe(ctx context.Context, result *Result) error {
	if !probe.mu.TryLock() {
		return errBusy
	}

	defer probe.mu.Unlock()

	result.Method = probe.method
	result.pollInterval = max(probe.minimum, probe.backoff)

	err := ctx.Err()
	if err != nil {
		return err
	}

	if time.Since(probe.last) < max(probe.backoff, probe.minimum) || time.Now().Before(probe.retry) {
		return errBackoff
	}

	probe.retry = time.Time{}

	if probe.snapshot != nil {
		return probe.observeSnapshot(ctx, result)
	}

	var started time.Time

	if result.tracePoll != nil {
		started = measurementNow()
	}

	before := workloadEpoch.Load()
	current, err := probe.read()

	result.traceAt = measurementNow()
	if result.tracePoll != nil {
		result.Duration = result.traceAt.Sub(started)
	}

	result.Method = probe.method

	if err != nil {
		if !errors.Is(err, ErrInactive) {
			probe.last = time.Time{}
		}

		return err
	}

	err = ctx.Err()
	if err != nil {
		return err
	}

	workloadReset := false

	if probe.process {
		// A read straddling a workload cannot anchor the next delta either.
		workloadReset = uint32(before) != 0 || before != workloadEpoch.Load() || !probe.last.IsZero() && before != probe.epoch
		if workloadReset {
			probe.last = time.Time{}
		}

		probe.epoch = before
	}

	err = probe.update(result, current, time.Now())
	if workloadReset && errors.Is(err, errBaseline) {
		return errWorkloadBaseline
	}

	return err
}

func (probe *activity) observeSnapshot(ctx context.Context, result *Result) error {
	started := measurementNow()
	snapshot, err := probe.snapshot()
	result.Duration = measurementNow().Sub(started)

	probe.retry = time.Now().Add(probe.minimum)

	if err != nil {
		if !errors.Is(err, errBackoff) && !errors.Is(err, errBusy) {
			probe.last = time.Time{}
		}

		return err
	}

	err = ctx.Err()
	if err != nil {
		return err
	}

	// A backwards step can be an old cache entry. Discard both endpoints
	// so a return to the original timestamp cannot create another delta.
	if snapshot.stamp.IsZero() || snapshot.completed.IsZero() || !probe.last.IsZero() && snapshot.stamp.Before(probe.measured) {
		probe.last = time.Time{}

		return errBaseline
	}

	if !probe.last.IsZero() && snapshot.stamp.Equal(probe.measured) {
		return errBackoff
	}

	probe.retry = time.Time{}
	result.traceAt = snapshot.completed

	return probe.updateAt(result, snapshot.values, time.Now(), snapshot.stamp)
}

func (probe *activity) update(result *Result, current counters, now time.Time) error {
	measured := now

	if !result.traceAt.IsZero() {
		measured = result.traceAt
	}

	return probe.updateAt(result, current, now, measured)
}

func (probe *activity) updateAt(result *Result, current counters, polled, now time.Time) error {
	previous := probe.measured
	prior := probe.prior

	reset := probe.last.IsZero()

	// A cached snapshot may predate the window, and its provider clock
	// need not share an epoch with the completion clock.
	if !result.windowStart.IsZero() {
		elapsed := result.traceAt.Sub(result.windowStart)

		reset = reset || result.previousPoll.Before(result.windowStart) || !result.traceAt.After(result.previousPoll) || now.Sub(previous) > elapsed
	}

	probe.last = polled
	probe.prior = current
	probe.measured = now

	reset = reset || !now.After(previous)

	var delta counters

	// A gap invalidates both adjacent composition deltas. The compact
	// record has one mask for the whole burst, so omit both lanes for
	// that burst and keep the independent refresh endpoints intact.
	if probe.display && len(probe.labels) == 4 && (current[3] == 0 || prior[3] == 0) {
		result.omitted |= compositionMask
		probe.periods[1] = 0
	}

	for index, value := range current {
		if result.omitted&(1<<index) != 0 {
			continue
		}

		delta[index] = value - prior[index]

		if probe.gauge {
			reset = reset || value > math.MaxInt64 || prior[index] > math.MaxInt64
		} else if value < prior[index] || delta[index] > math.MaxInt64 {
			reset = true
		}
	}

	reset = reset || !probe.gauge && delta[0]+delta[1] > math.MaxInt64

	if probe.display {
		reset = reset || !probe.displayPeriods(&delta)
		if reset {
			probe.periods = [2]uint64{}
		}
	}

	if result.tracePoll != nil {
		result.acquisitionInterval = now.Sub(previous)
		result.tracePoll(result.traceAt, result.Duration, current, delta, reset)
	}

	if reset {
		probe.changed = now
		probe.interval = 0
		probe.backoff = activityFloor

		return errBaseline
	}

	// Trace idle polls too. Bytes or service time alone do not count as
	// completed operations on the storage and network probes.
	changed := delta[0]|delta[1] != 0

	if probe.group != "network" && probe.group != "storage" {
		changed = changed || delta[2]|delta[3] != 0
	}

	if !changed {
		if probe.telemetry {
			probe.backoff = sensorBackoff(probe.backoff, probe.minimum)

			return errUnchanged
		}

		probe.backoff = min(probe.backoff*2, activityCeiling)

		return ErrInactive
	}

	// Poll spacing bounds the resolution; batching and caching remain.
	interval := now.Sub(probe.changed)

	var fluctuation time.Duration

	if probe.interval != 0 {
		fluctuation = interval - probe.interval
	}

	if result.Samples >= maxPolls {
		return ErrInactive
	}

	if result.Data == nil {
		result.Data = make([]byte, 0, 7*8)
	}

	result.sample(int64(interval), int64(fluctuation), int64(now.Sub(previous)), int64(delta[0]), int64(delta[1]), int64(delta[2]), int64(delta[3]))

	probe.interval = interval
	probe.changed = now
	probe.backoff = max(activityFloor, probe.backoff/2)

	return nil
}

// Each timestamp belongs to its own sequence, including when composition
// stops while scanout continues. A zero period denotes no completed event.
func (probe *activity) displayPeriods(delta *counters) bool {
	for pair := range probe.periods {
		count := delta[2*pair]
		ticks := delta[2*pair+1]

		if count == 0 && ticks == 0 {
			continue
		}

		if count == 0 || ticks < count {
			return false
		}

		// Both deltas fit in int64. Even a perfectly periodic fractional
		// period can round to adjacent ticks as the polling phase changes.
		period := (ticks + count/2) / count
		previous := probe.periods[pair]

		if previous == 0 || max(period, previous)-min(period, previous) > 1 {
			probe.periods[pair] = period
		}

		delta[2*pair+1] = probe.periods[pair]
	}

	return true
}

func sensorBackoff(interval, minimum time.Duration) time.Duration {
	return min(2*max(interval, minimum), max(minimum, sensorCeiling))
}
