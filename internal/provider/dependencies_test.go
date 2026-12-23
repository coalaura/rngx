package provider

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"
)

const maxRelationships = 32768

type restartSeries struct {
	raw      *rawSeries
	accepted *rawSeries
}

type pairKey struct {
	left, right string
	width       time.Duration
}

type relationship struct {
	Left           string        `json:"left"`
	Right          string        `json:"right"`
	LeftFamily     string        `json:"left_family"`
	RightFamily    string        `json:"right_family"`
	Bin            time.Duration `json:"bin_ns"`
	SameCollector  bool          `json:"same_collector,omitempty"`
	SharedGroup    bool          `json:"shared_group,omitempty"`
	SharedSchedule bool          `json:"shared_schedule,omitempty"`
	SharedTimer    bool          `json:"shared_timer_possible,omitempty"`
	SharedWorkload bool          `json:"shared_workload_possible,omitempty"`
	Overlap        bool          `json:"overlapping_counters,omitempty"`
	DisplayPair    bool          `json:"display_sequence_timestamp,omitempty"`
	SharedDevice   int           `json:"shared_device_windows,omitempty"`
	SharedBacking  int           `json:"shared_block_stack_windows,omitempty"`
	Seen           int           `json:"observed_windows"`
	Raw            pooled        `json:"raw"`
	Accepted       pooled        `json:"accepted"`
}

type pooled struct {
	LeftMethod   string      `json:"left_method"`
	RightMethod  string      `json:"right_method"`
	Bins         int         `json:"contributing_bins"`
	Windows      int         `json:"contributing_windows"`
	Starts       int         `json:"contributing_starts"`
	Singletons   int         `json:"single_bin_windows,omitempty"`
	Varying      int         `json:"windows_with_both_varying"`
	Correlation  *float64    `json:"r"`
	Reason       string      `json:"unavailable,omitempty"`
	ByWindow     consistency `json:"window_consistency"`
	ByStart      consistency `json:"start_consistency"`
	total        pairedStats
	current      pairedStats
	startVarying bool
	start        int
}

type consistency struct {
	Comparable int      `json:"comparable"`
	Positive   int      `json:"positive"`
	Negative   int      `json:"negative"`
	Minimum    *float64 `json:"min_r,omitempty"`
	Maximum    *float64 `json:"max_r,omitempty"`
}

func (series restartSeries) clear() {
	clear(series.raw.Values)
	clear(series.raw.Deltas)
	clear(series.accepted.Values)
}

// Both inputs have already been filtered by the receiver's acceptance masks.
func (trial *rawSeries) alignedRestart(previous *rawSeries) comparison {
	pair := comparison{Method: trial.comparisonMethod(), Bin: comparisonWidth(trial, trial)}

	if previous == nil {
		pair.Reason = "no previous start"

		return pair
	}

	if previous.Role != trial.Role || previous.Schedule != trial.Schedule {
		pair.Reason = "incompatible measurement"

		return pair
	}

	stats := matchedBins(previous, trial, pair.Bin)
	pair.Count = stats.count
	pair.measure(stats.correlation())

	// Equality here is between aligned bin summaries, not individual bytes.
	if stats.count >= assessmentFloor {
		pair.Match = new(float64(stats.matches) / float64(stats.count))
	}

	return pair
}

func (counts *consistency) record(stats pairedStats) {
	if stats.count < assessmentFloor {
		return
	}

	score := stats.correlation()
	if math.IsNaN(score) {
		return
	}

	counts.Comparable++

	if counts.Minimum == nil {
		counts.Minimum = new(score)
		counts.Maximum = new(score)
	} else {
		*counts.Minimum = min(*counts.Minimum, score)
		*counts.Maximum = max(*counts.Maximum, score)
	}

	if score > 0 {
		counts.Positive++
	} else if score < 0 {
		counts.Negative++
	}
}

// Add only the centered sums, never a between-window mean correction.
// The two means are specific to the matched bins of this pair in this window.
func (stats *pairedStats) combine(window pairedStats) {
	stats.count += window.count
	stats.varianceLeft += window.varianceLeft
	stats.varianceRight += window.varianceRight
	stats.covariance += window.covariance
}

func (pool *pooled) add(start int, window pairedStats) {
	if window.count < 2 {
		pool.Singletons += window.count

		return
	}

	if start != pool.start {
		if pool.startVarying {
			pool.ByStart.record(pool.current)
		}

		pool.current = pairedStats{}
		pool.startVarying = false
		pool.start = start
		pool.Starts++
	}

	pool.ByWindow.record(window)

	if window.varianceLeft > 0 && window.varianceRight > 0 {
		pool.Varying++
		pool.startVarying = true
	}

	pool.current.combine(window)
	pool.total.combine(window)

	pool.Windows++
	pool.Bins += window.count
}

func (pool *pooled) finish() {
	if pool.startVarying {
		pool.ByStart.record(pool.current)
	}

	if pool.Bins >= assessmentFloor && pool.Varying == 0 {
		pool.Reason = "no variation"

		return
	}

	pair := comparison{Count: pool.Bins}
	pair.measure(pool.total.correlation())

	pool.Correlation = pair.Correlation
	pool.Reason = pair.Reason
}

func (report *assessmentReport) compareWindow(pairs map[pairKey]*relationship, rows []summary, raw, accepted []rawSeries, start int) {
	for index := range raw {
		for other := index + 1; other < len(raw); other++ {
			left := index
			right := other

			if raw[left].Alias > raw[right].Alias {
				left, right = right, left
			}

			first := &raw[left]
			second := &raw[right]

			if !comparablePair(first, second) {
				continue
			}

			width := comparisonWidth(first, second)
			before := matchedBins(first, second, width)
			after := matchedBins(&accepted[left], &accepted[right], width)

			rows[left].include(first, second, second.Alias, width, before)
			rows[right].include(second, first, first.Alias, width, before)
			rows[left].Accepted.include(&accepted[left], &accepted[right], second.Alias, width, after)
			rows[right].Accepted.include(&accepted[right], &accepted[left], first.Alias, width, after)

			key := pairKey{left: first.Name, right: second.Name, width: width}

			pair := pairs[key]
			if pair == nil {
				if len(pairs) == maxRelationships {
					report.OmittedPairs++

					continue
				}

				pair = &relationship{
					Left:           first.Alias,
					Right:          second.Alias,
					LeftFamily:     PublicFamily(first.Group),
					RightFamily:    PublicFamily(second.Group),
					Bin:            width,
					SameCollector:  first.Base == second.Base,
					SharedSchedule: first.Schedule == second.Schedule,
					SharedTimer:    timerDerived(first) && timerDerived(second),
					SharedWorkload: sharedWorkload(first, second),
					Overlap:        counterOverlap(first, second),
					DisplayPair:    displayPair(first, second),
					Raw:            pooled{LeftMethod: first.comparisonMethod(), RightMethod: second.comparisonMethod()},
					Accepted:       pooled{LeftMethod: accepted[left].comparisonMethod(), RightMethod: accepted[right].comparisonMethod()},
				}

				pairs[key] = pair
				report.Relationships = append(report.Relationships, pair)
			}

			pair.Seen++
			pair.SharedGroup = pair.SharedGroup || first.Group != "" && first.Group == second.Group

			if first.Device != "" && first.Device == second.Device {
				pair.SharedDevice++
			}

			if first.Backing != "" && first.Backing == second.Backing {
				pair.SharedBacking++
			}

			pair.Raw.add(start, before)
			pair.Accepted.add(start, after)
		}
	}
}

func displayPair(left, right *rawSeries) bool {
	if left.Base != right.Base || !strings.HasPrefix(left.Base, "display:") {
		return false
	}

	if strings.HasSuffix(right.Name, "/refreshes") || strings.HasSuffix(right.Name, "/frames") {
		left, right = right, left
	}

	switch strings.TrimPrefix(left.Name, left.Base) {
	case "/refreshes":
		return strings.HasSuffix(right.Name, "/vblank-ns") || strings.HasSuffix(right.Name, "/vblank-qpc")
	case "/frames":
		return strings.HasSuffix(right.Name, "/compose-qpc")
	}

	return false
}

func comparablePair(left, right *rawSeries) bool {
	if left.Role == "poll spacing" || right.Role == "poll spacing" {
		return false
	}

	if left.Base != "" && left.Base == right.Base {
		if strings.HasPrefix(left.Base, "display:") {
			return left.Name != right.Name && left.Role != "read latency" && right.Role != "read latency"
		}

		if left.Group == "pressure" && left.activityCounter() && right.activityCounter() {
			return left.Name != right.Name
		}

		// Linux reports both interrupt and scheduler counts in one /proc/stat read.
		switches := (left.Name == "interrupts/switches") != (right.Name == "interrupts/switches")

		return left.Base == "interrupts" && left.activityCounter() && right.activityCounter() && switches
	}

	return (left.Role == "read latency") == (right.Role == "read latency")
}

func sharedWorkload(left, right *rawSeries) bool {
	if workloadAffected(left) && workloadAffected(right) {
		return true
	}

	if left.Group == "network" || left.Group == "storage" {
		left, right = right, left
	}

	switch right.Group {
	case "network":
		return left.Name == "softirqs/net-rx" || left.Name == "softirqs/net-tx"
	case "storage":
		return left.Name == "softirqs/block" || left.Base == "pressure-io" || left.Base == "memory-paging" || left.Base == "memory-swap"
	}

	return false
}

func workloadAffected(trial *rawSeries) bool {
	// System counters can include our own scheduler, faults and reclaim.
	// Process probes separately discard deltas crossing a workload epoch.
	switch trial.Group {
	case "cpu-timing", "memory", "pressure":
		return true
	}

	return trial.Base == "clock-comparison" || trial.Base == "storage:cached-read"
}

func counterOverlap(left, right *rawSeries) bool {
	if !left.activityCounter() || !right.activityCounter() {
		return false
	}

	// Full pressure time is a subset of some pressure time.
	if left.Group == "pressure" && left.Base == right.Base && left.Name != right.Name {
		return true
	}

	if left.Base == "softirqs" {
		left, right = right, left
	}

	// The /proc/stat total already includes every /proc/softirqs class.
	return left.Name == "interrupts/softirq" && right.Base == "softirqs"
}

func comparisonWidth(left, right *rawSeries) time.Duration {
	if left.Planned > 0 && right.Planned > 0 {
		return hardwareBin
	}

	if left.Schedule == "timing" && right.Schedule == "timing" {
		return 10 * time.Microsecond
	}

	return sharedBin
}

func TestCenteredDependencies(t *testing.T) {
	var report assessmentReport

	pairs := make(map[pairKey]*relationship)

	for window := range 4 {
		left := rawSeries{Name: "llc-target", Base: "llc-target", Alias: "llc-target", Role: "duration", Schedule: "timing", Group: "cpu-timing"}
		right := rawSeries{Name: "private/energy", Base: "private", Alias: "telemetry.energy.001.energy", Role: "counter delta", Schedule: "activity", Group: "telemetry:private"}

		for index := range 16 {
			// Opposing window offsets would reverse an uncentered comparison.
			value := int64(index + window*100)
			end := time.Duration(index+1) * sharedBin

			left.Values = append(left.Values, value)
			left.Times = append(left.Times, end)
			left.Accepted = append(left.Accepted, true)

			right.Values = append(right.Values, int64(400-window*100+index))
			right.Times = append(right.Times, end)
			right.Intervals = append(right.Intervals, sharedBin)
			right.Accepted = append(right.Accepted, index < 8 && window != 3)
		}

		raw := []rawSeries{left, right}

		if window%2 == 1 {
			raw[0], raw[1] = raw[1], raw[0]
		}

		accepted := []rawSeries{raw[0].acceptedOnly(), raw[1].acceptedOnly()}

		rows := make([]summary, 2)
		report.compareWindow(pairs, rows, raw, accepted, window/2+1)

		if rows[0].Comparable != 0 || rows[1].Comparable != 0 {
			t.Fatal("sparse window treated as comparable")
		}
	}

	if len(report.Relationships) != 1 {
		t.Fatal("split pair after discovery order changed")
	}

	pair := report.Relationships[0]
	pair.Raw.finish()
	pair.Accepted.finish()

	if pair.Raw.Bins != 64 || pair.Raw.Windows != 4 || pair.Raw.Starts != 2 || pair.Raw.Correlation == nil || *pair.Raw.Correlation != 1 || pair.Raw.ByStart.Positive != 2 || pair.Raw.ByWindow.Comparable != 0 {
		t.Fatal(pair.Raw)
	}

	if pair.Accepted.Bins != 24 || pair.Accepted.Windows != 3 || pair.Accepted.Starts != 2 || pair.Accepted.Correlation != nil || pair.Accepted.Reason != "insufficient overlap" {
		t.Fatal(pair.Accepted)
	}

	data, err := json.Marshal(report)
	if err != nil || strings.Contains(string(data), "private") {
		t.Fatal("private pair identity escaped")
	}
}

func TestCenteredEvidence(t *testing.T) {
	var (
		constant pooled
		changing pooled
	)

	for start := 1; start <= 2; start++ {
		var (
			flat     pairedStats
			reversed pairedStats
		)

		for index := range assessmentFloor {
			flat.add(float64(start), float64(start))
			reversed.add(float64(index), float64(index*(3-2*start)))
		}

		constant.add(start, pairedStats{count: 1})
		constant.add(start, flat)
		changing.add(start, reversed)
	}

	constant.finish()
	changing.finish()

	if constant.Correlation != nil || constant.Reason != "no variation" || constant.Singletons != 2 || constant.Bins != 64 || constant.Varying != 0 {
		t.Fatal(constant)
	}

	if changing.ByWindow.Positive != 1 || changing.ByWindow.Negative != 1 || changing.ByStart.Negative != 1 || *changing.Correlation != 0 {
		t.Fatal(changing)
	}

	irq := rawSeries{Base: "interrupts", Name: "interrupts/irq", Role: "counter delta", Schedule: "activity"}

	switches := irq
	switches.Name = "interrupts/switches"

	if !comparablePair(&irq, &switches) || comparablePair(&irq, &irq) {
		t.Fatal("incorrect same-acquisition comparison")
	}
}

func TestAcceptedRestart(t *testing.T) {
	roles := []string{"counter delta", "device value"}

	for _, role := range roles {
		current := rawSeries{Schedule: "activity", Role: role}
		previous := current
		trials := []*rawSeries{&previous, &current}

		for index := range assessmentFloor + 2 {
			for position, trial := range trials {
				interval := time.Duration(position+1) * time.Millisecond
				end := time.Duration(index+1)*sharedBin + interval
				value := int64((index * 7) % 13)

				trial.Times = append(trial.Times, end, end+1)
				trial.Accepted = append(trial.Accepted, index != position*12, false)
				trial.Intervals = append(trial.Intervals, interval, 1)
				trial.Deltas = append(trial.Deltas, value-6, -1000)
				trial.Values = append(trial.Values, value*interval.Milliseconds(), int64(10000*index))
			}
		}

		before := previous.acceptedOnly()
		after := current.acceptedOnly()

		pair := after.alignedRestart(&before)
		if pair.Count != assessmentFloor || pair.Correlation == nil || math.Abs(*pair.Correlation-1) > 1e-12 || pair.Method != after.comparisonMethod() || pair.Match == nil || *pair.Match != 1 {
			t.Fatal(pair)
		}

		if role == "device value" && after.Role != "signed gauge delta" {
			t.Fatal("lost signed gauge deltas")
		}

		current.Accepted[2] = false
		after = current.acceptedOnly()

		pair = after.alignedRestart(&before)
		if pair.Count != assessmentFloor-1 || pair.Correlation != nil || pair.Match != nil || pair.Reason != "insufficient overlap" || after.alignedRestart(nil).Reason == "" {
			t.Fatal(pair)
		}
	}
}

func TestAcceptedRestartHardware(t *testing.T) {
	raw := rawSeries{Schedule: "hardware", Role: "byte", Planned: WindowBytes}

	for index := range WindowBytes {
		bin := index / len(Batch{})

		raw.Times = append(raw.Times, time.Duration(bin)*hardwareBin)
		raw.Values = append(raw.Values, int64(bin))
		raw.Accepted = append(raw.Accepted, true)
	}

	previous := raw.acceptedOnly()
	pair := previous.alignedRestart(&previous)

	if pair.Count != assessmentFloor || pair.Bin != hardwareBin || pair.Match == nil || *pair.Match != 1 {
		t.Fatal("hardware overlap must count transactions", pair)
	}

	clear(raw.Accepted[:len(Batch{})])
	current := raw.acceptedOnly()

	pair = current.alignedRestart(&previous)
	if pair.Count != assessmentFloor-1 || pair.Correlation != nil || pair.Match != nil {
		t.Fatal("rejected transaction supplied a restart bin", pair)
	}
}
