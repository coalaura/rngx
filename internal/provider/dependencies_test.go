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
	PagingIO       bool          `json:"paging_io_workload_possible,omitempty"`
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

// Compare like representations. Accepted series are filtered before binning.
func (trial *rawSeries) alignedRestart(previous *rawSeries) comparison {
	pair := comparison{Method: trial.comparisonMethod(), Bin: comparisonWidth(trial, trial)}

	if previous == nil {
		pair.Reason = "no previous start"

		return pair
	}

	if previous.Role != trial.Role || previous.Schedule != trial.Schedule || previous.Method != trial.Method {
		pair.Reason = "incompatible measurement"

		return pair
	}

	stats := matchedBins(previous, trial, pair.Bin)

	// A short acquisition can fit entirely between two fine bins in
	// another start. Use at most one summary per scheduled round, or per
	// one-second PDH cadence. Only occupied completion bins count.
	if stats.count < assessmentFloor {
		var width time.Duration

		switch {
		case trial.Schedule == "timing":
			width = sensorBudget / time.Duration(timingRounds)
		case trial.Method == "PDH PhysicalDisk":
			width = time.Second
		}

		if width > pair.Bin {
			coarse := matchedBins(previous, trial, width)
			if coarse.count > stats.count {
				stats = coarse

				pair.Bin = width
				pair.Method += " by acquisition cadence"
			}
		}
	}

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
					PagingIO:       pagingIO(first, second),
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
	if left.DeliverySpacing || right.DeliverySpacing {
		return false
	}

	if left.Base != "" && left.Base == right.Base {
		if strings.HasPrefix(left.Base, "display:") {
			return left.Name != right.Name && left.Role != "read latency" && right.Role != "read latency"
		}

		if counterOverlap(left, right) || pagingIO(left, right) {
			return left.Name != right.Name
		}

		// Linux reports both interrupt and scheduler counts in one /proc/stat read.
		switches := (left.Name == "interrupts/switches") != (right.Name == "interrupts/switches")

		return left.Base == "interrupts" && left.activityCounter() && right.activityCounter() && switches
	}

	return (left.Role == "read latency") == (right.Role == "read latency")
}

func sharedWorkload(left, right *rawSeries) bool {
	if pagingIO(left, right) || workloadAffected(left) && workloadAffected(right) {
		return true
	}

	if left.Group == "graphics" && right.Group == "graphics" {
		return true
	}

	if left.Group == "network" || left.Group == "storage" {
		left, right = right, left
	}

	switch right.Group {
	case "network":
		return left.Name == "softirqs/net-rx" || left.Name == "softirqs/net-tx" || left.Name == "interrupts/softirq"
	case "storage":
		return left.Name == "softirqs/block" || left.Name == "interrupts/softirq" || left.Base == "pressure-io"
	}

	return false
}

// Global VM gauges, page traffic and completed device requests can reflect
// the same work. Caching, compression and merging prevent inferring a
// particular backing device or a subset relation from these labels.
func pagingIO(left, right *rawSeries) bool {
	return pagingChannel(left) && ioChannel(right) || pagingChannel(right) && ioChannel(left)
}

func pagingChannel(trial *rawSeries) bool {
	if trial.Role == "read latency" || trial.Role == "poll spacing" {
		return false
	}

	switch trial.Name {
	case "memory-pages/nr_dirty", "memory-pages/nr_writeback", "process-activity/major-faults":
		return true
	}

	switch trial.Base {
	case "memory-paging", "memory-swap", "memory-compression":
		return true
	}

	return false
}

func ioChannel(trial *rawSeries) bool {
	if trial.Role == "read latency" || trial.Role == "poll spacing" {
		return false
	}

	return pagingChannel(trial) || trial.Group == "storage" && trial.Base != "storage:cached-read" || trial.Base == "pressure-io" || trial.Name == "softirqs/block"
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

	if usageOverlap(left.Name, right.Name) || usageOverlap(right.Name, left.Name) {
		return true
	}

	if left.Base == "softirqs" {
		left, right = right, left
	}

	// The /proc/stat total already includes every /proc/softirqs class.
	return left.Name == "interrupts/softirq" && right.Base == "softirqs"
}

func usageOverlap(total, part string) bool {
	switch total {
	case "process-activity/faults":
		return part == "process-activity/major-faults"
	case "process-activity/switches":
		return part == "process-activity/involuntary"
	case "interrupts/switches":
		return part == "process-activity/switches" || part == "process-activity/involuntary"
	}

	return false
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

func TestPagingRelationships(t *testing.T) {
	disk := rawSeries{Name: "storage:private/writes", Base: "storage:private", Group: "storage", Schedule: "activity", Role: "counter delta", Alias: "storage.001.writes"}
	lanes := []string{"memory-pages/nr_dirty", "memory-pages/nr_writeback", "memory-paging/pgpgout", "memory-swap/pswpout", "memory-compression/zswpwb", "process-activity/major-faults"}

	for _, name := range lanes {
		base, _, _ := strings.Cut(name, "/")
		trial := rawSeries{Name: name, Base: base, Group: "memory", Schedule: "activity", Role: "counter delta", Alias: name}

		if base == "memory-pages" {
			trial.Role = "device value"
		}

		if !pagingIO(&trial, &disk) || !sharedWorkload(&disk, &trial) || counterOverlap(&disk, &trial) {
			t.Fatal("incorrect storage relationship", name)
		}

		var report assessmentReport

		trials := []rawSeries{trial, disk}
		report.compareWindow(make(map[pairKey]*relationship), make([]summary, 2), trials, trials, 1)

		pair := report.Relationships[0]
		if !pair.SharedWorkload || !pair.PagingIO || pair.Overlap || pair.SharedBacking != 0 || pair.Raw.Correlation != nil || pair.Accepted.Correlation != nil {
			t.Fatal("structural and observed dependencies conflated", pair)
		}
	}

	free := rawSeries{Name: "memory-pages/nr_free_pages", Base: "memory-pages", Group: "memory", Role: "device value"}

	dirty := free
	dirty.Name = "memory-pages/nr_dirty"

	writeback := dirty
	writeback.Name = "memory-pages/nr_writeback"

	if pagingIO(&free, &disk) || !comparablePair(&dirty, &writeback) || counterOverlap(&dirty, &writeback) {
		t.Fatal("incorrect gauge dependencies")
	}

	total := rawSeries{Name: "process-activity/faults", Base: "process-activity", Schedule: "activity", Role: "counter delta"}

	part := total
	part.Name = "process-activity/major-faults"

	if !comparablePair(&total, &part) || !counterOverlap(&part, &total) || !counterOverlap(&total, &part) {
		t.Fatal("omitted inclusive process counters")
	}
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

func TestAcceptedSpacingComparisons(t *testing.T) {
	spacing := rawSeries{Name: "active/poll-ns", Base: "active", Alias: "active.poll-ns", Schedule: "activity", Role: "poll spacing"}
	peer := rawSeries{Name: "timer", Base: "timer", Alias: "timer", Schedule: "timing", Role: "duration"}

	for index := range assessmentFloor {
		end := time.Duration(index+1) * sharedBin
		value := int64(index%5 + 1)

		spacing.Times = append(spacing.Times, end, end+1)
		spacing.Values = append(spacing.Values, value, int64(1000-index))
		spacing.Accepted = append(spacing.Accepted, true, false)

		peer.Times = append(peer.Times, end)
		peer.Values = append(peer.Values, value)
		peer.Accepted = append(peer.Accepted, true)
	}

	var report assessmentReport

	raw := []rawSeries{spacing, peer}
	accepted := []rawSeries{spacing.acceptedOnly(), peer.acceptedOnly()}
	rows := make([]summary, len(raw))

	report.compareWindow(make(map[pairKey]*relationship), rows, raw, accepted, 1)

	if len(report.Relationships) != 1 || !report.Relationships[0].SharedTimer || report.Relationships[0].Accepted.Bins != assessmentFloor {
		t.Fatal("missing timing relationship", report.Relationships)
	}

	pair := rows[0].Accepted.Strongest
	if pair == nil || pair.Correlation == nil || math.Abs(*pair.Correlation-1) > 1e-12 || rows[0].Accepted.Comparison != "bin mean" {
		t.Fatal("rejected spacing changed accepted dependencies", pair)
	}

	previous := spacing
	previous.Values = peer.Values
	previous.Times = peer.Times
	previous.Accepted = peer.Accepted

	restart := accepted[0].alignedRestart(&previous)

	if restart.Count != assessmentFloor || restart.Match == nil || *restart.Match != 1 || restart.Method != "bin mean" {
		t.Fatal("rejected spacing changed restart comparison", restart)
	}

	peer.Role = "read latency"

	if comparablePair(&spacing, &peer) {
		t.Fatal("compared spacing to diagnostic latency")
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

func TestRestartCadence(t *testing.T) {
	timing := rawSeries{Schedule: "timing", Base: "cache-transfer", Role: "duration"}
	snapshot := rawSeries{Schedule: "activity", Method: "PDH PhysicalDisk", Role: "counter delta"}
	cases := map[time.Duration]rawSeries{sharedBin: timing, time.Second: snapshot}

	for width, current := range cases {
		previous := current

		for index := range assessmentFloor + 1 {
			end := time.Duration(index+1) * width
			value := int64(index * index)

			previous.Times = append(previous.Times, end+width/8)
			previous.Values = append(previous.Values, value)
			previous.Intervals = append(previous.Intervals, width)
			previous.Accepted = append(previous.Accepted, index != 2)

			current.Times = append(current.Times, end+width/2, end+width/2+1)
			current.Values = append(current.Values, value, value)
			current.Intervals = append(current.Intervals, width/2, width/2)
			current.Accepted = append(current.Accepted, true, true)
		}

		aligned := current.alignedRestart(&previous)
		if aligned.Bin != width || aligned.Count != assessmentFloor+1 || aligned.Correlation == nil || !strings.Contains(aligned.Method, "cadence") {
			t.Fatal("missing raw cadence comparison", aligned)
		}

		before := previous.acceptedOnly()
		after := current.acceptedOnly()
		aligned = after.alignedRestart(&before)

		if aligned.Count != assessmentFloor || aligned.Correlation == nil {
			t.Fatal("duplicated observations or lost overlap", aligned)
		}

		before.Times = before.Times[1:]
		before.Values = before.Values[1:]
		aligned = after.alignedRestart(&before)

		if aligned.Count != assessmentFloor-1 || aligned.Correlation != nil || aligned.Match != nil {
			t.Fatal("comparison below floor", aligned)
		}

		previous.Times = current.Times
		previous.Values = make([]int64, len(current.Values))
		previous.Intervals = current.Intervals
		aligned = current.alignedRestart(&previous)

		if aligned.Bin != comparisonWidth(&current, &previous) || aligned.Reason != "no variation" {
			t.Fatal("replaced sufficient fine overlap", aligned)
		}
	}
}
