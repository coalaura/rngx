package provider

import (
	"context"
	"encoding/gob"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const (
	assessmentStarts  = 5
	assessmentWindows = 3
	maxTrialBytes     = 32 << 20
)

// Only these summaries cross the report boundary. No free-form labels,
// device paths, error strings, sample sequences or acquisition timestamps.
type assessmentReport struct {
	Schema          string           `json:"schema"`
	Target          string           `json:"target"`
	Go              string           `json:"go"`
	Revision        string           `json:"revision,omitempty"`
	Timer           string           `json:"timer"`
	Evidence        string           `json:"registry"`
	Starts          int              `json:"starts"`
	Windows         int              `json:"windows_per_start"`
	Floor           int              `json:"comparison_floor"`
	HardwareBytes   int              `json:"hardware_bytes_per_window"`
	HardwareBin     time.Duration    `json:"hardware_bin_ns"`
	SharedBin       time.Duration    `json:"shared_bin_ns"`
	SensorLimit     int              `json:"sensor_sample_limit"`
	SensorBudget    time.Duration    `json:"window_ns"`
	Extension       time.Duration    `json:"sensor_extension_ns"`
	SnapshotBudget  time.Duration    `json:"snapshot_window_ns,omitempty"`
	Spacing         time.Duration    `json:"hardware_spacing_ns"`
	ActivitySpacing time.Duration    `json:"activity_spacing_ns"`
	TimingRounds    int              `json:"timing_rounds"`
	ActivityRounds  int              `json:"activity_rounds"`
	Discovery       []startDiscovery `json:"discovery_issues,omitempty"`
	Collectors      []acquisition    `json:"collectors"`
	Trials          []summary        `json:"trials"`
	Relationships   []*relationship  `json:"within_window_centered_dependencies"`
	OmittedPairs    int              `json:"untracked_pair_windows"`
}

type startDiscovery struct {
	Start  int              `json:"start"`
	Issues []DiscoveryIssue `json:"issues"`
}

type childCapture struct {
	Windows [][]rawSeries
	Issues  []DiscoveryIssue
}

type acquisition struct {
	parameters
	Start             int            `json:"start"`
	Window            int            `json:"window"`
	Source            string         `json:"source"`
	Storage           *storageInfo   `json:"storage_topology,omitempty"`
	Status            string         `json:"status"`
	Assurance         Assurance      `json:"assurance"`
	Scheduled         int            `json:"scheduled"`
	Attempts          int            `json:"attempts"`
	Deferred          int            `json:"deferred"`
	Accepted          int            `json:"accepted"`
	Reasons           map[string]int `json:"not_accepted,omitempty"`
	Details           map[string]int `json:"quarantine_causes,omitempty"`
	Baselines         int            `json:"burst_baselines,omitempty"`
	WorkloadBaselines int            `json:"burst_workload_baselines,omitempty"`
	Idle              int            `json:"burst_idle_polls,omitempty"`
	Latency           time.Duration  `json:"collection_ns"`
	Setup             time.Duration  `json:"setup_ns,omitempty"`
	SetupErr          string         `json:"setup_error,omitempty"`
	ReadTime          time.Duration  `json:"hardware_read_ns,omitempty"`
	Method            string         `json:"method,omitempty"`
}

type summary struct {
	Start           int           `json:"start"`
	Window          int           `json:"window"`
	Source          string        `json:"source"`
	Family          string        `json:"family"`
	Schedule        string        `json:"schedule"`
	Kind            Kind          `json:"kind"`
	Assurance       Assurance     `json:"collector_assurance"`
	Candidate       bool          `json:"physical_candidate"`
	Eligible        bool          `json:"physical_eligible"`
	Exclusion       string        `json:"exclusion,omitempty"`
	Evidence        string        `json:"evidence,omitempty"`
	Planned         int           `json:"planned"`
	Samples         int           `json:"samples"`
	Truncated       bool          `json:"truncated"`
	Collector       string        `json:"collector"`
	Role            string        `json:"measurement"`
	Changes         int           `json:"changes"`
	Span            time.Duration `json:"observed_span_ns"`
	MinSpacing      time.Duration `json:"min_poll_spacing_ns,omitempty"`
	MaxSpacing      time.Duration `json:"max_poll_spacing_ns,omitempty"`
	Rate            *float64      `json:"symbols_per_second"`
	RateReason      string        `json:"rate_unavailable,omitempty"`
	Deviation       *float64      `json:"sample_sd"`
	Marginal        *float64      `json:"marginal_bits"`
	IID             *float64      `json:"iid_only_lower99"`
	Unavailable     string        `json:"iid_unavailable,omitempty"`
	LongestRun      int           `json:"longest_run"`
	Lag             *float64      `json:"lag1_r"`
	Period          int           `json:"peak_lag"`
	Agreement       float64       `json:"peak_match"`
	Prediction      *float64      `json:"online_transition_hit_rate"`
	Restart         comparison    `json:"previous_start"`
	AlignedRaw      *comparison   `json:"previous_start_aligned,omitempty"`
	RestartRate     *comparison   `json:"previous_start_rate_per_second,omitempty"`
	AcceptedRestart comparison    `json:"accepted_previous_start"`
	Channel         string        `json:"channel_state,omitempty"`
	Acceptance      string        `json:"sample_acceptance"`
	OmittedSamples  int           `json:"omitted_samples"`
	AcceptedSamples int           `json:"accepted_samples"`
	AcceptedChannel string        `json:"accepted_channel_state,omitempty"`
	Accepted        dependencies  `json:"accepted_dependencies"`
	dependencies
}

type dependencies struct {
	Comparison string               `json:"comparison_method,omitempty"`
	Peers      int                  `json:"peers"`
	Comparable int                  `json:"comparable"`
	Coverage   map[string]*coverage `json:"coverage,omitempty"`
	Strongest  *comparison          `json:"strongest,omitempty"`
	Hardware   []comparison         `json:"hardware_pairs,omitempty"`
}

type coverage struct {
	Peers      int            `json:"peers"`
	Comparable int            `json:"comparable"`
	Bin        time.Duration  `json:"bin_ns"`
	MaxOverlap int            `json:"max_overlap"`
	Reasons    map[string]int `json:"unavailable,omitempty"`
}

type comparison struct {
	Method         string        `json:"method,omitempty"`
	Peer           string        `json:"peer,omitempty"`
	PeerMethod     string        `json:"peer_method,omitempty"`
	SharedGroup    bool          `json:"shared_group,omitempty"`
	SharedSchedule bool          `json:"shared_schedule,omitempty"`
	SharedDevice   bool          `json:"shared_device,omitempty"`
	SharedTimer    bool          `json:"shared_timer_possible,omitempty"`
	SharedWorkload bool          `json:"shared_workload_possible,omitempty"`
	PagingIO       bool          `json:"paging_io_workload_possible,omitempty"`
	SharedBacking  bool          `json:"shared_block_stack,omitempty"`
	Overlap        bool          `json:"overlapping_counters,omitempty"`
	DisplayPair    bool          `json:"display_sequence_timestamp,omitempty"`
	Bin            time.Duration `json:"bin_ns,omitempty"`
	Count          int           `json:"overlap"`
	Correlation    *float64      `json:"r"`
	Match          *float64      `json:"match,omitempty"`
	Reason         string        `json:"unavailable,omitempty"`
}

var (
	assessFlag = flag.Bool("assess", false, "run the native collector assessment")
	childFlag  = flag.Bool("assess-child", false, "private assessment transport")
)

func acquisitionOf(trial *rawSeries, start, window int) acquisition {
	result := acquisition{
		parameters:        trial.Parameters,
		Start:             start,
		Window:            window,
		Source:            trial.Collector,
		Assurance:         trial.collectorAssurance(),
		Storage:           trial.Storage,
		Scheduled:         trial.Attempts + trial.Deferred,
		Attempts:          trial.Attempts,
		Deferred:          trial.Deferred,
		Accepted:          trial.Attempts - trial.Rejected,
		Reasons:           trial.Reasons,
		Details:           trial.Details,
		Baselines:         trial.Baselines,
		WorkloadBaselines: trial.WorkloadBaselines,
		Idle:              trial.Idle,
		Latency:           trial.Latency,
		Setup:             trial.Setup,
		SetupErr:          trial.SetupErr,
		ReadTime:          trial.ReadTime,
	}

	switch trial.Method {
	case "NIC cross timestamp", "PSI cumulative stalls", "per-category softirqs", "vmstat", "GPU busy percentage", "DRM CRTC sequence":
		result.Method = trial.Method
	case "GetPerformanceInfo", "IP Helper interface statistics", "PDH PhysicalDisk", "DWM composition timing":
		result.Method = trial.Method
	case "Darwin route iflist2", "IOKit block statistics", "Mach host_statistics64":
		result.Method = trial.Method
	case "PTP precise", "PTP extended", "PTP bracketed", "mixed", "sensor change", "hardware bytes":
		result.Method = trial.Method
	case "block completions and service ms, change intervals ns":
		result.Method = "block statistics"
	case "rx/tx packets and bytes, change intervals ns, rtnetlink stats64", "rx/tx packets and bytes, change intervals ns, virtual, rtnetlink stats64":
		result.Method = "rtnetlink stats64"
	case "rx/tx packets and bytes, change intervals ns, sysfs", "rx/tx packets and bytes, change intervals ns, virtual, sysfs":
		result.Method = "network sysfs statistics"
	case "/proc/stat, interrupt and scheduler deltas":
		result.Method = "interrupt and scheduler statistics"
	case "QueryProcessCycleTime", "SystemContextSwitchInformation", "SystemProcessorPerformanceInformation", "CallNtPowerInformation, aggregate MHz and idle states":
		result.Method = trial.Method
	case "getrusage, faults and context switches", "GetProcessMemoryInfo", "proc_pid_rusage v4", "proc_pid_rusage v4, energy accounting and wakeups":
		result.Method = trial.Method
	default:
		timer, suffix, _ := strings.Cut(trial.Method, ", ")
		if timer == "rdtscp" || timer == timerName {
			switch suffix {
			case "", "pointer walk", "private allocation", "private first write", "cached executable preadv2 NOWAIT":
				result.Method = trial.Method
			case "condition wake and acknowledge", "channel round trip", "channel round trip, locked threads", "contested mutex transfer", "atomic ownership round trip", "wakeup error change":
				result.Method = trial.Method
			}
		}
	}

	switch {
	case trial.Method == "mixed":
	case timedPerformance(trial.Base):
		result.Method = "user thread timed dependent loads"
	case trial.Base == "perf:cache-misses":
		result.Method = "user thread pointer walk"
	case trial.Base == "clock-comparison":
		result.Method = "process accounting vs monotonic time"
	}

	switch {
	case trial.SetupErr != "":
		result.Status = "setup failed"
	case trial.Reasons["quarantined"] > 0:
		result.Status = "quarantined"
	case result.Accepted > 0:
		result.Status = "accepted"

		if trial.Rejected > 0 || trial.Deferred > 0 || trial.Truncated || trial.Attempts < trial.Expected {
			result.Status = "partial"
		}
	case result.Scheduled == 0:
		result.Status = "not attempted"
	case trial.Reasons["permission denied"] > 0:
		result.Status = "permission denied"
	case trial.Reasons["unsupported"] > 0:
		result.Status = "unsupported"
	case trial.Reasons["timeout"] > 0:
		result.Status = "timeout"
	case trial.Reasons["wakeup acquisition budget exhausted"] > 0:
		result.Status = "wakeup acquisition budget exhausted"
	case trial.Reasons["read failed"] > 0:
		result.Status = "read failed"
	case trial.Reasons["unavailable"]+trial.Reasons["counter stopped or multiplexed"] > 0:
		result.Status = "unavailable"
	case trial.Reasons["insufficient rate residuals"]+trial.Reasons["residuals within bracket uncertainty"] > 0:
		result.Status = "insufficient clock variation"
	case trial.Reasons["insufficient variation"]+trial.Reasons["shared rate or within bracket uncertainty"]+trial.Reasons["insufficient clock resolution"] > 0:
		result.Status = "insufficient variation"
	case trial.Reasons["inactive"]+trial.Reasons["unchanged sensor"] > 0:
		result.Status = "inactive"
	case trial.Reasons["baseline"]+trial.Reasons["workload baseline"] > 0:
		result.Status = "baseline"
	case trial.Reasons["resource contention"] > 0:
		result.Status = "resource contention"
	default:
		result.Status = trial.Failure
	}

	return result
}

func (pair *comparison) measure(score float64) {
	pair.Reason = unavailable(pair.Count, score)
	if pair.Reason == "" {
		pair.Correlation = new(score)
	}
}

func unavailable(count int, score float64) string {
	switch {
	case count < assessmentFloor:
		return "insufficient overlap"
	case math.IsNaN(score) || math.IsInf(score, 0):
		return "no variation"
	}

	return ""
}

func (trial *rawSeries) comparisonMethod() string {
	switch {
	case trial.activityCounter():
		return "counter rate (sum of deltas / sum of elapsed seconds per completion bin)"
	case trial.Role == "display period":
		return "timestamp ticks per refresh or frame (bin mean)"
	case trial.Role == "signed gauge delta":
		return "signed gauge delta (bin mean)"
	case trial.Role == "device value":
		return "absolute device value (bin mean)"
	}

	return "bin mean"
}

func (row *dependencies) compare(trial, peer *rawSeries, name string) {
	if !comparablePair(trial, peer) {
		return
	}

	width := comparisonWidth(trial, peer)
	row.include(trial, peer, name, width, matchedBins(trial, peer, width))
}

func (row *dependencies) include(trial, peer *rawSeries, name string, width time.Duration, stats pairedStats) {
	score := stats.correlation()
	overlap := stats.count

	row.Comparison = trial.comparisonMethod()
	row.Peers++

	if row.Coverage == nil {
		row.Coverage = make(map[string]*coverage, 4)
	}

	group := row.Coverage[peer.Schedule]
	if group == nil {
		group = &coverage{Bin: width}
		row.Coverage[peer.Schedule] = group
	}

	group.Peers++
	group.MaxOverlap = max(group.MaxOverlap, overlap)

	// Most pairs contribute only to coverage. Allocate detailed diagnostics
	// for hardware and the strongest comparison retained for this row.
	hardware := trial.Planned > 0 && peer.Planned > 0
	reason := unavailable(overlap, score)
	strongest := reason == "" && (row.Strongest == nil || math.Abs(score) > math.Abs(*row.Strongest.Correlation))

	if hardware || strongest {
		pair := comparison{
			Peer:           name,
			PeerMethod:     peer.comparisonMethod(),
			SharedGroup:    trial.Group != "" && trial.Group == peer.Group,
			SharedSchedule: trial.Schedule == peer.Schedule,
			SharedDevice:   trial.Device != "" && trial.Device == peer.Device,
			SharedTimer:    timerDerived(trial) && timerDerived(peer),
			SharedWorkload: sharedWorkload(trial, peer),
			PagingIO:       pagingIO(trial, peer),
			SharedBacking:  trial.Backing != "" && trial.Backing == peer.Backing,
			Overlap:        counterOverlap(trial, peer),
			DisplayPair:    displayPair(trial, peer),
			Bin:            width,
			Count:          overlap,
		}

		pair.measure(score)

		if hardware {
			row.Hardware = append(row.Hardware, pair)
		}

		if strongest {
			row.Strongest = &pair
		}
	}

	if reason != "" {
		if group.Reasons == nil {
			group.Reasons = make(map[string]int)
		}

		switch {
		case len(trial.Values) == 0 || len(peer.Values) == 0:
			reason = "no observations"
		case min(len(trial.Values), len(peer.Values)) < assessmentFloor:
			reason = "insufficient samples"
		}

		group.Reasons[reason]++

		return
	}

	row.Comparable++
	group.Comparable++
}

func timerDerived(trial *rawSeries) bool {
	switch trial.Role {
	case "duration", "poll spacing", "read latency", "display period", "phase-ns", "drift-ns", "fluctuation-ns", "bracket-ns":
		return true
	}

	if trial.activityCounter() {
		switch {
		case trial.Group == "pressure", strings.HasPrefix(trial.Base, "display:"):
			return true
		case strings.HasSuffix(trial.Name, "/service-ns"), strings.HasSuffix(trial.Name, "-100ns"), strings.HasSuffix(trial.Name, "-ms"), strings.HasSuffix(trial.Name, "/residency-us"):
			return true
		}
	}

	return timedPerformance(trial.Base)
}

// Filter before binning: even one rejected acquisition can change the
// mean or elapsed-time denominator of a bin containing accepted data.
func (trial *rawSeries) acceptedOnly() rawSeries {
	filtered := *trial
	values := trial.Values

	if trial.Schedule == "activity" && trial.Role == "device value" {
		filtered.Role = "signed gauge delta"
		filtered.Deltas = nil
		values = trial.Deltas
	}

	limit := min(len(values), len(trial.Values), len(trial.Times), len(trial.Accepted))

	if trial.diagnostic() {
		limit = 0
	}

	count := 0

	for _, accepted := range trial.Accepted[:limit] {
		if accepted {
			count++
		}
	}

	if count == len(values) && count == len(trial.Times) {
		filtered.Values = values

		return filtered
	}

	filtered.Values = make([]int64, 0, count)
	filtered.Times = make([]time.Duration, 0, count)
	filtered.Intervals = nil

	if len(trial.Intervals) > 0 {
		filtered.Intervals = make([]time.Duration, count)
	}

	for index := range limit {
		if !trial.Accepted[index] {
			continue
		}

		if index < len(trial.Intervals) {
			filtered.Intervals[len(filtered.Values)] = trial.Intervals[index]
		}

		filtered.Values = append(filtered.Values, values[index])
		filtered.Times = append(filtered.Times, trial.Times[index])
	}

	return filtered
}

// Times are relative to each window's origin. A missed poll or a fresh
// baseline must not shift later completions against the previous start.
func (trial *rawSeries) restartRate(previous *rawSeries) *comparison {
	if !trial.activityCounter() {
		return nil
	}

	pair := trial.alignedRestart(previous)

	return &pair
}

func (trial *rawSeries) diagnostic() bool {
	return trial.Role == "read latency" || trial.DeliverySpacing
}

func (trial *rawSeries) collectorAssurance() Assurance {
	incomplete := trial.Planned > 0 && (len(trial.Values) != trial.Planned || trial.Attempts != trial.Expected)
	if trial.Assurance == "" || trial.Rejected > 0 || trial.Deferred > 0 || trial.Truncated || trial.Failure != "" || trial.SetupErr != "" || incomplete {
		return Rejected
	}

	if trial.Attempts > 0 && trial.Attempts < trial.Expected {
		return Rejected
	}

	return trial.Assurance
}

func (trial *rawSeries) channelState() string {
	if len(trial.Values) < 2 {
		return "insufficient samples"
	}

	first := trial.Values[0]

	for _, value := range trial.Values[1:] {
		if value != first {
			return "varying"
		}
	}

	if trial.activityCounter() && first == 0 {
		return "inactive"
	}

	return "constant"
}

func describe(trial *rawSeries, prior []int64) summary {
	accepted := trial.acceptedOnly()

	return describeAccepted(trial, &accepted, prior)
}

func describeAccepted(trial, accepted *rawSeries, prior []int64) summary {
	values := trial.Values

	row := summary{
		Family:          PublicFamily(trial.Group),
		Schedule:        trial.Schedule,
		Kind:            trial.Kind,
		Assurance:       trial.collectorAssurance(),
		Candidate:       trial.Candidate,
		Exclusion:       trial.Exclusion,
		Samples:         len(values),
		Planned:         trial.Planned,
		Truncated:       trial.Truncated,
		Collector:       trial.Collector,
		Role:            trial.Role,
		Evidence:        trial.Evidence,
		AcceptedSamples: len(accepted.Values),
		OmittedSamples:  trial.Omitted,
	}

	switch {
	case trial.diagnostic():
		row.Acceptance = "diagnostic only"
	case row.AcceptedSamples == 0 && row.OmittedSamples > 0:
		row.Acceptance = "omitted"
	case row.AcceptedSamples == 0:
		row.Acceptance = "none"
	case row.AcceptedSamples < row.Samples:
		row.Acceptance = "partial"
	default:
		row.Acceptance = "all"
	}

	if trial.Schedule != "hardware" {
		row.Channel = trial.channelState()

		if row.AcceptedSamples > 0 {
			row.AcceptedChannel = accepted.channelState()
		}
	}

	row.Eligible = row.Candidate && (row.Assurance == Qualified || row.Assurance == Validated)
	if row.Candidate && !row.Eligible {
		row.Exclusion = "incomplete or rejected trial"
	}

	if len(trial.Times) >= 2 {
		row.Span = trial.Times[len(trial.Times)-1] - trial.Times[0]

		if trial.Schedule == "sensor" {
			row.MinSpacing = row.Span

			for index := 1; index < len(trial.Times); index++ {
				spacing := trial.Times[index] - trial.Times[index-1]
				row.MinSpacing = min(row.MinSpacing, spacing)
				row.MaxSpacing = max(row.MaxSpacing, spacing)
			}
		}
	}

	duration := row.Span
	count := len(values) - 1
	incomplete := trial.Planned > 0 && (len(values) != trial.Planned || trial.Attempts != trial.Expected)

	if trial.Planned > 0 {
		duration = trial.ReadTime
		count = len(values)
	}

	switch {
	case count <= 0:
		row.RateReason = "insufficient observations"
	case incomplete || trial.Truncated:
		row.RateReason = "incomplete capture"
	case duration <= 0 || trial.Unresolved:
		row.RateReason = "duration below timer resolution"
	default:
		row.Rate = new(float64(count) / duration.Seconds())
	}

	row.Restart.Method = "raw positional"
	row.Restart.Count = min(len(prior), len(values))
	row.Restart.measure(correlation(prior, values))

	if row.Restart.Count >= assessmentFloor {
		row.Restart.Match = new(agreement(prior, values))
	}

	if len(values) < 2 {
		row.Unavailable = "insufficient samples"

		return row
	}

	var stats pairedStats

	// Predict the last successor of this symbol using only the prefix.
	// Unseen contexts count as misses, including the first transition.
	successor := make(map[int64]int64, len(values))
	defer clear(successor)

	hits := 0
	run := 1

	stats.add(float64(values[0]), 0)

	for index := 1; index < len(values); index++ {
		previous := values[index-1]
		current := values[index]
		stats.add(float64(current), 0)

		if prediction, known := successor[previous]; known && prediction == current {
			hits++
		}

		successor[previous] = current

		if previous == current {
			run++
		} else {
			row.Changes++
			run = 1
		}

		row.LongestRun = max(row.LongestRun, run)
	}

	row.Prediction = new(float64(hits) / float64(len(values)-1))
	row.Deviation = new(math.Sqrt(stats.varianceLeft / float64(len(values)-1)))
	row.Period, row.Agreement = strongestPeriod(values)
	row.Marginal = new(empiricalMinEntropy(values))

	adjusted, reason := trial.iidMarginalEstimate(*row.Marginal)
	row.Unavailable = reason

	if reason == "" {
		row.IID = new(adjusted)
	}

	auto := correlation(values, values[1:])
	if !math.IsNaN(auto) {
		row.Lag = new(auto)
	}

	return row
}

func publicName(trial *rawSeries, aliases *Aliases) string {
	if trial.Base == "" || trial.Name == trial.Base {
		return aliases.Name(trial.Name, trial.Group)
	}

	lane := strings.TrimPrefix(trial.Name, trial.Base+"/")

	switch lane {
	case "busy-percent", "refreshes", "vblank-ns", "vblank-qpc", "frames", "compose-qpc", "bytes", "service-ns", "service-100ns":
	case "some-us", "full-us", "timer", "net-rx", "net-tx", "block":
	case "nr_free_pages", "nr_anon_pages", "nr_dirty", "nr_writeback", "pgpgin", "pgpgout", "pgsteal_kswapd", "pgsteal_direct", "pswpin", "pswpout", "zswpin", "zswpout", "zswpwb":
	case "available", "committed", "cached", "kernel-paged", "free", "active", "inactive", "wired", "pageins", "pageouts", "reactivated", "purged", "compressed", "decompressed", "swapins", "swapouts":
	case "phase-ns", "drift-ns", "fluctuation-ns", "bracket-ns", "read-ns", "poll-ns":
	case "rx-packets", "tx-packets", "rx-bytes", "tx-bytes", "reads", "writes", "read-ms", "write-ms":
	case "irq", "softirq", "switches", "forks", "entries", "power", "energy", "kHz", "transitions", "residency-us":
	case "faults", "major-faults", "involuntary", "cycles", "instructions", "runnable", "interrupt-wakeups", "idle-wakeups", "billed-energy", "serviced-energy":
	case "page-faults", "interrupts", "dpc-100ns", "irq-100ns", "idle-100ns", "MHz", "idle-state":
	default:
		return aliases.Name(trial.Name, "other")
	}

	return aliases.Name(trial.Base, trial.Group) + "." + lane
}

// A private, size-limited pipe carries the prefixes needed for restart
// comparisons. Never put child output in a test log, even on failure.
func coldStart(t *testing.T) childCapture {
	t.Helper()

	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second+assessmentWindows*max(sensorBudget+sensorExtension, snapshotBudget))
	defer cancel()

	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRawCollectors$", "-assess", "-assess-child")
	child.Stdin = strings.NewReader("capture")

	pipe, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}

	err = child.Start()
	if err != nil {
		t.Fatal(err)
	}

	var captured childCapture

	decoder := gob.NewDecoder(io.LimitReader(pipe, maxTrialBytes))

	err = decoder.Decode(&captured)
	if err != nil {
		cancel()
	}

	waitErr := child.Wait()
	if err != nil || waitErr != nil || len(captured.Windows) != assessmentWindows {
		t.Fatalf("assessment child failed or exceeded budget: %v", waitErr)
	}

	return captured
}

func captureChild(t *testing.T) {
	request, err := io.ReadAll(io.LimitReader(os.Stdin, 8))
	if err != nil || string(request) != "capture" {
		t.Fatal("expected private assessment pipe")
	}

	sources, issues := DiscoverWithDiagnostics(t.Context())
	registry := assessmentRegistry(sources)
	windows := make([][]rawSeries, assessmentWindows)

	for index := range windows {
		windows[index] = captureWindow(t.Context(), registry, sources, collectionTimeout, sensorExtension, measurementNow)
	}

	err = gob.NewEncoder(os.Stdout).Encode(childCapture{Windows: windows, Issues: issues})
	if err != nil {
		t.Fatal("assessment transport failed")
	}
}

func TestRawCollectors(t *testing.T) {
	if !*assessFlag {
		t.Skip("requires -args -assess")
	}

	if *childFlag {
		captureChild(t)

		return
	}

	report := assessmentReport{
		Schema:          "rngx-descriptive-v8",
		Target:          runtime.GOOS + "/" + runtime.GOARCH,
		Go:              runtime.Version(),
		Timer:           timerName,
		Evidence:        EvidenceVersion,
		Starts:          assessmentStarts,
		Windows:         assessmentWindows,
		Floor:           assessmentFloor,
		HardwareBytes:   hardwareRounds * WindowBytes,
		HardwareBin:     hardwareBin,
		SharedBin:       sharedBin,
		SensorLimit:     sensorLimit,
		SensorBudget:    sensorBudget,
		Extension:       sensorExtension,
		Spacing:         hardwareSpacing,
		ActivitySpacing: activitySpacing,
		TimingRounds:    timingRounds,
		ActivityRounds:  assessmentRounds,
	}

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	output, _ := exec.CommandContext(ctx, "git", "rev-parse", "HEAD").Output()
	cancel()

	revision := strings.TrimSpace(string(output))
	_, err := hex.DecodeString(revision)

	if err == nil && (len(revision) == 40 || len(revision) == 64) {
		report.Revision = revision
	}

	var aliases Aliases

	pairs := make(map[pairKey]*relationship)
	previous := make([]map[string]restartSeries, assessmentWindows)

	for restart := range assessmentStarts {
		captured := coldStart(t)
		if len(captured.Issues) > 0 {
			report.Discovery = append(report.Discovery, startDiscovery{Start: restart + 1, Issues: captured.Issues})
		}

		for window, series := range captured.Windows {
			current := make(map[string]restartSeries, len(series))
			seen := make(map[string]bool, len(series))
			accepted := make([]rawSeries, len(series))
			rows := make([]summary, len(series))

			for index := range series {
				trial := &series[index]
				// Discovery order and availability can change between children.
				trial.Collector = aliases.Name(trial.Base, trial.Group)
				trial.Alias = publicName(trial, &aliases)

				accepted[index] = trial.acceptedOnly()
			}

			for index := range series {
				trial := &series[index]
				if !seen[trial.Base] {
					if trial.Method == "PDH PhysicalDisk" {
						report.SnapshotBudget = snapshotBudget
					}

					report.Collectors = append(report.Collectors, acquisitionOf(trial, restart+1, window+1))
					seen[trial.Base] = true
				}

				prior := previous[window][trial.Name]

				var prefix []int64

				if prior.raw != nil {
					prefix = prior.raw.Values
				}

				row := describeAccepted(trial, &accepted[index], prefix)

				if trial.Schedule == "timing" {
					row.AlignedRaw = new(trial.alignedRestart(prior.raw))
				}

				row.RestartRate = trial.restartRate(prior.raw)
				row.AcceptedRestart = accepted[index].alignedRestart(prior.accepted)
				row.Start = restart + 1
				row.Window = window + 1
				row.Source = trial.Alias

				current[trial.Name] = restartSeries{raw: trial, accepted: &accepted[index]}
				rows[index] = row
			}

			report.compareWindow(pairs, rows, series, accepted, restart+1)
			report.Trials = append(report.Trials, rows...)

			for _, trial := range previous[window] {
				trial.clear()
			}

			previous[window] = current
		}
	}

	for _, window := range previous {
		for _, trial := range window {
			trial.clear()
		}
	}

	for _, pair := range report.Relationships {
		pair.Raw.finish()
		pair.Accepted.finish()
	}

	directory, err := filepath.Abs(os.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	file, err := os.CreateTemp(directory, "rngx-"+runtime.GOOS+"-"+runtime.GOARCH+"-*.json")
	if err != nil {
		t.Fatal(err)
	}

	err = json.NewEncoder(file).Encode(report)
	closeErr := file.Close()

	if err != nil || closeErr != nil {
		os.Remove(file.Name())
		t.Fatal(err, closeErr)
	}

	t.Logf("Report: %s", file.Name())

	t.Logf("%s: %d starts x %d windows, %d series; IID unverified", report.Schema, report.Starts, report.Windows, len(report.Trials))
}

func TestCounterDependencies(t *testing.T) {
	// Each poll completes in a different bin. Alternating early and late
	// completions make the raw deltas track the schedule more than the load.
	counter := func(name string, rates []int64, phase int) rawSeries {
		trial := rawSeries{
			Base:      name,
			Schedule:  "activity",
			Role:      "counter delta",
			Values:    make([]int64, assessmentFloor),
			Times:     make([]time.Duration, assessmentFloor),
			Intervals: make([]time.Duration, assessmentFloor),
		}

		previous := time.Duration(1-phase) * 150 * time.Millisecond

		for index := range trial.Values {
			end := time.Duration(index+1)*sharedBin + time.Duration((index+phase)%2)*150*time.Millisecond
			trial.Times[index] = end
			trial.Intervals[index] = end - previous
			trial.Values[index] = rates[index%len(rates)] * (end - previous).Milliseconds()
			previous = end
		}

		return trial
	}

	left := counter("left", []int64{9, 11}, 0)
	independent := counter("independent", []int64{9, 9, 11, 11}, 0)
	constant := counter("constant", []int64{7}, 0)
	dependent := counter("dependent", []int64{18, 22}, 1)

	raw := correlation(left.Values, independent.Values)
	if !(raw > 0.95) {
		t.Fatal("fixture lacks scheduling correlation", raw)
	}

	row := describe(&left, independent.Values)
	rates := left.restartRate(&independent)

	if row.Restart.Correlation == nil || *row.Restart.Correlation != raw || rates.Correlation == nil || math.Abs(*rates.Correlation) > 1e-12 {
		t.Fatal("restart schedule leaked into normalized rates", row.Restart, rates)
	}

	rates = left.restartRate(&dependent)
	if rates.Correlation == nil || math.Abs(*rates.Correlation-1) > 1e-12 {
		t.Fatal("missed proportional restart rates", rates)
	}

	rates = left.restartRate(&constant)
	if rates.Correlation != nil || rates.Reason != "no variation" {
		t.Fatal("constant restart rate", rates)
	}

	row.compare(&left, &independent, independent.Base)

	if row.Strongest == nil || math.Abs(*row.Strongest.Correlation) > 1e-12 {
		t.Fatal("independent rates should be uncorrelated", row.Strongest)
	}

	row.compare(&left, &dependent, dependent.Base)

	if row.Strongest.Peer != dependent.Base || math.Abs(*row.Strongest.Correlation-1) > 1e-12 {
		t.Fatal("missed proportional activity under different schedules", row.Strongest)
	}

	data, err := json.Marshal(row)
	if err != nil || !strings.Contains(string(data), `"comparison_method":"counter rate`) || !strings.Contains(string(data), `"peer_method":"counter rate`) {
		t.Fatal("missing counter comparison method", err, string(data))
	}

	flat := describe(&constant, nil)
	flat.compare(&constant, &left, left.Base)

	if flat.Deviation == nil || *flat.Deviation <= 0 || flat.Comparable != 0 || flat.Coverage["activity"].Reasons["no variation"] != 1 {
		t.Fatal("constant rate must retain raw variation only", flat)
	}

	dependent.Intervals[0] = 0

	rates = left.restartRate(&dependent)
	if rates.Correlation != nil || rates.Count != assessmentFloor-1 || rates.Reason != "insufficient overlap" {
		t.Fatal("missing restart interval", rates)
	}

	limited := describe(&left, nil)
	limited.compare(&left, &dependent, dependent.Base)

	if limited.Comparable != 0 || limited.Coverage["activity"].Reasons["insufficient overlap"] != 1 {
		t.Fatal("missing interval must not satisfy the overlap floor", limited)
	}
}

func TestRestartCompletionBins(t *testing.T) {
	previous := rawSeries{Schedule: "activity", Role: "counter delta"}
	current := previous

	// Lose the first bin in one start and a middle bin in the other.
	// Two uneven polls in the current start have the same aggregate rate
	// as the previous start, but very different individual rates.
	for index := range assessmentFloor + 2 {
		start := time.Duration(index) * sharedBin
		rate := int64(1 + index*7%13)

		if index != 0 {
			previous.Times = append(previous.Times, start+200*time.Millisecond)
			previous.Intervals = append(previous.Intervals, 200*time.Millisecond)
			previous.Values = append(previous.Values, rate*200)
		}

		if index != assessmentFloor/2 {
			first := time.Duration(25+index%3*25) * time.Millisecond
			current.Times = append(current.Times, start+first, start+150*time.Millisecond)
			current.Intervals = append(current.Intervals, first, 150*time.Millisecond-first)
			current.Values = append(current.Values, 0, rate*150)
		}
	}

	raw := describe(&current, previous.Values).Restart
	if raw.Method != "raw positional" || raw.Bin != 0 || raw.Count != len(previous.Values) || raw.Match == nil || *raw.Match != agreement(previous.Values, current.Values) {
		t.Fatal("lost positional restart statistics", raw)
	}

	rates := current.restartRate(&previous)
	if rates.Method != current.comparisonMethod() || rates.Bin != sharedBin || rates.Count != assessmentFloor || rates.Correlation == nil || math.Abs(*rates.Correlation-1) > 1e-12 {
		t.Fatal("misaligned restart rates", rates)
	}

	previous.Intervals[0] = previous.Times[0] + 1

	rates = current.restartRate(&previous)
	if rates.Count != assessmentFloor-1 || rates.Correlation != nil || rates.Reason != "insufficient overlap" {
		t.Fatal("invalid interval supplied overlap", rates)
	}

	previous.Intervals = nil

	rates = current.restartRate(&previous)
	if rates.Count != 0 || rates.Correlation != nil || rates.Reason != "insufficient overlap" {
		t.Fatal("missing intervals supplied overlap", rates)
	}
}

func TestGaugeDependencies(t *testing.T) {
	gauge := func(name string, period int) rawSeries {
		trial := rawSeries{Base: name, Schedule: "activity", Role: "device value"}
		value := int64(1000)

		for index := range assessmentFloor {
			delta := int64(-1 + 6*(index/period%2))
			value += delta
			trial.Times = append(trial.Times, time.Duration(index+1)*sharedBin)
			trial.Values = append(trial.Values, value)
			trial.Deltas = append(trial.Deltas, delta)
			trial.Accepted = append(trial.Accepted, true)
		}

		return trial
	}

	left := gauge("left", 1)
	peer := gauge("peer", 2)

	accepted := left.acceptedOnly()
	other := peer.acceptedOnly()

	row := describe(&left, nil)
	row.compare(&left, &peer, peer.Base)
	row.Accepted.compare(&accepted, &other, peer.Base)

	if row.Strongest == nil || *row.Strongest.Correlation < 0.98 || row.Accepted.Strongest == nil || math.Abs(*row.Accepted.Strongest.Correlation) > 1e-12 {
		t.Fatal("absolute gauge trend leaked into signed inputs", row.Strongest, row.Accepted.Strongest)
	}

	if row.Comparison != "absolute device value (bin mean)" || row.Strongest.PeerMethod != row.Comparison || row.Accepted.Comparison != "signed gauge delta (bin mean)" || row.Accepted.Strongest.PeerMethod != row.Accepted.Comparison {
		t.Fatal("missing gauge representations", row.Comparison, row.Accepted.Comparison)
	}

	left.Deltas = nil

	missing := left.acceptedOnly()
	if len(missing.Values) != 0 || len(missing.Times) != 0 {
		t.Fatal("substituted readings for missing gauge inputs")
	}

	left.Schedule = "sensor"

	sensor := left.acceptedOnly()
	if len(sensor.Values) != assessmentFloor || sensor.Values[0] != 999 || sensor.comparisonMethod() != row.Comparison {
		t.Fatal("lost absolute sensor inputs", sensor.Values)
	}
}

func TestAcceptedDependencies(t *testing.T) {
	left := rawSeries{Base: "left", Schedule: "sensor"}
	peer := rawSeries{Base: "peer", Schedule: "sensor"}

	for index := range assessmentFloor {
		// A large common rejected reading in each bin dominates raw means.
		end := time.Duration(index+1) * sharedBin
		rejected := int64(index * 100)

		left.Times = append(left.Times, end, end+1)
		left.Values = append(left.Values, rejected, int64(index%2))
		left.Accepted = append(left.Accepted, false, true)

		peer.Values = append(peer.Values, int64(index/2%2), rejected)
		peer.Accepted = append(peer.Accepted, true, false)
	}

	peer.Times = left.Times

	accepted := left.acceptedOnly()
	other := peer.acceptedOnly()

	row := describe(&left, nil)
	row.compare(&left, &peer, peer.Base)
	row.Accepted.compare(&accepted, &other, peer.Base)

	if row.Strongest == nil || *row.Strongest.Correlation < 0.99 || row.Accepted.Strongest == nil || math.Abs(*row.Accepted.Strongest.Correlation) > 1e-12 {
		t.Fatal("rejected observations distorted accepted rankings", row.Strongest, row.Accepted.Strongest)
	}
}

func TestChannelState(t *testing.T) {
	trial := rawSeries{Schedule: "activity", Role: "counter delta", Values: []int64{0, 0}}
	if describe(&trial, nil).Channel != "inactive" {
		t.Fatal("zero deltas reported as active")
	}

	trial.Role = "device value"
	if describe(&trial, nil).Channel != "constant" || trial.restartRate(nil) != nil {
		t.Fatal("gauge treated as cumulative activity")
	}

	trial.Values[1]++

	if describe(&trial, nil).Channel != "varying" {
		t.Fatal("missed channel recovery")
	}
}

func TestPerformanceTimerMetadata(t *testing.T) {
	peer := rawSeries{Base: "execution-jitter", Schedule: "timing", Role: "duration"}

	for index := range assessmentFloor {
		peer.Times = append(peer.Times, time.Duration(index)*time.Millisecond)
		peer.Values = append(peer.Values, int64(index))
	}

	methods := map[string]string{
		"perf:instructions":     "user thread timed dependent loads",
		"perf:branches":         "user thread timed dependent loads",
		"perf:branch-misses":    "user thread timed dependent loads",
		"perf:cache-references": "user thread timed dependent loads",
		"perf:cache-misses":     "user thread pointer walk",
		"perf:cycles":           "",
	}

	for base, method := range methods {
		trial := rawSeries{Base: base, Schedule: "timing", Role: "counter delta", Times: peer.Times, Values: peer.Values}

		report := acquisitionOf(&trial, 1, 1)
		if report.Method != method {
			t.Errorf("%s: method %q, want %q", base, report.Method, method)
		}

		var row summary

		row.compare(&trial, &peer, peer.Base)

		timed := method == "user thread timed dependent loads"
		if row.Strongest == nil || row.Strongest.SharedTimer != timed {
			t.Errorf("%s: expected shared timer %t, got %+v", base, timed, row.Strongest)
		}
	}
}

func TestAssessmentMethods(t *testing.T) {
	var calibrated capture

	for speed := range 2 {
		var ticks uint64

		read := func() uint64 {
			ticks++

			return ticks
		}

		work := func() {
			ticks += uint64(speed * 64)
		}

		// Constant durations still fail health checks; calibration remains diagnostic.
		result := Result{attempted: true, Method: timerName}
		result.Err = measureAdaptive(t.Context(), &result, read, 128, work)
		calibrated.record(&result)
	}

	timing := calibrated.series("timing", new(Result))

	measurement := acquisitionOf(&timing, 1, 1)
	if measurement.Method != timerName || measurement.MinMultiplier != 1 || measurement.MaxMultiplier != 8 || measurement.Accepted != 0 {
		t.Fatal(measurement)
	}

	var adaptive capture

	adaptive.record(&Result{attempted: true, Method: "private 50ms", technique: "sensor change", pollInterval: 50 * time.Millisecond})
	adaptive.record(&Result{attempted: true, Method: "private 2s", technique: "sensor change", pollInterval: 2 * time.Second, Err: ErrInactive})
	sensor := adaptive.series("sensor", new(Result))

	reading := acquisitionOf(&sensor, 1, 1)
	if reading.Method != "sensor change" || reading.MinInterval != 50*time.Millisecond || reading.MaxInterval != 2*time.Second {
		t.Fatal(reading)
	}

	var tap capture

	deferred := Result{Err: errCooling}
	observed := Result{attempted: true, Method: "PTP precise"}

	tap.record(&observed)
	tap.record(&observed)
	tap.record(&Result{attempted: true, Err: ErrUnavailable})
	tap.record(&deferred)

	trial := tap.series("clock", &deferred)
	report := acquisitionOf(&trial, 1, 1)

	if report.Method != "PTP precise" || report.Deferred != 1 || report.Accepted != 2 {
		t.Fatal(report)
	}

	tap.record(&Result{attempted: true, Method: "PTP extended"})
	tap.record(&observed)
	tap.record(&deferred)

	trial = tap.series("clock", &deferred)
	report = acquisitionOf(&trial, 1, 1)

	if report.Method != "mixed" || report.Deferred != 2 || report.Accepted != 4 {
		t.Fatal(report)
	}

	var private capture

	private.record(&Result{attempted: true, Method: "PTP bracketed /dev/private"})
	private.record(&deferred)

	trial = private.series("clock", &deferred)
	report = acquisitionOf(&trial, 1, 1)

	if report.Method != "" {
		t.Fatal("exposed private acquisition method")
	}
}

func TestAssessmentReport(t *testing.T) {
	trial := rawSeries{
		Name:     "/dev/private-machine-id",
		Method:   "private-machine-id",
		Group:    "private-machine-id",
		Planned:  hardwareRounds * WindowBytes,
		Expected: hardwareRounds,
		Attempts: hardwareRounds,
		Latency:  2 * time.Second,
		ReadTime: time.Second,
	}

	for index := range trial.Planned {
		trial.Values = append(trial.Values, int64(index/64%2)+987654321)
		trial.Times = append(trial.Times, time.Duration(index/64)*hardwareBin)
	}

	row := describe(&trial, trial.Values)

	var aliases Aliases

	row.Source = publicName(&trial, &aliases)
	row.compare(&trial, &trial, publicName(&trial, &aliases))

	if row.IID == nil || row.LongestRun != 64 || *row.Prediction < 0.95 || *row.Restart.Match != 1 || row.Rate == nil || *row.Rate != float64(trial.Planned) {
		t.Fatal("missing dependency, restart or read rate measurement")
	}

	if row.Strongest == nil || row.Strongest.Count != trial.Planned/64 || *row.Strongest.Correlation != 1 || !row.Strongest.SharedGroup || row.Strongest.Peer != row.Source {
		t.Fatal("hardware overlap must count bins, not individual bytes")
	}

	other := trial
	other.Times = other.Times[:64]
	other.Values = other.Values[:64]

	row.compare(&trial, &other, "rdseed")

	if row.Comparable != 1 || row.Peers != 2 || row.Hardware[1].Correlation != nil || row.Hardware[1].Reason != "insufficient overlap" {
		t.Fatal("sparse comparison reported")
	}

	trial.Unresolved = true

	unresolved := describe(&trial, nil)
	if unresolved.Rate != nil || unresolved.RateReason == "" {
		t.Fatal("partially unresolved hardware reads must not imply a rate")
	}

	trial.Rejected++
	trial.Reasons = map[string]int{Rejection(fmt.Errorf("private-machine-id: %w", ErrQuarantined)): 1}

	failed := describe(&trial, nil)

	if failed.IID != nil || failed.Unavailable == "" || acquisitionOf(&trial, 1, 1).Status != "quarantined" {
		t.Fatal("rejected trial not distinguished")
	}

	report := assessmentReport{Trials: []summary{row, failed}, Collectors: []acquisition{acquisitionOf(&trial, 1, 1)}}

	data, err := json.Marshal(report)
	if err != nil || strings.Contains(string(data), "987654321") || strings.Contains(string(data), "private-machine-id") {
		t.Fatal("invalid or unsanitized report")
	}
}

func TestReportIdentities(t *testing.T) {
	var aliases Aliases

	check := func(base, lane, group, expected string) {
		t.Helper()

		source := Source{Name: base, Group: group, Kind: Observation, Evidence: "private-id", Exclusion: "private-id"}
		result := Result{Source: source, FreshBytes: 32}

		tap := capture{stream: captureBuffer(1)}
		tap.offer(time.Second, 987654321)
		trial := tap.series(base+lane, &result)

		row := describe(&trial, nil)
		row.Source = publicName(&trial, &aliases)

		if row.Source != expected || row.Kind != Observation || row.Assurance != AssuranceSupplemental || row.Eligible || row.Exclusion != "observation" {
			t.Fatal(row)
		}

		encoded, err := json.Marshal(row)
		if err != nil || strings.Contains(string(encoded), "private-id") || strings.Contains(string(encoded), "987654321") {
			t.Fatal("leaked device metadata or reading")
		}
	}

	check("/sys/private-id/temp3_input", "", "telemetry:private-id", "telemetry.temperature.001")
	check("/sys/private-id/in1_input", "", "telemetry:private-id", "telemetry.voltage.001")
	check("/sys/private-id/temp", "", "telemetry:private-id", "telemetry.temperature.002")
	check("/sys/private-id/energy_uj", "/energy", "telemetry:private-id", "telemetry.energy.001.energy")
	check("network:private-id", "/rx-packets", "network", "network.001.rx-packets")
	check("network:private-id2", "/read-ns", "network", "network.002.read-ns")
	check("network:private-id", "/tx-bytes", "network", "network.001.tx-bytes")
	check("clock-comparison", "/phase-ns", "clock", "clock.phase-ns")
	check("clock-comparison", "/private-id", "clock", "other.001")
	check("/sys/private-id/temp3_input", "", "telemetry:private-id", "telemetry.temperature.001")
}

func TestReportEligibility(t *testing.T) {
	read := func(context.Context, *Batch) error {
		return nil
	}

	source := Source{Name: "rdseed", Group: "cpu-rng", Kind: Physical, Origin: NativeSeed, Read: read}
	result := Result{Source: source, FreshBytes: WindowBytes}
	tap := capture{planned: hardwareRounds * WindowBytes, attempts: hardwareRounds, stream: captureBuffer(hardwareRounds * WindowBytes)}

	for index := range cap(tap.stream) {
		tap.offer(time.Second, int64(index%256))
	}

	trial := tap.series(source.Name, &result)

	row := describe(&trial, nil)
	if !row.Candidate || !row.Eligible || row.Assurance != Qualified || row.Exclusion != "" {
		t.Fatal(row)
	}

	trial.Rejected++

	row = describe(&trial, nil)
	if !row.Candidate || row.Eligible || row.Assurance != Rejected || row.Exclusion == "" {
		t.Fatal(row)
	}

	source.Exclusion = "untrusted driver /dev/private-id"
	if source.ExclusionReason() != "unverified hardware" {
		t.Fatal("unexpected exclusion")
	}
}
