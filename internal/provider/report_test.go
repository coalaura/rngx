package provider

import (
	"context"
	"encoding/gob"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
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
	Schema        string        `json:"schema"`
	Target        string        `json:"target"`
	Go            string        `json:"go"`
	Workload      string        `json:"workload"`
	Evidence      string        `json:"registry"`
	Starts        int           `json:"starts"`
	Windows       int           `json:"windows_per_start"`
	Floor         int           `json:"comparison_floor"`
	HardwareBytes int           `json:"hardware_bytes_per_window"`
	HardwareBin   time.Duration `json:"hardware_bin_ns"`
	SharedBin     time.Duration `json:"shared_bin_ns"`
	SensorLimit   int           `json:"sensor_sample_limit"`
	SensorBudget  time.Duration `json:"sensor_extension_ns"`
	Trials        []summary     `json:"trials"`
}

type summary struct {
	Start       int                  `json:"start"`
	Window      int                  `json:"window"`
	Source      string               `json:"source"`
	Family      string               `json:"family"`
	Schedule    string               `json:"schedule"`
	Kind        Kind                 `json:"kind"`
	Assurance   Assurance            `json:"assurance"`
	Candidate   bool                 `json:"physical_candidate"`
	Eligible    bool                 `json:"physical_eligible"`
	Exclusion   string               `json:"exclusion,omitempty"`
	Evidence    string               `json:"evidence,omitempty"`
	Planned     int                  `json:"planned"`
	Samples     int                  `json:"samples"`
	Truncated   bool                 `json:"truncated"`
	Attempts    int                  `json:"attempts"`
	Rejected    int                  `json:"rejected"`
	Reasons     map[string]int       `json:"reasons,omitempty"`
	Latency     time.Duration        `json:"collection_ns"`
	ReadTime    time.Duration        `json:"hardware_read_ns,omitempty"`
	Rate        float64              `json:"symbols_per_second"`
	Deviation   *float64             `json:"sample_sd"`
	Marginal    *float64             `json:"marginal_bits"`
	IID         *float64             `json:"iid_only_lower99"`
	Unavailable string               `json:"iid_unavailable,omitempty"`
	LongestRun  int                  `json:"longest_run"`
	Lag         *float64             `json:"lag1_r"`
	Period      int                  `json:"peak_lag"`
	Agreement   float64              `json:"peak_match"`
	Prediction  *float64             `json:"online_transition_hit_rate"`
	Restart     comparison           `json:"previous_start"`
	Peers       int                  `json:"peers"`
	Comparable  int                  `json:"comparable"`
	Coverage    map[string]*coverage `json:"coverage,omitempty"`
	Strongest   *comparison          `json:"strongest,omitempty"`
	Hardware    []comparison         `json:"hardware_pairs,omitempty"`
}

type coverage struct {
	Peers      int            `json:"peers"`
	Comparable int            `json:"comparable"`
	Bin        time.Duration  `json:"bin_ns"`
	MaxOverlap int            `json:"max_overlap"`
	Reasons    map[string]int `json:"unavailable,omitempty"`
}

type comparison struct {
	Peer        string        `json:"peer,omitempty"`
	SharedGroup bool          `json:"shared_group,omitempty"`
	Bin         time.Duration `json:"bin_ns,omitempty"`
	Count       int           `json:"overlap"`
	Correlation *float64      `json:"r"`
	Match       *float64      `json:"match,omitempty"`
	Reason      string        `json:"unavailable,omitempty"`
}

func (pair *comparison) measure(score float64) {
	switch {
	case pair.Count < assessmentFloor:
		pair.Reason = "insufficient overlap"
	case math.IsNaN(score) || math.IsInf(score, 0):
		pair.Reason = "no variation"
	default:
		pair.Correlation = new(score)
	}
}

func (row *summary) compare(trial, peer *rawSeries, name string) {
	width := 10 * time.Microsecond
	hardware := trial.Planned > 0 && peer.Planned > 0

	if hardware {
		width = hardwareBin
	} else if trial.Schedule != "timing" || peer.Schedule != "timing" {
		width = sharedBin
	}

	score, overlap := alignedCorrelation(trial, peer, width)

	pair := comparison{Peer: name, SharedGroup: trial.Group != "" && trial.Group == peer.Group, Bin: width, Count: overlap}
	pair.measure(score)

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

	if hardware {
		row.Hardware = append(row.Hardware, pair)
	}

	if pair.Correlation == nil {
		if group.Reasons == nil {
			group.Reasons = make(map[string]int)
		}

		reason := pair.Reason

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

	if row.Strongest == nil || math.Abs(score) > math.Abs(*row.Strongest.Correlation) {
		row.Strongest = &pair
	}
}

func describe(trial *rawSeries, prior []int64) summary {
	values := trial.Values

	row := summary{
		Family:    PublicFamily(trial.Group),
		Schedule:  trial.Schedule,
		Kind:      trial.Kind,
		Assurance: trial.Assurance,
		Candidate: trial.Candidate,
		Exclusion: trial.Exclusion,
		Samples:   len(values),
		Planned:   trial.Planned,
		Truncated: trial.Truncated,
		Attempts:  trial.Attempts,
		Rejected:  trial.Rejected,
		Reasons:   trial.Reasons,
		Latency:   trial.Latency,
		ReadTime:  trial.ReadTime,
		Evidence:  trial.Evidence,
	}

	incomplete := trial.Planned > 0 && (len(values) != trial.Planned || trial.Attempts != trial.Expected)
	if trial.Assurance == "" || trial.Rejected > 0 || trial.Truncated || trial.Failure != "" || incomplete || len(values) == 0 {
		row.Assurance = Rejected
	}

	row.Eligible = row.Candidate && (row.Assurance == Qualified || row.Assurance == Validated)
	if row.Candidate && !row.Eligible {
		row.Exclusion = "incomplete or rejected trial"
	}

	duration := trial.Latency

	if trial.Planned > 0 {
		duration = trial.ReadTime
	}

	if duration > 0 {
		row.Rate = float64(len(values)) / duration.Seconds()
	}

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
	case "phase-ns", "drift-ns", "fluctuation-ns", "bracket-ns", "interval-ns", "poll-ns", "poll-total":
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
func coldStart(t *testing.T) [][]rawSeries {
	t.Helper()

	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second+assessmentWindows*sensorBudget)
	defer cancel()

	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRawCollectors$")
	child.Env = append(os.Environ(), "rngx_RAW_CHILD=1")
	child.Stdin = strings.NewReader("capture")

	pipe, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}

	err = child.Start()
	if err != nil {
		t.Fatal(err)
	}

	var windows [][]rawSeries

	decoder := gob.NewDecoder(io.LimitReader(pipe, maxTrialBytes))

	err = decoder.Decode(&windows)
	if err != nil {
		cancel()
	}

	waitErr := child.Wait()
	if err != nil || waitErr != nil || len(windows) != assessmentWindows {
		t.Fatalf("assessment child failed or exceeded budget: %v", waitErr)
	}

	return windows
}

func captureChild(t *testing.T) {
	request, err := io.ReadAll(io.LimitReader(os.Stdin, 8))
	if err != nil || string(request) != "capture" {
		t.Fatal("expected private assessment pipe")
	}

	var registry Registry

	sources := DiscoverContext(t.Context())
	windows := make([][]rawSeries, assessmentWindows)

	for index := range windows {
		windows[index] = assessWindow(t.Context(), &registry, sources)
	}

	err = gob.NewEncoder(os.Stdout).Encode(windows)
	if err != nil {
		t.Fatal("assessment transport failed")
	}
}

func TestRawCollectors(t *testing.T) {
	if testing.Short() {
		t.Skip("cold starts allocate fresh working sets")
	}

	if os.Getenv("rngx_RAW_CHILD") == "1" {
		captureChild(t)

		return
	}

	report := assessmentReport{
		Schema:        "rngx-descriptive-v2",
		Target:        runtime.GOOS + "/" + runtime.GOARCH,
		Go:            runtime.Version(),
		Workload:      "unspecified",
		Evidence:      EvidenceVersion,
		Starts:        assessmentStarts,
		Windows:       assessmentWindows,
		Floor:         assessmentFloor,
		HardwareBytes: hardwareRounds * WindowBytes,
		HardwareBin:   hardwareBin,
		SharedBin:     sharedBin,
		SensorLimit:   sensorLimit,
		SensorBudget:  sensorBudget,
	}

	workload := os.Getenv("RNGX_WORKLOAD")
	if workload == "idle" || workload == "loaded" {
		report.Workload = workload
	}

	previous := make([]map[string][]int64, assessmentWindows)

	for restart := range assessmentStarts {
		windows := coldStart(t)

		for window, series := range windows {
			current := make(map[string][]int64, len(series))

			for index := range series {
				trial := &series[index]

				row := describe(trial, previous[window][trial.Name])
				row.Start = restart + 1
				row.Window = window + 1
				row.Source = trial.Alias

				current[trial.Name] = trial.Values

				for other := range series {
					if other != index {
						row.compare(trial, &series[other], series[other].Alias)
					}
				}

				report.Trials = append(report.Trials, row)
			}

			for _, values := range previous[window] {
				clear(values)
			}

			previous[window] = current
		}
	}

	for _, window := range previous {
		for _, values := range window {
			clear(values)
		}
	}

	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		t.Fatal(err)
	}

	path := os.Getenv("RNGX_REPORT")
	if path != "" {
		err = os.WriteFile(path, append(data, '\n'), 0o600)
		if err != nil {
			t.Fatal(err)
		}
	}

	t.Logf("%s: %d starts x %d windows, %d series; IID unverified", report.Schema, report.Starts, report.Windows, len(report.Trials))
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

	if row.IID == nil || row.LongestRun != 64 || *row.Prediction < 0.95 || *row.Restart.Match != 1 || row.Rate != float64(trial.Planned) {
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

	trial.Rejected++
	trial.Reasons = map[string]int{rejection(fmt.Errorf("private-machine-id: %w", ErrQuarantined)): 1}

	failed := describe(&trial, nil)

	if failed.IID != nil || failed.Unavailable == "" || failed.Reasons["quarantined"] != 1 {
		t.Fatal("rejected trial not distinguished")
	}

	report := assessmentReport{Trials: []summary{row, failed}}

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

		tap := capture{stream: make(chan reading, 1)}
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
	check("network:private-id2", "/poll-total", "network", "network.002.poll-total")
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
	tap := capture{planned: hardwareRounds * WindowBytes, attempts: hardwareRounds, stream: make(chan reading, hardwareRounds*WindowBytes)}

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
