package provider

import (
	"fmt"
	"path"
	"strings"
)

// Aliases numbers devices within each measurement type, in discovery order.
// Raw names remain private keys, including across windows of one report.
type Aliases struct {
	names  map[string]string
	counts map[string]int
}

// NewAliases reserves numbers before a source can be skipped, rejected or consumed.
func NewAliases(sources []Source) Aliases {
	aliases := Aliases{names: make(map[string]string, len(sources)), counts: make(map[string]int)}

	for index := range sources {
		aliases.Name(sources[index].Name, sources[index].Group)
	}

	return aliases
}

func (source Source) EvidenceLabel() string {
	switch source.Evidence {
	case "unknown", "ambiguous", "ineligible", "unsupported", "E27:exact/unsupported-pairing", "E183:related/r32-only", "E232:related/die-unverified", "E293:related/restricted":
		return source.Evidence
	}

	if source.PhysicalCandidate() {
		return "unknown"
	}

	return ""
}

func (source Source) ProvenanceLabel() Provenance {
	if source.Origin != NativeSeed && source.Origin != SoCSeed {
		source.Origin = ""
	}

	return source.Provenance()
}

func PublicFamily(group string) string {
	switch group {
	case "cpu-rng", "virtual-rng", "tpm", "clock", "cpu-timing", "kernel-hwrng", "soc-rng", "storage", "network", "graphics", "memory", "pressure":
		return group
	}

	if strings.HasPrefix(group, "telemetry:") {
		return "telemetry"
	}

	return "other"
}

func (aliases *Aliases) Name(name, group string) string {
	if label, ok := aliases.names[name]; ok {
		return label
	}

	if aliases.names == nil {
		aliases.names = make(map[string]string)
		aliases.counts = make(map[string]int)
	}

	label, numbered := measurement(name, group)
	if numbered {
		aliases.counts[label]++
		label = fmt.Sprintf("%s.%03d", label, aliases.counts[label])
	}

	aliases.names[name] = label

	return label
}

// ExclusionReason never forwards arbitrary platform or driver text.
func (source Source) ExclusionReason() string {
	switch {
	case source.PhysicalCandidate():
		return ""
	case source.Kind == Observation:
		return "observation"
	case source.Kind == Generated:
		return "generated output"
	case strings.HasPrefix(source.Exclusion, "Hyper-V interface with CreatePartitions"):
		return "Hyper-V interface with CreatePartitions; VBS state unknown"
	case strings.HasPrefix(source.Exclusion, "Hyper-V interface"):
		return "Hyper-V interface; VBS state unknown"
	case strings.HasPrefix(source.Exclusion, "cannot verify native architecture"):
		return "native architecture unknown"
	case strings.HasPrefix(source.Exclusion, "emulated x86-64"):
		return "emulated x86-64"
	case strings.HasPrefix(source.Exclusion, uncertainHost):
		return uncertainHost
	case strings.HasPrefix(source.Exclusion, virtualHost):
		return virtualHost
	case source.Group == "virtual-rng":
		return "virtual or emulated"
	case strings.HasPrefix(source.Exclusion, "RDSEED not advertised"):
		return "RDSEED unavailable"
	case strings.HasPrefix(source.Exclusion, "RDSEED disabled for affected"):
		return "affected CPU stepping"
	case source.Exclusion == "no active hardware RNG driver visible":
		return "no active driver"
	case source.Name == "rndr" || source.Name == "rndrrs":
		return "possibly emulated DRBG"
	default:
		return "unverified hardware"
	}
}

func measurement(name, group string) (string, bool) {
	switch name {
	case "display.composition":
		return name, false
	case "cache-transfer", "timer-wakeup", "memory-pages", "memory-paging", "memory-compression", "memory-swap", "pressure-cpu", "pressure-io", "pressure-memory", "softirqs":
		return name, false
	case "rdseed", "rdrand", "rndr", "rndrrs", "hwrng", "execution-jitter", "l1-target", "l2-target", "llc-target", "large-working-set", "goroutine-wakeup", "channel-handoff", "mutex-contention", "thread-roundtrip", "page-allocation", "page-first-touch", "page-traversal", "process-cycles", "process-faults", "process-activity", "process-performance", "process-power", "processor-power", "context-switches", "interrupts":
		return name, false
	case "clock-comparison":
		return "clock", false
	case "storage:cached-read":
		return "storage.cached-read", false
	}

	prefix, suffix, _ := strings.Cut(name, ":")

	switch prefix {
	case "frequency", "transitions", "idle", "hwrng", "gpu", "display", "nic-clock":
		return prefix, true
	case "perf":
		switch suffix {
		case "cycles", "instructions", "cache-references", "cache-misses", "branches", "branch-misses", "bus-cycles", "frontend-stalls", "backend-stalls", "reference-cycles":
			return "perf." + suffix, false
		}
	}

	switch group {
	case "storage", "network", "tpm":
		return group, true
	case "clock":
		return "clock.ptp", true
	}

	if strings.HasPrefix(group, "telemetry:") {
		return "telemetry." + sensorMeasurement(path.Base(name)), true
	}

	return "other", true
}

func sensorMeasurement(name string) string {
	family := sensorFamily(name)

	switch family {
	case "temp":
		return "temperature"
	case "in", "voltage":
		return "voltage"
	case "curr", "current":
		return "current"
	case "power", "energy", "fan", "charge", "capacity":
		return family
	default:
		return "sensor"
	}
}

func sensorFamily(name string) string {
	switch name {
	case "temp", "capacity":
		return name
	case "energy_uj":
		return "energy"
	}

	prefix, suffix, _ := strings.Cut(name, "_")

	switch suffix {
	case "input", "average", "now", "avg":
		return strings.TrimRight(prefix, "0123456789")
	}

	return ""
}
