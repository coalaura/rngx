package main

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/coalaura/rngx/internal/generator"
	"github.com/coalaura/rngx/internal/provider"
)

type diagnostics struct {
	generator.Stats
	destination         countingWriter
	file                bool
	algorithm           string
	fingerprint         [32]byte
	aliases             provider.Aliases
	rows                map[string]*sourceRow
	ordered             []*sourceRow
	losses              int
	acquired, collected uint64
	accepted, rejected  int
	detailed            bool
	issues              []provider.DiscoveryIssue
}

type sourceRow struct {
	name, family, health string
	latest, contributed  provider.Assurance
	exclusion            string
	inputs, consumed     uint64
	active               bool
	group, evidence      string
	documented           string
	inputSize            int
	provenance           provider.Provenance
	duration             time.Duration
}

func (summary *diagnostics) prepare(sources []provider.Source, detailed bool) {
	summary.aliases = provider.NewAliases(sources)
	summary.rows = make(map[string]*sourceRow, len(sources))
	summary.ordered = make([]*sourceRow, 0, len(sources))
	summary.detailed = detailed

	if !detailed {
		return
	}

	groups := make(map[string]string)

	for index := range sources {
		source := &sources[index]
		row := summary.row(*source)
		row.group = provider.PublicFamily(source.Group)

		if row.group != source.Group {
			if _, ok := groups[source.Group]; !ok {
				groups[source.Group] = fmt.Sprintf("%s.%03d", row.group, len(groups)+1)
			}

			row.group = groups[source.Group]
		}

		row.provenance = source.ProvenanceLabel()
	}
}

func (summary *diagnostics) row(source provider.Source) *sourceRow {
	row := summary.rows[source.Name]
	if row != nil {
		return row
	}

	if summary.rows == nil {
		summary.rows = make(map[string]*sourceRow)
	}

	alias := summary.aliases.Name(source.Name, source.Group)

	row = &sourceRow{name: friendlyName(alias), family: familyName(source.Group), exclusion: source.ExclusionReason()}
	row.evidence = source.EvidenceLabel()
	row.documented = source.DocumentedBound()

	if source.PhysicalCandidate() {
		row.inputSize = source.InputSize()
	}

	summary.rows[source.Name] = row
	summary.ordered = append(summary.ordered, row)

	return row
}

func (summary *diagnostics) consume(status provider.Status, count int) {
	row := summary.row(status.Source)
	row.contributed = status.Assurance()
	row.inputs++
	row.consumed += uint64(count)
	row.active = true
}

func (summary *diagnostics) report(status provider.Status) {
	row := summary.row(status.Source)
	row.latest = status.Assurance()
	row.duration = status.Duration

	summary.collected += uint64(status.FreshBytes)

	if status.Source.Kind != provider.Observation {
		summary.acquired += uint64(status.Samples)
	}

	if row.latest != provider.Rejected {
		summary.accepted++
		row.health = "Passed"

		return
	}

	summary.rejected++

	if row.active {
		summary.losses++

		row.active = false
	}

	switch {
	case errors.Is(status.Err, provider.ErrGroupSelected):
		row.health = "Shared group"
	case errors.Is(status.Err, provider.ErrQuarantined):
		row.health = "Health failed"
	case errors.Is(status.Err, generator.ErrExcluded):
		row.health = "Excluded"
	default:
		reason := provider.Rejection(status.Err)
		row.health = strings.ToUpper(reason[:1]) + reason[1:]
	}
}

func (summary *diagnostics) inventory(output io.Writer, err error) {
	families := make(map[string][]*sourceRow)

	var headings []string

	for _, row := range summary.ordered {
		if families[row.family] == nil {
			headings = append(headings, row.family)
		}

		families[row.family] = append(families[row.family], row)
	}

	fmt.Fprintf(output, "  %-24s %-14s %-13s %s\n", "Source", "Health", "Assurance", "Physical mode")

	var (
		passed   int
		eligible int
	)

	for _, heading := range headings {
		fmt.Fprintln(output, heading)

		for _, row := range families[heading] {
			if row.latest != provider.Rejected {
				passed++
			}

			physical := "No - " + row.exclusion

			if row.exclusion == "" {
				physical = "No - probe failed"

				if row.latest != provider.Rejected {
					physical = "Eligible"
					eligible++
				}
			}

			fmt.Fprintf(output, "  %-24s %-14s %-13s %s\n", row.name, row.health, row.latest, physical)

			if summary.detailed {
				fmt.Fprintf(output, "    Dependency group: %s. Acquisition: %s.\n", row.group, row.duration)
				fmt.Fprintf(output, "    Provenance: %s.\n", row.provenance)

				row.hardware(output)
			}
		}
	}

	if summary.detailed && len(summary.issues) > 0 {
		fmt.Fprintln(output, "Discovery issues")

		for _, issue := range summary.issues {
			fmt.Fprintf(output, "  %-24s %s\n", issue.Collector, issue.Reason)
		}
	}

	status := "Probe only"

	if err != nil {
		status = "Probe interrupted"
	}

	fmt.Fprintf(output, "\n%s: %d of %d passed, %d eligible for physical mode.\n", status, passed, len(summary.rows), eligible)
}

func (row *sourceRow) hardware(output io.Writer) {
	if row.evidence != "" {
		fmt.Fprintf(output, "    Hardware evidence (%s): %s.\n", provider.EvidenceVersion, row.evidence)
	}

	if row.documented != "" {
		fmt.Fprintf(output, "    Documented bound: %s.\n", row.documented)
	}

	if row.inputSize > 0 {
		fmt.Fprintf(output, "    Physical input: %d B per 32 B block", row.inputSize)

		if row.latest != provider.Validated {
			fmt.Fprint(output, "; entropy unverified")
		}

		fmt.Fprintln(output, ".")
	}
}

func (summary *diagnostics) generation(output io.Writer, physical bool, count int64, encoding string, err error) {
	losses := summary.losses

	fmt.Fprintln(output)

	if summary.algorithm != "" {
		fmt.Fprintf(output, "Key algorithm: %s. Encoding: %s.\n", summary.algorithm, encoding)
	}

	if physical {
		losses = summary.ContributorLosses

		fmt.Fprintf(output, "Physical generation: %d B, %s (SHA3-256)\n", count, encoding)

		minimum := summary.Minimum
		bound := "unverified"

		switch minimum {
		case "":
			minimum = "none"
			bound = "none"
		case provider.Validated:
			bound = fmt.Sprintf(">= %d bits per %d B", summary.BoundBits, max(summary.BoundBytes, provider.InputBytes))
		}

		fmt.Fprintf(output, "Minimum output assurance: %s. Input bound: %s (target: %d bits).\n", minimum, bound, provider.TargetBits)
	} else {
		fmt.Fprintf(output, "Secure generation: %d B, %s (HMAC_DRBG-SHA-256)\n", count, encoding)
		fmt.Fprintf(output, "OS seed: %d B. Assurance: OS CSPRNG required. Local input: SHA3-256, entropy unverified.\n", summary.OSSeedBytes)
	}

	contributors := 0

	for _, row := range summary.ordered {
		if row.inputs == 0 {
			continue
		}

		if contributors == 0 {
			fmt.Fprintf(output, "\n  %-24s %7s %12s  %-13s %s\n", "Local contributor", "Inputs", "Consumed (B)", "Assurance", "Last check")
		}

		contributors++

		fmt.Fprintf(output, "  %-24s %7d %12d  %-13s %s\n", row.name, row.inputs, row.consumed, row.contributed, row.health)

		row.hardware(output)
	}

	status := "Success"

	if err != nil {
		status = "Failed"
	}

	fmt.Fprintf(output, "\nLocal contributors: %d, consumed: %d B, contributor losses: %d\n", contributors, summary.ConsumedBytes, losses)
	fmt.Fprintf(output, "Source checks: %d accepted, %d rejected. Hardware acquired: %d B, local collected: %d B.\n", summary.accepted, summary.rejected, summary.acquired, summary.collected)

	if summary.algorithm != "" {
		fmt.Fprintf(output, "%s: %d B drawn for key generation.\n", status, summary.OutputBytes)

		if err == nil && encoding == "openssh" {
			fmt.Fprintf(output, "Public key fingerprint (SSH): SHA256:%s\n", base64.RawStdEncoding.EncodeToString(summary.fingerprint[:]))
		} else if err == nil {
			fmt.Fprintf(output, "Public key fingerprint (SHA-256, SPKI): %x\n", summary.fingerprint)
		}

		return
	}

	destination := "stdout"

	if summary.file {
		destination = "file"
	}

	fmt.Fprintf(output, "%s: %d B before encoding, %d B written to %s.\n", status, summary.OutputBytes, summary.destination.bytes, destination)
}

func familyName(group string) string {
	prefix, _, _ := strings.Cut(group, ":")

	switch prefix {
	case "cpu-rng", "virtual-rng", "soc-rng", "kernel-hwrng", "tpm":
		return "Hardware and device generators"
	case "cpu-timing", "memory":
		return "CPU, memory and scheduling"
	case "pressure":
		return "Resource pressure"
	case "graphics":
		return "Graphics and display"
	case "clock":
		return "Clocks"
	case "storage":
		return "Storage"
	case "network":
		return "Network"
	case "telemetry":
		return "Sensors and power"
	default:
		return "Other sources"
	}
}

// Only format bounded, public aliases. Even very long paths keep their unique number.
func friendlyName(alias string) string {
	prefix, suffix, _ := strings.Cut(alias, ".")

	switch prefix {
	case "rdseed", "rdrand", "rndr", "rndrrs":
		return strings.ToUpper(prefix)
	case "nic-clock":
		return "NIC clock " + suffix
	case "gpu":
		return "GPU activity " + suffix
	case "hwrng":
		return strings.TrimSpace("Hardware RNG " + suffix)
	case "tpm":
		return "TPM " + suffix
	case "clock":
		if suffix == "" {
			return "Clock comparison"
		}

		return "PTP clock " + strings.TrimPrefix(suffix, "ptp.")
	case "l1-target", "l2-target", "llc-target":
		return strings.ToUpper(strings.TrimSuffix(prefix, "-target")) + " cache timing"
	case "telemetry", "perf":
		alias = suffix
	case "storage":
		if suffix == "cached-read" {
			return "Cached read"
		}
	}

	name := strings.ReplaceAll(alias, ".", " ")
	name = strings.ReplaceAll(name, "-", " ")

	return strings.ToUpper(name[:1]) + name[1:]
}
