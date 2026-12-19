package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"

	"github.com/coalaura/rngx/internal/generator"
	"github.com/coalaura/rngx/internal/provider"
)

type diagnostics struct {
	generator.Stats
	stdout  countingWriter
	aliases provider.Aliases
	rows    map[string]*sourceRow
	ordered []*sourceRow
	losses  int
}

type sourceRow struct {
	name, family, health string
	latest, contributed  provider.Assurance
	exclusion            string
	inputs, consumed     uint64
	active               bool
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

	if row.latest != provider.Rejected {
		row.health = "Passed"

		return
	}

	if row.active {
		summary.losses++
		row.active = false
	}

	switch {
	case errors.Is(status.Err, provider.ErrInactive):
		row.health = "Inactive"
	case errors.Is(status.Err, provider.ErrUnavailable), errors.Is(status.Err, fs.ErrNotExist), errors.Is(status.Err, fs.ErrPermission):
		row.health = "Unavailable"
	case errors.Is(status.Err, provider.ErrGroupSelected):
		row.health = "Shared group"
	case errors.Is(status.Err, provider.ErrQuarantined):
		row.health = "Health failed"
	case errors.Is(status.Err, context.DeadlineExceeded), errors.Is(status.Err, context.Canceled):
		row.health = "Interrupted"
	case errors.Is(status.Err, generator.ErrExcluded):
		row.health = "Excluded"
	default:
		row.health = "Read failed"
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
		}
	}

	status := "Probe only"

	if err != nil {
		status = "Probe interrupted"
	}

	fmt.Fprintf(output, "\n%s: %d of %d passed, %d eligible for physical mode.\n", status, passed, len(summary.rows), eligible)
}

func (summary *diagnostics) generation(output io.Writer, physical bool, count int64, encoding string, err error) {
	losses := summary.losses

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
			bound = fmt.Sprintf(">= %d bits per %d B", summary.BoundBits, provider.InputBytes)
		}

		fmt.Fprintf(output, "Minimum output assurance: %s. Input bound: %s (target: %d bits).\n", minimum, bound, provider.TargetBits)
	} else {
		fmt.Fprintf(output, "Secure generation: %d B, %s (HMAC_DRBG-SHA-256)\n", count, encoding)
		fmt.Fprintf(output, "OS seed: %d B. Local input: SHA3-256, entropy unverified.\n", summary.OSSeedBytes)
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
	}

	status := "Success"

	if err != nil {
		status = "Failed"
	}

	fmt.Fprintf(output, "\nLocal contributors: %d, consumed: %d B, contributor losses: %d\n", contributors, summary.ConsumedBytes, losses)
	fmt.Fprintf(output, "%s: %d B before encoding, %d B written to stdout.\n", status, summary.OutputBytes, summary.stdout.bytes)
}

func familyName(group string) string {
	prefix, _, _ := strings.Cut(group, ":")

	switch prefix {
	case "cpu-rng", "virtual-rng", "soc-rng", "kernel-hwrng", "tpm":
		return "Hardware and device generators"
	case "cpu-timing":
		return "CPU, memory and scheduling"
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
