package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"

	"github.com/coalaura/rngx/internal/generator"
	"github.com/coalaura/rngx/internal/provider"
)

type sourceRow struct {
	source                                   provider.Source
	state                                    string
	level                                    provider.Assurance
	fresh, rejected, contributions, consumed uint64
	active                                   bool
}

func (summary *diagnostics) row(source provider.Source) *sourceRow {
	row := summary.rows[source.Name]
	if row != nil {
		return row
	}

	if summary.rows == nil {
		summary.rows = make(map[string]*sourceRow)
		summary.families = make(map[string][]*sourceRow)
	}

	group := source.Group

	if summary.families[group] == nil {
		summary.groups = append(summary.groups, group)
	}

	row = &sourceRow{source: source, level: provider.Rejected}
	summary.rows[source.Name] = row
	summary.families[group] = append(summary.families[group], row)

	return row
}

func (summary *diagnostics) consume(status provider.Status, count int) {
	row := summary.row(status.Source)
	row.level = status.Assurance()
	row.contributions++
	row.consumed += uint64(count)
	row.active = true
}

func (summary *diagnostics) report(status provider.Status) {
	row := summary.row(status.Source)
	row.fresh += uint64(status.FreshBytes)

	summary.collected += uint64(status.FreshBytes)

	if status.Source.Kind != provider.Observation {
		summary.hardwareRead += uint64(status.Samples)
	}

	level := status.Assurance()
	if level != provider.Rejected {
		row.state = "passed"
		row.level = level

		summary.accepted++

		return
	}

	summary.rejected++
	row.rejected++

	if row.active {
		summary.losses++
		row.active = false
	}

	switch {
	case errors.Is(status.Err, provider.ErrInactive):
		row.state = "inactive"
	case errors.Is(status.Err, provider.ErrUnavailable), errors.Is(status.Err, fs.ErrNotExist), errors.Is(status.Err, fs.ErrPermission):
		row.state = "unavailable"
	case errors.Is(status.Err, provider.ErrGroupSelected):
		row.state = "duplicate"
	case errors.Is(status.Err, provider.ErrQuarantined):
		row.state = "failed:health"
	case errors.Is(status.Err, context.DeadlineExceeded), errors.Is(status.Err, context.Canceled):
		row.state = "interrupted"
	case errors.Is(status.Err, generator.ErrExcluded):
		row.state = "excluded"
	default:
		row.state = "failed:read"
	}
}

func (summary *diagnostics) display(output io.Writer, physical, probe bool, err error) {
	fmt.Fprintf(output, "registry=%s checks=hardware-window/observation-activity,replay assurance=per-source fresh_bytes=%d\n", provider.EvidenceVersion, summary.collected)
	fmt.Fprintf(output, "  %-22s %-13s %-12s %s\n", "SOURCE", "LAST HEALTH", "ASSURANCE", "ELIGIBILITY / DETAILS")

	for _, group := range summary.groups {
		rows := summary.families[group]
		provenance := rows[0].source.Provenance()

		for _, row := range rows[1:] {
			if row.source.Provenance() != provenance {
				provenance = "mixed"

				break
			}
		}

		fmt.Fprintf(output, "group=%q provenance=%q\n", group, provenance)

		for _, row := range rows {
			row.display(output, probe)
		}
	}

	fmt.Fprintln(output, summary.line(physical, probe, err))
}

func (row *sourceRow) display(output io.Writer, probe bool) {
	source := row.source
	physical := "no"

	if source.PhysicalCandidate() && row.state == "passed" {
		physical = "yes"
	}

	fmt.Fprintf(output, "  %-22q %-13s %-12s physical=%-3s", source.Name, row.state, row.level, physical)

	if !probe {
		fmt.Fprintf(output, " contributions=%d consumed=%d collected=%d rejected=%d", row.contributions, row.consumed, row.fresh, row.rejected)
	}

	if source.Kind != provider.Observation {
		evidence := source.Evidence
		if evidence == "" {
			evidence = "none"
		}

		fmt.Fprintf(output, " evidence=%s", evidence)
	}

	switch {
	case row.state == "duplicate":
		fmt.Fprint(output, " excluded: shared group")
	case source.Exclusion != "":
		fmt.Fprintf(output, " excluded: %q", source.Exclusion)
	}

	fmt.Fprintln(output)
}
