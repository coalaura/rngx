package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/coalaura/rngx/internal/generator"
	"github.com/coalaura/rngx/internal/provider"
)

func TestDiscoveryVerbosity(t *testing.T) {
	var (
		summary diagnostics
		output  bytes.Buffer
	)

	summary.issues = []provider.DiscoveryIssue{{Collector: "display", Reason: "inactive device"}}
	summary.inventory(&output, nil)

	if strings.Contains(output.String(), "inactive device") {
		t.Fatal("unexpected discovery detail")
	}

	summary.detailed = true
	summary.inventory(&output, nil)

	if !strings.Contains(output.String(), "inactive device") || !strings.Contains(output.String(), "display") {
		t.Fatal("missing discovery detail")
	}
}

func TestDiagnostics(t *testing.T) {
	flag := os.Getenv("rngx_DIAGNOSTIC_CHILD")
	if flag != "" {
		var output bytes.Buffer

		expected := 44

		if strings.HasPrefix(flag, "--sources") {
			expected = 0
		}

		args := append([]string{"rngx", "-e", "base64"}, strings.Fields(flag)...)

		err := command(&output).Run(t.Context(), args)
		if err != nil || output.Len() != expected {
			t.Fatalf("%s: %d bytes, %v", flag, output.Len(), err)
		}

		return
	}

	modes := map[string]string{"--sources": "Probe only:", "--sources --verbose": "Probe only:", "--verbose": "Success:"}

	for option, status := range modes {
		var diagnostics bytes.Buffer

		child := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestDiagnostics$")
		child.Env = append(os.Environ(), "rngx_DIAGNOSTIC_CHILD="+option)
		child.Stderr = &diagnostics

		err := child.Run()
		if err != nil {
			t.Fatal(err)
		}

		text := diagnostics.String()
		if strings.Contains(text, "\x1b") {
			t.Fatal("redirected diagnostics contain escape sequences")
		}

		fields := []string{status}

		if strings.HasPrefix(option, "--sources") {
			fields = append(fields, "Source", "Health", "Assurance", "Physical mode", "CPU, memory and scheduling", "eligible for physical mode")

			if option == "--sources --verbose" {
				fields = append(fields, "Dependency group:", "Acquisition:", "Provenance:")
			} else if strings.Contains(text, "Dependency group:") {
				t.Fatal("extended inventory in compact output")
			}
		} else {
			fields = append(fields, "Secure generation: 32 B, base64", "OS seed: 48 B", "entropy unverified", "Local contributors:", "Source checks:", "Hardware acquired:", "local collected:", "32 B before encoding, 44 B written to stdout")
		}

		if strings.Contains(text, "=") || strings.Contains(text, "Minimum output assurance") {
			t.Errorf("unexpected metadata: %s", text)
		}

		for _, field := range fields {
			if !strings.Contains(text, field) {
				t.Errorf("%s missing %s on stderr", option, field)
			}
		}
	}
}

func TestDiscoveryOrderDiagnostics(t *testing.T) {
	sources := []provider.Source{
		{Name: "private-a/temp1_input", Kind: provider.Observation, Group: "telemetry:private", Origin: "private", Evidence: "private"},
		{Name: "private-b/temp2_input", Kind: provider.Observation, Group: "telemetry:private"},
		{Name: "rdseed", Kind: provider.Physical, Group: "cpu-rng", Origin: provider.NativeSeed, Evidence: "E183:related/r32-only", Exclusion: "private"},
	}

	first := provider.Status{Source: sources[0], Err: provider.ErrInactive}
	second := provider.Status{Source: sources[1], FreshBytes: 16, Samples: 1}
	hardware := provider.Status{Source: sources[2], Err: provider.ErrQuarantined, Samples: 64, Duration: 12 * time.Millisecond}

	var (
		inventory  diagnostics
		generation diagnostics
	)

	inventory.prepare(sources, true)
	inventory.report(first)
	inventory.report(second)
	inventory.report(hardware)

	var output bytes.Buffer

	inventory.inventory(&output, nil)

	text := strings.Join(strings.Fields(output.String()), " ")
	if strings.Contains(text, "private") || strings.Count(text, "Dependency group: telemetry.001") != 2 {
		t.Fatal(text)
	}

	fields := []string{"Temperature 001 Inactive", "Temperature 002 Passed", "Acquisition: 12ms", "No - unverified hardware", string(provider.NativeSeed), "E183:related/r32-only"}

	for _, field := range fields {
		if !strings.Contains(text, field) {
			t.Fatalf("missing %q: %s", field, text)
		}
	}

	generation.prepare(sources, false)
	generation.consume(second, 16)
	generation.report(second)
	generation.report(hardware)
	generation.report(first)
	generation.ConsumedBytes = 16

	output.Reset()

	generation.generation(&output, false, 32, "raw", nil)

	text = output.String()
	if strings.Contains(text, "Temperature 001") || !strings.Contains(text, "Temperature 002") || !strings.Contains(text, "1 accepted, 2 rejected. Hardware acquired: 64 B, local collected: 16 B") {
		t.Fatal(text)
	}

	first.Err = nil
	first.FreshBytes = 24

	generation.consume(first, 24)
	generation.report(first)
	generation.ConsumedBytes += 24

	output.Reset()

	generation.generation(&output, false, 32, "raw", nil)

	text = strings.Join(strings.Fields(output.String()), " ")
	if !strings.Contains(text, "Temperature 001 1 24") || !strings.Contains(text, "Temperature 002 1 16") {
		t.Fatal(text)
	}
}

func TestInventoryAndContributions(t *testing.T) {
	var summary diagnostics

	source := provider.Source{Name: "rdrand", Group: "cpu-rng", Kind: provider.Generated, Exclusion: "DRBG output"}
	status := provider.Status{Source: source, FreshBytes: provider.WindowBytes}

	for range 100 {
		summary.consume(status, provider.WindowBytes)
		summary.report(status)
	}

	summary.report(provider.Status{Source: source, Err: errors.Join(provider.ErrQuarantined, errors.New("private details"))})
	summary.report(provider.Status{Source: source, Err: provider.ErrQuarantined})

	states := map[string]error{"Unavailable": provider.ErrUnavailable, "Inactive": provider.ErrInactive, "Excluded": generator.ErrExcluded, "Read failed": errors.New("private details")}

	for name, err := range states {
		summary.report(provider.Status{Source: provider.Source{Name: strings.Repeat("private", 100) + name + "/temp1_input", Kind: provider.Observation, Group: "telemetry:private"}, Err: err})
	}

	var output bytes.Buffer

	summary.ConsumedBytes = 204800
	summary.generation(&output, false, 32, "raw", nil)

	text := output.String()
	if strings.Count(text, "RDRAND") != 1 || strings.Contains(text, "Temperature") || strings.Contains(text, "private") {
		t.Fatal(text)
	}

	compact := strings.Join(strings.Fields(text), " ")
	if !strings.Contains(compact, "RDRAND 100 204800 Supplemental Health failed") || !strings.Contains(compact, "Local contributors: 1, consumed: 204800 B, contributor losses: 1") {
		t.Fatal(text)
	}

	output.Reset()
	summary.inventory(&output, nil)

	text = output.String()
	if strings.Contains(text, "private") || strings.Contains(text, "Supplemental") || strings.Count(text, "Sensors and power") != 1 {
		t.Fatal(text)
	}

	fields := []string{"Health failed  Rejected", "No - generated output", "Temperature 001", "Temperature 004", "0 of 5 passed"}

	for name := range states {
		fields = append(fields, name+strings.Repeat(" ", 15-len(name))+"Rejected")
	}

	for _, field := range fields {
		if !strings.Contains(text, field) {
			t.Fatalf("missing %q: %s", field, text)
		}
	}
}

func TestPhysicalSummary(t *testing.T) {
	var summary diagnostics

	summary.report(provider.Status{FreshBytes: 2048, Samples: 2048, Err: context.Canceled})

	var output bytes.Buffer

	summary.generation(&output, true, 32, "raw", context.Canceled)

	line := output.String()
	if !strings.Contains(line, "Minimum output assurance: none") || !strings.Contains(line, "Local contributors: 0, consumed: 0 B") || !strings.Contains(line, "Failed: 0 B") {
		t.Fatal(line)
	}

	summary.Minimum = provider.Validated
	summary.BoundBits = 384
	summary.ContributorLosses = 1
	summary.ConsumedBytes = 128
	summary.OutputBytes = 1

	output.Reset()
	summary.generation(&output, true, 32, "raw", context.Canceled)

	line = output.String()
	fields := []string{"Physical generation: 32 B, raw", "Minimum output assurance: Validated", "contributor losses: 1", "Input bound: >= 384 bits per 128 B", "target: 320 bits", "consumed: 128 B", "Failed: 1 B before encoding"}

	for _, field := range fields {
		if !strings.Contains(line, field) {
			t.Fatalf("missing %s: %s", field, line)
		}
	}
}

func TestPhysicalContributor(t *testing.T) {
	var (
		summary diagnostics
		output  bytes.Buffer
	)

	read := func(context.Context, *provider.Batch) error {
		return nil
	}

	source := provider.Source{Name: "rdseed", Group: "cpu-rng", Kind: provider.Physical, Origin: provider.NativeSeed, Read: read}
	status := provider.Status{Source: source, FreshBytes: provider.WindowBytes}

	summary.report(status)
	summary.inventory(&output, nil)

	text := strings.Join(strings.Fields(output.String()), " ")
	if !strings.Contains(text, "RDSEED Passed Qualified Eligible") || !strings.Contains(text, "1 of 1 passed, 1 eligible") {
		t.Fatal(text)
	}

	summary.consume(status, provider.InputBytes)
	summary.ConsumedBytes = provider.InputBytes
	summary.Minimum = provider.Qualified
	summary.ContributorLosses = 1

	summary.report(provider.Status{Source: source, Err: provider.ErrUnavailable})

	output.Reset()
	summary.generation(&output, true, 513, "raw", provider.ErrUnavailable)

	text = strings.Join(strings.Fields(output.String()), " ")
	if !strings.Contains(text, "RDSEED 1 128 Qualified Unavailable") || !strings.Contains(text, "Input bound: unverified") || !strings.Contains(text, "contributor losses: 1") {
		t.Fatal(text)
	}
}

func TestColdStart(t *testing.T) {
	if os.Getenv("rngx_COLD_CHILD") != "1" {
		return
	}

	var output bytes.Buffer

	err := command(&output).Run(t.Context(), []string{"rngx"})
	if err != nil || output.Len() != 32 {
		t.Fatalf("default request: %d bytes, %v", output.Len(), err)
	}
}

// Wall time includes process startup, discovery, collection, generation
// and exit. Allocations cover the parent harness only.
func BenchmarkColdStart(b *testing.B) {
	b.ReportAllocs()

	var cpu time.Duration

	environment := append(os.Environ(), "rngx_COLD_CHILD=1")

	for b.Loop() {
		ctx, cancel := context.WithTimeout(b.Context(), 5*time.Second)

		child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestColdStart$")
		child.Env = environment

		err := child.Run()
		cancel()

		if err != nil {
			b.Fatal(err)
		}

		cpu += child.ProcessState.UserTime() + child.ProcessState.SystemTime()
	}

	if cpu > 0 {
		b.ReportMetric(float64(cpu)/float64(b.N), "child-cpu-ns/op")
	}
}

func TestVersion(t *testing.T) {
	original := version

	t.Cleanup(func() {
		version = original
	})

	version = "v1.2.3"

	var output bytes.Buffer

	err := command(&output).Run(t.Context(), []string{"rngx", "--version"})
	if err != nil {
		t.Fatal(err)
	}

	if output.String() != "rngx version v1.2.3\n" {
		t.Fatalf("unexpected version output: %q", output.String())
	}
}

func TestByteCount(t *testing.T) {
	var output bytes.Buffer

	err := command(&output).Run(t.Context(), []string{"rngx", "--bytes", "-1"})
	if err == nil || output.Len() != 0 {
		t.Fatalf("negative count: %d bytes, %v", output.Len(), err)
	}

	err = command(&output).Run(t.Context(), []string{"rngx", "-n", "065537", "-v"})
	if err != nil || output.Len() != 65537 {
		t.Fatalf("verbose, multi-request output: %d bytes, %v", output.Len(), err)
	}
}

func TestBase64AcrossRequests(t *testing.T) {
	var output bytes.Buffer

	err := command(&output).Run(t.Context(), []string{"rngx", "-n", "65537", "-e", "base64"})
	if err != nil {
		t.Fatal(err)
	}

	decoded, err := base64.StdEncoding.DecodeString(output.String())
	if err != nil || len(decoded) != 65537 {
		t.Fatalf("decoded %d bytes, %v", len(decoded), err)
	}
}
