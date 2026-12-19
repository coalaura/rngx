package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/coalaura/rngx/internal/provider"
)

func TestDiagnostics(t *testing.T) {
	flag := os.Getenv("rngx_DIAGNOSTIC_CHILD")
	if flag != "" {
		var output bytes.Buffer

		expected := 44

		if flag == "--sources" {
			expected = 0
		}

		err := command(&output).Run(t.Context(), []string{"rngx", flag, "-e", "base64"})
		if err != nil || output.Len() != expected {
			t.Fatalf("%s: %d bytes, %v", flag, output.Len(), err)
		}

		return
	}

	modes := map[string]string{"--sources": "probe-only", "--verbose": "success"}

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
		fields := []string{"group=", "provenance=", "assurance=", "entropy=unverified", "fresh_bytes=", "checks=", "rejected=", "conditioning=", "status=" + status}

		if option == "--sources" {
			fields = append(fields, "mode=probe", "conditioning=none", "consumed_bytes=0 output_bytes=0 stdout_bytes=0")
		} else {
			fields = append(fields, "mode=secure", "os_seed_bytes=48", "output_bytes=32 stdout_bytes=44")
		}

		if strings.Contains(text, "sha3_full_entropy_target") || strings.Contains(text, "minimum_assurance") {
			t.Errorf("unexpected physical claims: %s", text)
		}

		for _, field := range fields {
			if !strings.Contains(text, field) {
				t.Errorf("%s missing %s on stderr", option, field)
			}
		}
	}
}

func TestPhysicalSummary(t *testing.T) {
	var summary diagnostics

	summary.report(provider.Status{FreshBytes: 2048, Samples: 2048, Err: context.Canceled})

	line := summary.line(true, false, context.Canceled)
	if !strings.Contains(line, "minimum_assurance=none") || !strings.Contains(line, "collected_bytes=2048 consumed_bytes=0 output_bytes=0") {
		t.Fatal(line)
	}

	summary.Minimum = provider.Validated
	summary.BoundBits = 384
	summary.ContributorLosses = 1
	summary.ConsumedBytes = 128
	summary.OutputBytes = 1

	line = summary.line(true, false, context.Canceled)
	fields := []string{"mode=physical status=failed", "minimum_assurance=Validated contributor_losses=1", `input_entropy_bound=">=384 bits/128 B"`, "sha3_full_entropy_target=320 bits/block", "consumed_bytes=128 output_bytes=1"}

	for _, field := range fields {
		if !strings.Contains(line, field) {
			t.Fatalf("missing %s: %s", field, line)
		}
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
