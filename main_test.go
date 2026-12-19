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
)

func TestDiagnostics(t *testing.T) {
	flag := os.Getenv("rngx_DIAGNOSTIC_CHILD")
	if flag != "" {
		var output bytes.Buffer

		expected := 32

		if flag == "--sources" {
			expected = 0
		}

		err := command(&output).Run(t.Context(), []string{"rngx", flag})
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

		for _, field := range fields {
			if !strings.Contains(text, field) {
				t.Errorf("%s missing %s on stderr", option, field)
			}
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
