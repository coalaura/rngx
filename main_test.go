package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestColdStart(t *testing.T) {
	if os.Getenv("RNGINX_COLD_CHILD") != "1" {
		return
	}

	var output bytes.Buffer

	err := command(&output).Run(t.Context(), []string{"rnginx"})
	if err != nil || output.Len() != 32 {
		t.Fatalf("default request: %d bytes, %v", output.Len(), err)
	}
}

// Wall time includes process startup, discovery, collection, generation
// and exit. Allocations cover the parent harness only.
func BenchmarkColdStart(b *testing.B) {
	b.ReportAllocs()

	environment := append(os.Environ(), "RNGINX_COLD_CHILD=1")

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

	err := command(&output).Run(t.Context(), []string{"rnginx", "--bytes", "-1"})
	if err == nil || output.Len() != 0 {
		t.Fatalf("negative count: %d bytes, %v", output.Len(), err)
	}

	err = command(&output).Run(t.Context(), []string{"rnginx", "-n", "065537", "-v"})
	if err != nil || output.Len() != 65537 {
		t.Fatalf("verbose, multi-request output: %d bytes, %v", output.Len(), err)
	}
}

func TestBase64AcrossRequests(t *testing.T) {
	var output bytes.Buffer

	err := command(&output).Run(t.Context(), []string{"rnginx", "-n", "65537", "-e", "base64"})
	if err != nil {
		t.Fatal(err)
	}

	decoded, err := base64.StdEncoding.DecodeString(output.String())
	if err != nil || len(decoded) != 65537 {
		t.Fatalf("decoded %d bytes, %v", len(decoded), err)
	}
}
