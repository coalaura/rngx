package main

import (
	"bytes"
	"encoding/base64"
	"testing"
)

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
