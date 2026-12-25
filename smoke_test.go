package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

type cliResult struct {
	output []byte
	log    string
	code   int
}

func cliRunner(t *testing.T) func(...string) cliResult {
	t.Helper()

	path := os.Getenv("RNGX_TEST_BINARY")
	if path == "" {
		t.Fatal("set RNGX_TEST_BINARY to a built or signed CLI")
	}

	binary, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}

	return func(args ...string) cliResult {
		t.Helper()

		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()

		var (
			output bytes.Buffer
			log    bytes.Buffer
		)

		child := exec.CommandContext(ctx, binary, args...)
		child.Stdout = &output
		child.Stderr = &log

		err := child.Run()
		if err != nil && (child.ProcessState == nil || child.ProcessState.ExitCode() != 1) {
			t.Fatalf("%v: %v", args, err)
		}

		return cliResult{output: output.Bytes(), log: log.String(), code: child.ProcessState.ExitCode()}
	}
}

func TestCLISmoke(t *testing.T) {
	if os.Getenv("RNGX_TEST_BINARY") == "" {
		t.Skip("set RNGX_TEST_BINARY to a built or signed CLI")
	}

	run := cliRunner(t)

	info := run("--version")
	version := os.Getenv("RNGX_TEST_VERSION")

	if info.code != 0 || info.log != "" || !bytes.HasPrefix(info.output, []byte("rngx version ")) || version != "" && string(info.output) != "rngx version "+version+"\n" {
		t.Fatal("incorrect CLI version")
	}

	raw := run()
	if raw.code != 0 || len(raw.output) != 32 || raw.log != "" {
		t.Fatal("incorrect default output")
	}

	empty := run("--bytes", "0")
	if empty.code != 0 || len(empty.output) != 0 || empty.log != "" {
		t.Fatal("incorrect zero-length output")
	}

	encodings := []string{"raw", "hex", "base32", "base64", "base64url"}

	for _, encoding := range encodings {
		result := run("-n", "65537", "-e", encoding, "--verbose")
		data := result.output

		var decodeErr error

		switch encoding {
		case "hex":
			data, decodeErr = hex.DecodeString(string(data))
		case "base32":
			data, decodeErr = base32.StdEncoding.DecodeString(string(data))
		case "base64":
			data, decodeErr = base64.StdEncoding.Strict().DecodeString(string(data))
		case "base64url":
			data, decodeErr = base64.RawURLEncoding.Strict().DecodeString(string(data))
		}

		if result.code != 0 || decodeErr != nil || len(data) != 65537 || !strings.Contains(result.log, "Success: 65537 B before encoding") {
			t.Fatalf("%s: exit %d, decoded %d bytes, %v", encoding, result.code, len(data), decodeErr)
		}
	}

	probe := run("--sources", "-v")
	if probe.code != 0 || len(probe.output) != 0 || !strings.Contains(probe.log, "Probe only:") || !strings.Contains(probe.log, "Assurance") {
		t.Fatal("incorrect source diagnostics")
	}

	prefix := filepath.Join(t.TempDir(), "signing")

	pair := run("-v", "-e", "der", "key", "ed25519", "-o", prefix)
	if pair.code != 0 || len(pair.output) != 0 || !strings.Contains(pair.log, "Key algorithm: ed25519") {
		t.Fatal("key generation failed")
	}

	checkPermissions(t, prefix+".der")
	private := readKey(t, prefix+".der", "PRIVATE KEY", "der")
	public := readKey(t, prefix+".pub.der", "PUBLIC KEY", "der")

	_, err := x509.ParsePKCS8PrivateKey(private)
	if err != nil || !strings.Contains(pair.log, fmt.Sprintf("%x", sha256.Sum256(public))) {
		t.Fatal("invalid private key or public fingerprint")
	}

	existing := run("key", "ed25519", "-e", "der", "-o", prefix)
	if existing.code != 1 || len(existing.output) != 0 {
		t.Fatal("key overwrite attempt succeeded")
	}

	checkContents(t, prefix+".der", private)
	checkContents(t, prefix+".pub.der", public)

	invalid := [][]string{{"--bytes", "-1"}, {"--encoding", "invalid"}, {"unexpected"}}

	for _, args := range invalid {
		result := run(args...)
		if result.code != 1 || len(result.output) != 0 || result.log == "" {
			t.Fatalf("%v: incorrect error handling", args)
		}
	}

	// One block cannot partially succeed. Windows and Darwin arm64
	// always exercise failure; other runners may have eligible hardware.
	physical := run("--physical", "--verbose", "-n", "32")
	if physical.code == 1 {
		if len(physical.output) != 0 || !strings.Contains(physical.log, "no qualified physical source available") || !strings.Contains(physical.log, "Failed: 0 B") {
			t.Fatal("physical failure did not fail closed")
		}

		return
	}

	unsupported := runtime.GOARCH == "arm64" && runtime.GOOS != "linux"
	qualified := strings.Contains(physical.log, "Minimum output assurance: Qualified") || strings.Contains(physical.log, "Minimum output assurance: Validated")

	if unsupported || !qualified || len(physical.output) != 32 {
		t.Fatal("unexpected physical output")
	}
}
