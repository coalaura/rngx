package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/coalaura/rngx/internal/generator"
	"github.com/coalaura/rngx/internal/provider"
)

func TestInvalidGenerationOptions(t *testing.T) {
	cases := []string{
		"key",
		"key ed25519",
		"key ed25519 extra -o prefix",
		"key rsa -o prefix",
		"key x25519 -o prefix -e raw",
		"key ed25519 -o prefix -e ssh",
		"key ml-dsa-65-ed25519 -o prefix -e ssh",
		"key ml-dsa-65-ed25519 -o prefix -e openssh",
		"key x25519 -o prefix -e openssh",
		"key ml-kem-512 -o prefix -e openssh --encrypt",
		"key slh-dsa-shake-128s -o prefix -e openssh",
		"key ml-dsa-44 -o prefix -e openssh",
		"key ssh-mldsa44-ed25519 -o prefix",
		"key ssh-mldsa87-p384 -o prefix",
		"key ssh-mldsa44-ed25519 -o prefix -e pem",
		"-e der key ssh-mldsa87-p384 -o prefix",
		"-e base64 key x25519 -o prefix",
		"key ed25519 -o prefix -n 32",
		"-n 32 key ed25519 -o prefix",
		"key --sources ed25519 -o prefix",
		"--version key ed25519 -o prefix",
		"key ed25519 --output=",
		"--output=",
		"--sources -o prefix",
		"--version -o prefix",
		"--version --sources",
		"-e pem",
		"--encoding der",
		"--encoding=",
	}

	unexpected := func(context.Context) ([]provider.Source, []provider.DiscoveryIssue) {
		t.Fatal("invalid options reached discovery")

		return nil, nil
	}

	for _, line := range cases {
		t.Run(line, func(t *testing.T) {
			err := commandWithDiscovery(io.Discard, unexpected).Run(t.Context(), strings.Fields("rngx "+line))
			if err == nil {
				t.Fatal("accepted invalid options")
			}
		})
	}
}

func TestOutputProtection(t *testing.T) {
	prefix := filepath.Join(t.TempDir(), "output")

	cases := [][]string{
		{"rngx", "key", "ed25519", "-o", prefix, "--physical", "-v"},
		{"rngx", "key", "ml-dsa-44-ed25519", "-e", "openssh", "-o", prefix, "--physical"},
		{"rngx", "-o", prefix, "--physical"},
	}

	var stdout bytes.Buffer

	for _, args := range cases {
		err := commandWithDiscovery(&stdout, noSources).Run(t.Context(), args)
		if !errors.Is(err, generator.ErrNoPhysical) || stdout.Len() != 0 {
			t.Fatalf("physical failure: %v", err)
		}

		entries, err := os.ReadDir(filepath.Dir(prefix))
		if err != nil || len(entries) != 0 {
			t.Fatal("left files on generation failure")
		}
	}

	args := []string{"rngx", "--output", prefix, "-n", "5", "-e", "base64"}

	err := commandWithDiscovery(&stdout, noSources).Run(t.Context(), args)
	if err != nil || stdout.Len() != 0 {
		t.Fatalf("byte file: %v", err)
	}

	checkPermissions(t, prefix)

	data, err := os.ReadFile(prefix)
	if err != nil || len(data) != 8 || data[7] != '=' {
		t.Fatal("missing encoded bytes or final padding")
	}

	err = commandWithDiscovery(&stdout, noSources).Run(t.Context(), args)
	if !errors.Is(err, os.ErrExist) {
		t.Fatal("overwrote byte file")
	}

	checkContents(t, prefix, data)

	public := prefix + ".pub.pem"
	private := prefix + ".pem"

	args = []string{"rngx", "-v", "key", "ed25519", "-o", prefix}

	err = os.WriteFile(public, data, 0o600)
	if err != nil {
		t.Fatal(err)
	}

	err = commandWithDiscovery(&stdout, noSources).Run(t.Context(), args)
	if !errors.Is(err, os.ErrExist) {
		t.Fatal("overwrote public file")
	}

	checkContents(t, public, data)

	_, err = os.Stat(private)
	if !os.IsNotExist(err) {
		t.Fatal("private file not cleaned up")
	}

	err = os.WriteFile(private, data, 0o600)
	if err != nil {
		t.Fatal(err)
	}

	err = commandWithDiscovery(&stdout, noSources).Run(t.Context(), args)
	if !errors.Is(err, os.ErrExist) {
		t.Fatal("overwrote private file")
	}

	checkContents(t, private, data)
	checkContents(t, public, data)
}

func TestPartialOutputCleanup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "partial")

	draw := func(_ context.Context, output io.Writer, _ int64) error {
		_, err := output.Write([]byte("partial output"))
		if err != nil {
			return err
		}

		return io.ErrUnexpectedEOF
	}

	var destination countingWriter

	err := writeBytes(t.Context(), draw, &destination, path, unbufferedWriter{&destination}, 32)
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal("lost generation error")
	}

	_, err = os.Stat(path)
	if !os.IsNotExist(err) {
		t.Fatal("partial output not cleaned up")
	}

	var out outputs

	file, err := out.create(path)
	if err != nil {
		t.Fatal(err)
	}

	_, err = out.create(path + ".pub")
	if err != nil {
		t.Fatal(err)
	}

	err = file.Close()
	if err != nil {
		t.Fatal(err)
	}

	err = os.Rename(path, path+".moved")
	if err != nil {
		t.Fatal(err)
	}

	data := []byte("replacement")

	err = os.WriteFile(path, data, 0o600)
	if err != nil {
		t.Fatal(err)
	}

	out.finish(&err)

	if !errors.Is(err, os.ErrClosed) || !strings.Contains(err.Error(), "output replaced") {
		t.Fatalf("expected close and replacement errors: %v", err)
	}

	checkContents(t, path, data)

	_, err = os.Lstat(path + ".pub")
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatal("close failure left the other output behind")
	}
}

func TestKeyPairStatFailure(t *testing.T) {
	directory := t.TempDir()
	prefix := filepath.Join(directory, "pair")
	failure := errors.New("initial stat failed")

	var out outputs

	_, err := out.create(prefix + ".pem")
	if err != nil {
		t.Fatal(err)
	}

	first := true

	stat := func(file *os.File) (os.FileInfo, error) {
		if first {
			first = false

			return nil, failure
		}

		return file.Stat()
	}

	public, err := out.createWithStat(prefix+".pub.pem", stat)
	out.finish(&err)

	if public != nil || !errors.Is(err, failure) {
		t.Fatalf("lost public file stat failure: %v", err)
	}

	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != 0 {
		t.Fatal("partial key pair left behind")
	}
}

func TestOutputIdentityFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "output")
	initial := errors.New("initial stat failed")
	retry := errors.New("cleanup stat failed")

	var (
		out    outputs
		opened *os.File
	)

	stat := func(file *os.File) (os.FileInfo, error) {
		if opened == nil {
			opened = file

			return nil, initial
		}

		return nil, retry
	}

	file, err := out.createWithStat(path, stat)
	out.finish(&err)

	if file != nil || !errors.Is(err, initial) || !errors.Is(err, retry) {
		t.Fatalf("lost metadata errors: %v", err)
	}

	closeErr := opened.Close()
	if !errors.Is(closeErr, os.ErrClosed) {
		t.Fatal("unverified file still open")
	}

	if runtime.GOOS == "windows" {
		_, err = os.Lstat(path)
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatal("handle-based deletion failed")
		}

		return
	}

	if !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), "untouched") {
		t.Fatalf("unverified path not reported: %v", err)
	}

	checkContents(t, path, nil)
}

func TestReplacementDuringStatFailure(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("exclusive handle prevents replacement while open")
	}

	path := filepath.Join(t.TempDir(), "output")
	data := []byte("replacement")
	failure := errors.New("stat failed")

	var out outputs

	first := true

	stat := func(file *os.File) (os.FileInfo, error) {
		if !first {
			return file.Stat()
		}

		first = false

		err := os.Rename(path, path+".moved")
		if err != nil {
			t.Fatal(err)
		}

		err = os.WriteFile(path, data, 0o600)
		if err != nil {
			t.Fatal(err)
		}

		return nil, failure
	}

	_, err := out.createWithStat(path, stat)
	out.finish(&err)

	if !errors.Is(err, failure) || !strings.Contains(err.Error(), "output replaced") {
		t.Fatalf("expected stat and replacement errors: %v", err)
	}

	checkContents(t, path, data)
}

func TestSymlinkOutput(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating symlinks may require Windows developer privileges")
	}

	prefix := filepath.Join(t.TempDir(), "pair")
	link := prefix + ".pub.pem"
	target := prefix + ".unrelated"

	err := os.Symlink(target, link)
	if err != nil {
		t.Fatal(err)
	}

	args := []string{"rngx", "key", "x25519", "-o", prefix}

	err = commandWithDiscovery(io.Discard, noSources).Run(t.Context(), args)
	if !errors.Is(err, os.ErrExist) {
		t.Fatalf("dangling symlink: %v", err)
	}

	got, err := os.Readlink(link)
	if err != nil || got != target {
		t.Fatal("symlink replaced or removed")
	}

	paths := []string{prefix + ".pem", target}

	for _, path := range paths {
		_, err = os.Lstat(path)
		if !os.IsNotExist(err) {
			t.Fatal("unexpected output")
		}
	}
}

func noSources(context.Context) ([]provider.Source, []provider.DiscoveryIssue) {
	return nil, nil
}

func checkContents(t *testing.T, path string, expected []byte) {
	t.Helper()

	data, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(data, expected) {
		t.Fatal("existing contents changed")
	}
}
