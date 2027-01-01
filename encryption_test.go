package main

import (
	"bytes"
	"crypto/pbkdf2"
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDeriveAESKey(t *testing.T) {
	salt := [saltSize]byte{1, 2, 3, 4}
	lengths := []int{1, 63, 64, 65, maxPassword}
	rounds := []int{1, 2, 1025}

	for _, length := range lengths {
		for _, iterations := range rounds {
			password := bytes.Repeat([]byte("p"), length)
			scratch := bytes.Repeat([]byte{0xff}, passwordSpace)

			expected, err := pbkdf2.Key(sha256.New, string(password), salt[:], iterations, aesKeySize)
			if err != nil {
				t.Fatal(err)
			}

			key, err := deriveAESKey(t.Context(), password, scratch, salt, iterations)
			if err != nil {
				t.Fatal(err)
			}

			if !bytes.Equal(key, expected) {
				t.Fatalf("PBKDF2 mismatch for %d bytes and %d iterations", length, iterations)
			}

			if !bytes.Equal(password, make([]byte, length)) || !bytes.Equal(scratch, make([]byte, passwordSpace)) {
				t.Fatal("password or scratch space not cleared")
			}
		}
	}
}

func TestEncryptionFlags(t *testing.T) {
	cases := []string{
		"--encrypt",
		"--iterations 2",
		"key ed25519 -o test --iterations 2",
		"key ed25519 -o test --encrypt --iterations 0",
		"key ed25519 -o test --encrypt --iterations -1",
		"key ed25519 -o test --encrypt --iterations 2147483648",
		"key ml-dsa-44-ed25519 -e openssh -o test --encrypt --iterations 2049",
		"key ed25519 -e openssh -o test --encrypt --iterations 2049",
	}

	for _, flags := range cases {
		args := append([]string{"rngx"}, strings.Fields(flags)...)

		err := commandWithDiscovery(io.Discard, noSources).Run(t.Context(), args)
		if err == nil || !strings.Contains(err.Error(), "--iterations") {
			t.Errorf("%s: expected encryption flag error, got %v", flags, err)
		}
	}
}

func TestEncryptionRequiresTerminal(t *testing.T) {
	input, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}

	defer input.Close()

	original := os.Stdin
	os.Stdin = input

	defer func() {
		os.Stdin = original
	}()

	prefix := filepath.Join(t.TempDir(), "pair")
	args := []string{"rngx", "key", "ed25519", "--encrypt", "-o", prefix}

	err = commandWithDiscovery(io.Discard, noSources).Run(t.Context(), args)
	if err == nil || !strings.Contains(err.Error(), "terminal") {
		t.Fatalf("expected terminal error, got %v", err)
	}
}
