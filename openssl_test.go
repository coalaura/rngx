//go:build openssl

package main

import (
	"bytes"
	"crypto/mldsa"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type pkcs8Key struct {
	Version    int
	Algorithm  pkix.AlgorithmIdentifier
	PrivateKey []byte
}

func TestOpenSSL(t *testing.T) {
	version, err := exec.CommandContext(t.Context(), "openssl", "version").Output()
	if err != nil {
		t.Fatal(err)
	}

	var (
		major int
		minor int
	)

	_, err = fmt.Sscanf(string(version), "OpenSSL %d.%d.", &major, &minor)
	if err != nil || major < 3 || major == 3 && minor < 5 {
		t.Fatal("OpenSSL 3.5 or later required")
	}

	encodings := []string{"pem", "der"}

	for _, algorithm := range algorithms {
		// OpenSSL 3.5 does not support RFC 10073. TestCompositeDER checks its vectors.
		if algorithm.composite != 0 {
			continue
		}

		for _, encoding := range encodings {
			t.Run(algorithm.name+"/"+encoding, func(t *testing.T) {
				run := cliRunner(t)

				prefix := filepath.Join(t.TempDir(), "pair")

				pair := run("key", algorithm.name, "-e", encoding, "-o", prefix)
				if pair.code != 0 || len(pair.output) != 0 {
					t.Fatalf("key generation failed: exit %d, stdout %d bytes", pair.code, len(pair.output))
				}

				private := prefix + "." + encoding
				public := prefix + ".pub." + encoding

				if strings.HasPrefix(algorithm.name, "ml-dsa-") {
					checkSeedOnly(t, readKey(t, private, "PRIVATE KEY", encoding))
				}

				format := strings.ToUpper(encoding)

				derived := opensslSPKI(t, "-inform", format, "-in", private)
				parsed := opensslSPKI(t, "-pubin", "-inform", format, "-in", public)

				if !bytes.Equal(derived, parsed) || !bytes.Equal(parsed, readKey(t, public, "PUBLIC KEY", encoding)) {
					t.Fatal("OpenSSL and CLI public keys disagree")
				}
			})
		}
	}
}

func checkSeedOnly(t *testing.T, data []byte) {
	t.Helper()

	defer clear(data)

	var key pkcs8Key

	rest, err := asn1.Unmarshal(data, &key)
	defer clear(key.PrivateKey)

	// ML-DSA seed is an implicitly tagged [0] OCTET STRING.
	seed := key.PrivateKey
	if err != nil || len(rest) != 0 || len(seed) != 2+mldsa.PrivateKeySize || seed[0] != 0x80 || seed[1] != mldsa.PrivateKeySize {
		t.Fatal("expected seed-only ML-DSA PKCS#8")
	}
}

func opensslSPKI(t *testing.T, input ...string) []byte {
	t.Helper()

	args := append([]string{"pkey", "-pubout", "-outform", "DER"}, input...)

	spki, err := exec.CommandContext(t.Context(), "openssl", args...).Output()
	if err != nil || len(spki) == 0 {
		t.Fatalf("openssl %v: expected DER SPKI, got %d bytes, error: %v", args, len(spki), err)
	}

	return spki
}
