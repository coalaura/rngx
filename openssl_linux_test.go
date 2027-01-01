//go:build openssl

package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpenSSLEncrypted(t *testing.T) {
	names := []string{"ed25519", "slh-dsa-shake-128f", "ml-kem-512", "ml-kem-768"}
	encodings := []string{"pem", "der"}

	for _, name := range names {
		for _, encoding := range encodings {
			t.Run(name+"/"+encoding, func(t *testing.T) {
				prefix := filepath.Join(t.TempDir(), "pair")
				args := []string{name, "-e", encoding}

				err := encryptedPair(t, prefix, args, testPassword+"\r", testPassword+"\r")
				if err != nil {
					t.Fatal(err)
				}

				derived := opensslSPKI(t, "-inform", strings.ToUpper(encoding), "-in", prefix+"."+encoding, "-passin", "pass:"+testPassword)
				public := readKey(t, prefix+".pub."+encoding, "PUBLIC KEY", encoding)
				if !bytes.Equal(derived, public) {
					t.Fatal("OpenSSL decrypted a different key")
				}
			})
		}
	}
}
