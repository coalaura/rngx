package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/coalaura/rngx/internal/provider"
)

type compositeVector struct {
	name    string
	input   string
	private string
	public  string
}

func TestCompositeDER(t *testing.T) {
	// RFC 10073 Appendix E: seed || traditional key material, SHA-256
	// of sk_pkcs8 and SHA-256 of the SubjectPublicKeyInfo from x5c.
	vectors := []compositeVector{
		{
			name:    "ml-dsa-44-ed25519",
			input:   "AdjfWRUtikTjmiXmd17xigBEsg5YwsQ0asN8J9FSF2xb6mwkVGF7+0hHnrixO3EamBFrc/fsrDD68d2bT6F9aA==",
			private: "93433f4d0153efe8337d80ed7726181066e5ce2f9a0827d2d085525da149b648",
			public:  "37eb33dd6b40589bd8a6ce039dabf59eebcc21d9bc1142c3cc43e5e4dab01024",
		},
		{
			name:    "ml-dsa-44-ecdsa-p256",
			input:   "xzZ5w/4wfHqh6i+9R+QBQ0AFstNaWic0z2QeoqnL3sW5TnYJpxdquvvUo0+rrkKwkeRNnkbmf8pWbCoYimPGXw==",
			private: "0231a3eb744bab6622642d2f817e5e20f4c2cf3f95b9e87830721c1c4dcc7e44",
			public:  "2c14f676e7f562c4858bc8ac5cb10405e72f97f9e701195b8c430c0b922a74bc",
		},
		{
			name:    "ml-dsa-65-ecdsa-p256",
			input:   "bsdcWusLmyFNumCKr944e8i+AxpGXddgx9fH69Yo49qYQ5e8xDnAYO9RCcznC5bdc1oz0O5ToXq5l6nM5GrKqw==",
			private: "6949612a22d258d15be5f3809f46f0feb3f8b56eb3729705b73a3254e717bc4a",
			public:  "23b9079762e3438ce2fd3904636f9193a993d4042bcf5ae6417d547776d1c7e0",
		},
		{
			name:    "ml-dsa-65-ecdsa-p384",
			input:   "GBzZVGrgCtjNd7FtNzoxmzXVEcHki9NScm7fSsJokqAeCKBE3y6yCKNnBlGr1ejTC7lp5q5iB+RNMoaY8V+iibPgUkGnCaTmhFUcHx7Ku0c=",
			private: "cce61d95554a65d36ca223f73e071b27fd66fdff3b5d2cde01489086af5c4d9e",
			public:  "0b77f4d31bdf017e8c4be3b2fe4731b980d1c23d0019ffdb5e10337aff8575dc",
		},
		{
			name:    "ml-dsa-65-ed25519",
			input:   "I6V4IFKJVV5l3fVnYBy0cV+1k6d5ao9x1mjDvKh22Tdg6XQfX7imizxJC5Pkqg5dgiBu87jiJC4bz0cp8uFGqg==",
			private: "81c3c61eeb562adcda49d0b86e64d5234ed4ac33ed42db9a52797d101149658b",
			public:  "741e9189543b49f89aad6d81ea14acb74b3c32bd94373fb4cd84062549990fc4",
		},
		{
			name:    "ml-dsa-87-ecdsa-p384",
			input:   "yCBUZVCkA6UiJYJdYS8gXsRQEnbPGZbvvVQWeWE9UoNIKYWhaPrxmv8oIY+H9b3JDCK/T9JrQcioqFh0DRLk23gqD4WNxkaNQk0rdpLG0Y8=",
			private: "a835af09537961d31c8678378c4146cb6aaa839f1b903bf8de5b6134bc09e776",
			public:  "e8b7461dec5b6811f465a12cddbf8ac1bf8b132d28a55b9df4c3b8d4c6a5c2ec",
		},
		{
			name:    "ml-dsa-87-ecdsa-p521",
			input:   "i6WXRYb3bZgYjyZTAkTzGOG3RxqlKx7H5mvjE4sASjAA9X+QLJqUkWlJYVOZJHuKeRMXCTXk5x18Y0MdE5b0ZZxtLjk86nrBf1dZw9vjbe6KEWTbjzj92VMnex0OkJcaAWA=",
			private: "bd08ea76e04d18dd458cf26595a21405e438afa62718b86587738ea43c873085",
			public:  "50fc86cd5f754ecba8f14ac4d184d67489a0b2ed890c14c585d2aaa3977b1ab1",
		},
	}

	for _, vector := range vectors {
		t.Run(vector.name, func(t *testing.T) {
			material, err := base64.StdEncoding.DecodeString(vector.input)
			if err != nil {
				t.Fatal(err)
			}

			secret, public := vectorPair(t, vector.name, "der", material)
			checkVector(t, vector, secret, public)
		})
	}
}

func TestCompositeSSH(t *testing.T) {
	// draft-ietf-sshm-composite-sigs-03 example seeds and SHA-256
	// digests of the serialized private and public keys.
	vectors := []compositeVector{
		{
			name:    "ml-dsa-44-ed25519",
			input:   "2f0fd808e03d87f54b8c1e0ea2e69e91f6d1314d33e0d242d10be430217b5eda5411f8c34d986692b54cda494da722e14376165fb449e0fe91300664883c6f68",
			private: "0dd5f7d250f6307a94a969fa08dbba0652c586b531c3803970a04fb36e3f3a68",
			public:  "2eb99bdc32f68032042d5e9865fac1b6a90496ffe7f5f1099c46822fa2287928",
		},
		{
			name:    "ml-dsa-87-ecdsa-p384",
			input:   "6892e5d6802b31b0f8e2f1ff554184aa0f2c54688da7596c12c555617e7c8e5495374a69aad621a53534d711fc4c394ba4303529982091bfd21ac46a4892a2e34da5e4378a0c3851da644e19be64e6d2",
			private: "a77a3941f7c852cf408bf0a6cbeadda9a3a3d610ec8d83260f050851bd4af275",
			public:  "db7feec102ec9bad805f2a068069c5a324ab928e9bca04ce20c4742c9b893cdd",
		},
	}

	for _, vector := range vectors {
		t.Run(vector.name, func(t *testing.T) {
			material, err := hex.DecodeString(vector.input)
			if err != nil {
				t.Fatal(err)
			}

			check := []byte{1, 2, 3, 4}
			secret, public := vectorPair(t, vector.name, "openssh", append(material, check...))
			block := sshPrivateBlock(t, secret, public)

			if !bytes.Equal(block[:4], check) {
				t.Fatal("incorrect check integer")
			}

			checkVector(t, vector, block[8:], public)
		})
	}
}

func TestCompositeSSHRetry(t *testing.T) {
	input := make([]byte, 32+48+4)
	input[0] = 42
	input[83] = 7
	scalar := make([]byte, 48)
	scalar[47] = 128

	secret, public := vectorPair(t, "ml-dsa-87-ecdsa-p384", "openssh", input, scalar)

	block := sshPrivateBlock(t, secret, public)
	raw := block[8+len(public)+4:]

	if block[3] != 7 || !bytes.Equal(raw[:32], input[:32]) || !bytes.Equal(raw[32:], []byte{0, 0, 0, 2, 0, 128}) {
		t.Fatal("scalar retry changed the seed or check integer, or produced a noncanonical mpint")
	}
}

func TestCompositeFiles(t *testing.T) {
	source := keyFixture()

	discover := func(context.Context) ([]provider.Source, []provider.DiscoveryIssue) {
		return []provider.Source{source}, nil
	}

	prefix := filepath.Join(t.TempDir(), "id")
	args := []string{"rngx", "key", "ml-dsa-44-ed25519", "-e", "openssh", "-o", prefix, "--physical"}

	err := commandWithDiscovery(io.Discard, discover).Run(t.Context(), args)
	if err != nil {
		t.Fatal(err)
	}

	checkPermissions(t, prefix)
	secret := readKey(t, prefix, "OPENSSH PRIVATE KEY", "pem")

	line, err := os.ReadFile(prefix + ".pub")
	if err != nil {
		t.Fatal(err)
	}

	name, encoded, found := bytes.Cut(line, []byte(" "))

	if !found || string(name) != "ssh-mldsa44-ed25519" || !bytes.HasSuffix(encoded, []byte("\n")) {
		t.Fatal("invalid SSH public key line")
	}

	public, err := base64.StdEncoding.DecodeString(string(encoded))
	if err != nil {
		t.Fatal(err)
	}

	block := sshPrivateBlock(t, secret, public)

	algorithm, err := findAlgorithm("ml-dsa-44-ed25519")
	if err != nil {
		t.Fatal(err)
	}

	checkPhysicalKey(t, source, algorithm, block[8+len(public)+4:])
}

func vectorPair(t *testing.T, name, encoding string, draws ...[]byte) ([]byte, []byte) {
	t.Helper()

	algorithm, err := findAlgorithm(name)
	if err != nil {
		t.Fatal(err)
	}

	draw := func(_ context.Context, output io.Writer, count int64) error {
		if len(draws) == 0 || count != int64(len(draws[0])) {
			t.Fatalf("unexpected draw of %d bytes", count)
		}

		_, err := output.Write(draws[0])
		draws = draws[1:]

		return err
	}

	secret, public, err := algorithm.marshalPair(t.Context(), draw, encoding, &keyEncryption{})
	if err != nil || len(draws) != 0 {
		t.Fatalf("%d unused draws: %v", len(draws), err)
	}

	return secret, public
}

func checkVector(t *testing.T, vector compositeVector, secret, public []byte) {
	t.Helper()

	if fmt.Sprintf("%x", sha256.Sum256(secret)) != vector.private {
		t.Error("private key differs from test vector")
	}

	if fmt.Sprintf("%x", sha256.Sum256(public)) != vector.public {
		t.Error("public key differs from test vector")
	}
}

func sshPrivateBlock(t *testing.T, secret, public []byte) []byte {
	t.Helper()

	header := []byte("openssh-key-v1\x00\x00\x00\x00\x04none\x00\x00\x00\x04none\x00\x00\x00\x00\x00\x00\x00\x01")
	rest, found := bytes.CutPrefix(secret, header)

	if !found || int(binary.BigEndian.Uint32(rest)) != len(public) || !bytes.HasPrefix(rest[4:], public) {
		t.Fatal("invalid OpenSSH header or public key")
	}

	rest = rest[4+len(public):]
	block := rest[4:]

	if int(binary.BigEndian.Uint32(rest)) != len(block) || len(block)%8 != 0 || !bytes.Equal(block[:4], block[4:8]) {
		t.Fatal("invalid OpenSSH block size or check integers")
	}

	offset := 8 + len(public)

	end := offset + 4 + int(binary.BigEndian.Uint32(block[offset:]))
	padding := block[end+4:]

	if binary.BigEndian.Uint32(block[end:]) != 0 || len(padding) >= 8 || !bytes.HasPrefix([]byte{1, 2, 3, 4, 5, 6, 7}, padding) {
		t.Fatal("invalid OpenSSH comment or padding")
	}

	return block[:end]
}
