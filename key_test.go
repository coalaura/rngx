package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/coalaura/rngx/internal/generator"
	"github.com/coalaura/rngx/internal/provider"
)

var fixtureID atomic.Uint64

func TestKeyHelp(t *testing.T) {
	var help bytes.Buffer

	root := command(io.Discard)
	root.Writer = &help

	err := root.Run(t.Context(), []string{"rngx", "key", "--help"})
	if err != nil {
		t.Fatal(err)
	}

	_, description, found := strings.Cut(help.String(), "Keys:")
	if !found {
		t.Fatal("missing key list")
	}

	keys, formats, found := strings.Cut(description, "Formats:")
	if !found || !strings.Contains(formats, "pem (default), der, openssh") {
		t.Fatal("missing key formats")
	}

	listed := make(map[string]int, len(algorithms))

	for line := range strings.SplitSeq(keys, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasSuffix(line, ":") {
			continue
		}

		for name := range strings.SplitSeq(line, ", ") {
			listed[name]++
		}
	}

	for _, algorithm := range algorithms {
		if listed[algorithm.name] != 1 {
			t.Errorf("%s listed %d times", algorithm.name, listed[algorithm.name])
		}

		delete(listed, algorithm.name)
	}

	if len(listed) != 0 {
		t.Errorf("unknown algorithms in help: %v", listed)
	}
}

func TestPQKeyMaterial(t *testing.T) {
	for _, algorithm := range algorithms {
		if algorithm.slh == 0 && algorithm.kem == 0 {
			continue
		}

		t.Run(algorithm.name, func(t *testing.T) {
			size := 64

			switch {
			case strings.Contains(algorithm.name, "-128"):
				size = 48
			case strings.Contains(algorithm.name, "-192"):
				size = 72
			case strings.Contains(algorithm.name, "-256"):
				size = 96
			}

			material := make([]byte, size)

			for index := range material {
				material[index] = byte(index)
			}

			secret, public := vectorPair(t, algorithm.name, "der", material)

			var private privateKeyInfo

			rest, err := asn1.Unmarshal(secret, &private)
			if err != nil || len(rest) != 0 {
				t.Fatalf("invalid PKCS#8: %v", err)
			}

			var info publicKeyInfo

			rest, err = asn1.Unmarshal(public, &info)
			if err != nil || len(rest) != 0 || !info.Algorithm.Algorithm.Equal(private.Algorithm.Algorithm) {
				t.Fatalf("invalid or mismatched SPKI: %v", err)
			}

			if algorithm.kem != 0 {
				if !bytes.Equal(private.Private, append([]byte{0x80, 64}, material...)) {
					t.Fatal("expected seed-only ML-KEM key")
				}

				return
			}

			if !bytes.HasPrefix(private.Private, material) || !bytes.Equal(private.Private[2*size/3:], info.Public.Bytes) {
				t.Fatal("SLH-DSA seeds or public key mismatch")
			}
		})
	}
}

func TestKeyPairs(t *testing.T) {
	names := []string{"ed25519", "x25519", "ecdsa-p256", "ecdsa-p384", "ecdsa-p521", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87"}
	encodings := []string{"pem", "der"}
	modes := []string{"secure", "physical"}

	for _, name := range names {
		for _, encoding := range encodings {
			for _, mode := range modes {
				t.Run(name+"/"+encoding+"/"+mode, func(t *testing.T) {
					checkPair(t, name, encoding, mode == "physical")
				})
			}
		}
	}
}

func TestScalarSampling(t *testing.T) {
	for _, algorithm := range algorithms {
		if algorithm.curve == nil || algorithm.composite != 0 {
			continue
		}

		size := algorithm.size()
		order := algorithm.curve.Params().N

		valid := make([]byte, size)
		valid[size-1] = 1

		if size == 66 {
			valid[0] = 0xfe
		}

		candidates := [][]byte{make([]byte, size), order.Bytes(), bytes.Repeat([]byte{0xff}, size), valid}
		attempt := 0

		draw := func(_ context.Context, output io.Writer, count int64) error {
			if int(count) != size || attempt == len(candidates) {
				return io.ErrUnexpectedEOF
			}

			_, err := output.Write(candidates[attempt])
			attempt++

			return err
		}

		key, err := algorithm.generate(t.Context(), draw)
		if err != nil || attempt != 4 {
			t.Fatalf("%s: attempts %d: %v", algorithm.name, attempt, err)
		}

		scalar, err := key.(*ecdsa.PrivateKey).Bytes()
		if err != nil || scalar[0] != 0 || !bytes.Equal(scalar[1:], valid[1:]) {
			t.Fatal("invalid scalar or high bit mask")
		}

		attempt = 0
		candidates = candidates[:1]

		_, err = algorithm.generate(t.Context(), draw)
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatal("retry did not propagate source exhaustion")
		}
	}
}

func TestPhysicalKeyRetry(t *testing.T) {
	first := keyFixture()
	alternate := keyFixture()

	read := first.Read
	remaining := provider.WindowBytes / len(provider.Batch{})

	first.Read = func(ctx context.Context, batch *provider.Batch) error {
		if remaining == 0 {
			return provider.ErrUnavailable
		}

		remaining--

		return read(ctx, batch)
	}

	var summary diagnostics

	stream := generator.Generator{Sources: []provider.Source{first, alternate}, Stats: &summary.Stats}
	request := stream.Request(true)

	// Force one rejection. Reopening the group on retry would admit the
	// alternate and let key generation succeed after the selected path died.
	draw := func(ctx context.Context, output io.Writer, count int64) error {
		if remaining == 0 {
			return request.Generate(ctx, output, count)
		}

		err := request.Generate(ctx, io.Discard, count)
		if err != nil {
			return err
		}

		_, err = output.Write(make([]byte, count))

		return err
	}

	directory := t.TempDir()
	prefix := filepath.Join(directory, "retry")

	algorithm, err := findAlgorithm("ecdsa-p256")
	if err != nil {
		t.Fatal(err)
	}

	err = algorithm.write(t.Context(), draw, prefix, "pem", &keyEncryption{}, &summary)
	if !errors.Is(err, generator.ErrNoPhysical) || summary.OutputBytes != 32 || summary.OSSeedBytes != 0 || summary.ContributorLosses != 1 {
		t.Fatalf("retry: %v, %+v", err, summary.Stats)
	}

	files, err := os.ReadDir(directory)
	if err != nil || len(files) != 0 {
		t.Fatal("retry left output files")
	}
}

func TestKeyDiagnostics(t *testing.T) {
	var (
		summary diagnostics
		logText bytes.Buffer
	)

	prefix := filepath.Join(t.TempDir(), "pair")

	source := keyFixture()
	sources := []provider.Source{source}

	summary.prepare(sources, false)
	summary.algorithm = "ed25519"

	stream := generator.Generator{Sources: sources, Stats: &summary.Stats, Report: summary.report, Consumed: summary.consume}

	err := algorithms[0].write(t.Context(), stream.Request(true).Generate, prefix, "der", &keyEncryption{}, &summary)
	if err != nil {
		t.Fatal(err)
	}

	summary.generation(&logText, true, 32, "der", nil)

	public := readKey(t, prefix+".pub.der", "PUBLIC KEY", "der")
	private := readKey(t, prefix+".der", "PRIVATE KEY", "der")

	fields := []string{"ed25519", "der", "Physical generation", "Qualified", "entropy unverified", "128 B per 32 B", "Local contributor", fmt.Sprintf("%x", sha256.Sum256(public))}

	for _, field := range fields {
		if !strings.Contains(logText.String(), field) {
			t.Errorf("missing %s", field)
		}
	}

	if bytes.Contains(logText.Bytes(), private) || strings.Contains(logText.String(), fmt.Sprintf("%x", private[len(private)-32:])) {
		t.Fatal("private key in diagnostics")
	}
}

func BenchmarkKeyGeneration(b *testing.B) {
	for _, algorithm := range algorithms {
		b.Run(algorithm.name, func(b *testing.B) {
			var stream generator.Generator

			b.ReportAllocs()

			for b.Loop() {
				data, _, err := algorithm.marshalPair(b.Context(), stream.Request(false).Generate, "der", nil)
				if err != nil {
					b.Fatal(err)
				}

				clear(data)
			}
		})
	}
}

func checkPair(t *testing.T, name, encoding string, physical bool) {
	t.Helper()

	source := keyFixture()

	if physical && encoding == "der" {
		source.MinimumInput = 3904
	}

	discover := func(context.Context) ([]provider.Source, []provider.DiscoveryIssue) {
		return []provider.Source{source}, nil
	}

	prefix := filepath.Join(t.TempDir(), "pair")
	args := []string{"rngx", "key", name, "-o", prefix}

	if physical {
		args = []string{"rngx", "--output", prefix, "--physical", "key", name}
	}

	if encoding == "der" {
		if physical {
			args = append(args, "-e", "der")
		} else {
			args = []string{"rngx", "--encoding=der", "key", "-o", prefix, name}
		}
	}

	var output bytes.Buffer

	err := commandWithDiscovery(&output, discover).Run(t.Context(), args)
	if err != nil || output.Len() != 0 {
		t.Fatalf("stdout %d bytes: %v", output.Len(), err)
	}

	path := prefix + "." + encoding
	checkPermissions(t, path)

	secret := readKey(t, path, "PRIVATE KEY", encoding)
	spki := readKey(t, prefix+".pub."+encoding, "PUBLIC KEY", encoding)

	key, err := x509.ParsePKCS8PrivateKey(secret)
	if err != nil {
		t.Fatal(err)
	}

	public, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		t.Fatal(err)
	}

	derived, err := x509.MarshalPKIXPublicKey(key.(privateKey).Public())
	if err != nil || !bytes.Equal(spki, derived) {
		t.Fatal("private and public keys disagree")
	}

	encoded, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil || !bytes.Equal(secret, encoded) {
		t.Fatal("PKCS#8 round trip")
	}

	algorithm, err := findAlgorithm(name)
	if err != nil {
		t.Fatal(err)
	}

	if physical {
		checkPhysicalKey(t, source, algorithm, secret)
	}

	checkOperations(t, algorithm, key, public)
}

func checkOperations(t *testing.T, algorithm keyAlgorithm, private, public any) {
	t.Helper()

	message := []byte("rngx interoperability")

	switch key := private.(type) {
	case ed25519.PrivateKey:
		if algorithm.name != "ed25519" || !ed25519.Verify(public.(ed25519.PublicKey), message, ed25519.Sign(key, message)) {
			t.Fatal("Ed25519 verification failed")
		}
	case *ecdh.PrivateKey:
		peer, err := ecdh.X25519().NewPrivateKey(make([]byte, 32))
		if err != nil {
			t.Fatal(err)
		}

		first, err := peer.ECDH(public.(*ecdh.PublicKey))
		if err != nil {
			t.Fatal(err)
		}

		second, err := key.ECDH(peer.PublicKey())
		if err != nil || algorithm.name != "x25519" || !bytes.Equal(first, second) {
			t.Fatal("X25519 agreement failed")
		}
	case *ecdsa.PrivateKey:
		hash := sha256.Sum256(message)

		signature, err := ecdsa.SignASN1(rand.Reader, key, hash[:])
		if err != nil || key.Curve != algorithm.curve || !ecdsa.VerifyASN1(public.(*ecdsa.PublicKey), hash[:], signature) {
			t.Fatal("ECDSA verification failed")
		}
	case *mldsa.PrivateKey:
		verify := public.(*mldsa.PublicKey)

		signature, err := key.SignDeterministic(message, crypto.Hash(0))
		if err != nil || verify.Parameters() != algorithm.params || mldsa.Verify(verify, message, signature, nil) != nil {
			t.Fatal("ML-DSA verification failed")
		}
	default:
		t.Fatal("unexpected key type")
	}
}

func keyFixture() provider.Source {
	name := fmt.Sprintf("key-%d", fixtureID.Add(1))

	var counter uint64

	read := func(_ context.Context, batch *provider.Batch) error {
		*batch = sha512.Sum512(binary.BigEndian.AppendUint64(nil, counter))
		counter++

		return nil
	}

	return provider.Source{Name: name, Kind: provider.Physical, Group: "test", Origin: provider.NativeSeed, Read: read}
}

// Independently frame the hardware fixture to catch ignored custom readers,
// accidental OS seeding and expansion of a single digest into a larger key.
func checkPhysicalKey(t *testing.T, source provider.Source, algorithm keyAlgorithm, secret []byte) {
	t.Helper()

	var material [96]byte

	input := make([]byte, 3*4096)

	for index := range len(input) / 64 {
		batch := sha512.Sum512(binary.BigEndian.AppendUint64(nil, uint64(index)))
		copy(input[index*64:], batch[:])
	}

	size := max(128, source.MinimumInput)
	stride := size

	if size == 3904 {
		stride = 4096
	}

	for block := range 3 {
		start := block * stride
		fields := []string{"rngx/v2", "physical", source.Name, "test", "physical", "hardware bytes", string(input[start : start+size])}
		hash := sha3.New256()

		for _, field := range fields {
			hash.Write(binary.BigEndian.AppendUint64(nil, uint64(len(field))))
			io.WriteString(hash, field)
		}

		hash.Sum(material[block*32 : block*32])
	}

	if algorithm.size() == 66 {
		material[0] &= 1
	}

	if !bytes.Contains(secret, material[:algorithm.size()]) {
		t.Fatal("private key does not contain the expected physical draw")
	}
}

func readKey(t *testing.T, path, label, encoding string) []byte {
	t.Helper()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	if encoding == "der" {
		return data
	}

	block, rest := pem.Decode(data)
	if block == nil || block.Type != label || len(block.Headers) != 0 || len(rest) != 0 {
		t.Fatalf("expected one %s block", label)
	}

	return block.Bytes
}

func checkPermissions(t *testing.T, path string) {
	t.Helper()

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("private mode: %v", info.Mode().Perm())
	}
}
