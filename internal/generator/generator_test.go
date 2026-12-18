package generator

import (
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/coalaura/rngx/internal/provider"
)

type shortWriter struct{}

type stalledReader struct {
	cancel  context.CancelFunc
	release chan struct{}
}

var sourceID atomic.Int64

func (reader stalledReader) Read([]byte) (int, error) {
	reader.cancel()
	<-reader.release

	return 0, io.EOF
}

func (shortWriter) Write(data []byte) (int, error) {
	return len(data) - 1, nil
}

// NIST CAVP HMAC_DRBG SHA-256, no reseed, no additional input, COUNT = 0.
func TestHMACDRBG(t *testing.T) {
	seed, err := hex.DecodeString("ca851911349384bffe89de1cbdc46e6831e44d34a4fb935ee285dd14b71a7488659ba96c601dc69fc902940805ec0ca8")
	if err != nil {
		t.Fatal(err)
	}

	var (
		state  drbg
		output [128]byte
	)

	state.instantiate(seed)
	state.generate(output[:])
	state.generate(output[:])

	actual := hex.EncodeToString(output[:])
	if actual != "e528e9abf2dece54d47c7e75e5fe302149f817ea9fb4bee6f4199697d04d5b89d54fbb978a15b5c443c9ec21036d2460b6f73ebad0dc2aba6e624abf07745bc107694bb7547bb0995f70de25d6b29e2d3011bb19d27676c07162c8b5ccde0668961df86803482cb37ed6d5c0bb8d50cf1f50d476aa0458bdaba806f48be9dcb8" {
		t.Fatalf("wrong second request: %s", actual)
	}
}

func TestStalledOS(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	reader := stalledReader{cancel: cancel, release: make(chan struct{})}
	defer close(reader.release)

	var (
		stream Generator
		output bytes.Buffer
	)

	err := stream.expand(ctx, &output, 1, reader)
	if !errors.Is(err, context.Canceled) || output.Len() != 0 {
		t.Fatalf("stalled OS: %d bytes, %v", output.Len(), err)
	}
}

func TestOSRandomnessRequired(t *testing.T) {
	var output bytes.Buffer

	var stream Generator

	err := stream.expand(t.Context(), &output, 1, bytes.NewReader(nil))
	if !errors.Is(err, io.EOF) || output.Len() != 0 {
		t.Fatalf("failed initialization: %d bytes, %v", output.Len(), err)
	}

	random := bytes.NewReader(make([]byte, seedSize))

	err = stream.expand(t.Context(), &output, reseedInterval+1, random)
	if !errors.Is(err, io.EOF) || output.Len() != reseedInterval {
		t.Fatalf("failed reseed: %d bytes, %v", output.Len(), err)
	}
}

// Independently calculated with Python hmac.digest(..., 'sha256') following
// SP 800-90A Rev. 1 10.1.2. Seed 00..2f, reseed 30..4f, no additional input.
func TestReseedVector(t *testing.T) {
	var (
		state    drbg
		material [80]byte
		output   [128]byte
	)

	for index := range material {
		material[index] = byte(index)
	}

	state.instantiate(material[:48])
	state.update(material[48:])

	if hex.EncodeToString(state.key[:]) != "c5b3088d17807c3197032b4a463007e002384429e64204a1b348fb585b7ed488" || hex.EncodeToString(state.value[:]) != "baa7745664bb1a72a316d4569eb12aee48e72698c7a41a22150efc9922338834" {
		t.Fatal("wrong reseed state")
	}

	expected := []string{
		"2f5885f1f6888c790867877238ab404a97e24087c72cacb79ed282029ead973c3a4931b59a4c9e5cba03a38037f3bb05c1a58164ad3edfcd6ecf39c3d858167e5c471f1e669608eeb269c74018bfad5ca3082f496a47b93b37db320ced6a542f851405f390ebe192061839fda7839ee1ca3489270adfe562c2ca8296ff95d7b9",
		"749a8271a83c3f06c9215b277d52f374e56090971288507b30695e0f6ea73b13e51ffc5fec993f23466b834f02cc5f736040c4294908db779c5ceac375eeda295529643a9b19d034a1c58c9b737ad7c5ecd4e9f8c2216db6963fe83a6a86749b48efc73a971746cb6cfbd5de70a2bfd0fc0716d07e3d6b604bbc705c13c33c86",
	}

	for index, want := range expected {
		state.generate(output[:])

		if hex.EncodeToString(output[:]) != want {
			t.Fatalf("wrong request %d", index)
		}
	}
}

func TestPhysicalDiagnostics(t *testing.T) {
	sources := []provider.Source{
		{Name: "excluded", Kind: provider.Physical, Exclusion: "unverified hypervisor", Read: func(context.Context, *provider.Batch) error {
			panic("excluded source read")
		}},
		{Name: "failed", Group: "hardware", Kind: provider.Physical, Read: func(context.Context, *provider.Batch) error {
			return errors.New("device offline")
		}},
	}

	generator := Generator{Sources: sources}

	var output bytes.Buffer

	err := generator.Physical(t.Context(), &output, 32)
	if !errors.Is(err, ErrNoPhysical) || !strings.Contains(err.Error(), "unverified hypervisor") || !strings.Contains(err.Error(), "device offline") || output.Len() != 0 {
		t.Fatalf("physical diagnostics: %v (%d bytes)", err, output.Len())
	}
}

func TestPhysicalExhaustionAndRestart(t *testing.T) {
	var (
		reads  int
		output bytes.Buffer
	)

	source := mockHardware(&reads, 10)
	stream := Generator{Sources: []provider.Source{source}, registry: new(provider.Registry)}

	err := stream.Physical(t.Context(), &output, 65)
	if !errors.Is(err, ErrNoPhysical) || output.Len() != 64 || reads != 10 {
		t.Fatalf("exhaustion: %v after %d reads and %d bytes", err, reads, output.Len())
	}

	// Independent requests in one process must see both the replay of
	// startup data and the ensuing quarantine even after the device recovers.
	reads = 0

	for range 2 {
		err = stream.Physical(t.Context(), &output, 1)
		if !errors.Is(err, ErrNoPhysical) || reads != 1 || output.Len() != 64 {
			t.Fatalf("replay: %v, %d reads, %d bytes", err, reads, output.Len())
		}
	}
}

func TestDependencyGroups(t *testing.T) {
	var reads [3]int

	sources := []provider.Source{mockHardware(&reads[0], 10), mockHardware(&reads[1], 10), mockHardware(&reads[2], 10)}
	sources[2].Group = "other"

	stream := Generator{Sources: sources, registry: new(provider.Registry)}

	err := stream.Physical(t.Context(), io.Discard, 33)
	if err != nil || reads != [3]int{10, 8, 10} {
		t.Fatalf("selection: %v, reads %v", err, reads)
	}
}

func TestPhysicalShiftedReplay(t *testing.T) {
	for shift := 1; shift < 16; shift++ {
		pattern := make([]byte, 512+shift)

		for offset := 0; offset < len(pattern); offset += 64 {
			digest := sha512.Sum512([]byte{byte(offset / 64)})
			copy(pattern[offset:], digest[:])
		}

		// Exclude every content-selected landmark.
		for index, value := range pattern {
			if value&63 == 0 {
				pattern[index]++
			}
		}

		position := 0

		read := func(_ context.Context, batch *provider.Batch) error {
			for index := range batch {
				batch[index] = pattern[position%len(pattern)]
				position++
			}

			return nil
		}

		var output bytes.Buffer

		source := provider.Source{Name: fmt.Sprintf("shift-%d", sourceID.Add(1)), Kind: provider.Physical, Read: read}
		stream := Generator{Sources: []provider.Source{source}, registry: new(provider.Registry)}

		err := stream.Physical(t.Context(), &output, 96)
		if !errors.Is(err, ErrNoPhysical) || output.Len() != 32 {
			t.Fatalf("shift %d: emitted %d bytes: %v", shift, output.Len(), err)
		}
	}
}

func TestCanceledAndShortWrites(t *testing.T) {
	var reads int

	stream := Generator{Sources: []provider.Source{mockHardware(&reads, 20)}, registry: new(provider.Registry)}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	generate := []func(context.Context, io.Writer, int64) error{stream.Physical, stream.Secure}

	for _, run := range generate {
		err := run(ctx, io.Discard, 1)
		if !errors.Is(err, context.Canceled) || reads != 0 {
			t.Fatalf("canceled: %v, reads %d", err, reads)
		}
	}

	for _, run := range generate {
		err := run(t.Context(), shortWriter{}, 32)
		if !errors.Is(err, io.ErrShortWrite) {
			t.Fatalf("short write: %v", err)
		}
	}
}

func TestLocalReseed(t *testing.T) {
	var reads int

	stream := Generator{Sources: []provider.Source{mockHardware(&reads, 10)}, registry: new(provider.Registry)}

	err := stream.expand(t.Context(), io.Discard, reseedInterval+1, bytes.NewReader(make([]byte, seedSize*2)))
	if err != nil || reads != 10 {
		t.Fatalf("reseed: %v, reads %d", err, reads)
	}
}

func BenchmarkPhysicalFixture(b *testing.B) {
	var reads int

	stream := Generator{Sources: []provider.Source{mockHardware(&reads, 1<<30)}, registry: new(provider.Registry)}

	b.ReportAllocs()
	b.SetBytes(32)

	for b.Loop() {
		err := stream.Physical(b.Context(), io.Discard, 32)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSecureOS(b *testing.B) {
	var stream Generator

	b.ReportAllocs()
	b.SetBytes(requestSize)

	for b.Loop() {
		err := stream.Secure(b.Context(), io.Discard, requestSize)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func mockHardware(reads *int, limit int) provider.Source {
	read := func(_ context.Context, batch *provider.Batch) error {
		if *reads >= limit {
			return provider.ErrUnavailable
		}

		var input [8]byte

		binary.BigEndian.PutUint64(input[:], uint64(*reads))
		*batch = sha512.Sum512(input[:])
		*reads++

		return nil
	}

	return provider.Source{Name: fmt.Sprintf("fixture-%d", sourceID.Add(1)), Group: "test", Kind: provider.Physical, Read: read}
}

func TestPhysicalRequiresFreshHardware(t *testing.T) {
	var output bytes.Buffer

	stream := Generator{Sources: []provider.Source{{Name: "drbg", Kind: provider.Generated, Read: fixedBatch}}, registry: new(provider.Registry)}

	err := stream.Physical(t.Context(), &output, 1)
	if !errors.Is(err, ErrNoPhysical) || output.Len() != 0 {
		t.Fatalf("generated-only input: %d bytes, %v", output.Len(), err)
	}

	stream.Sources = append(stream.Sources, provider.Source{Name: "test", Kind: provider.Physical, Read: fixedBatch})

	err = stream.Physical(t.Context(), &output, 33)
	if !errors.Is(err, ErrNoPhysical) || output.Len() != 0 {
		t.Fatalf("replayed batch: %d bytes, %v", output.Len(), err)
	}
}

func fixedBatch(_ context.Context, batch *provider.Batch) error {
	for index := range batch {
		batch[index] = byte(index)
	}

	return nil
}
