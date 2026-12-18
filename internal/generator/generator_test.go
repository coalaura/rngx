package generator

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"testing"

	"github.com/coalaura/rngx/internal/provider"
)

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

	prefix := hex.EncodeToString(output[:32])
	if prefix != "e528e9abf2dece54d47c7e75e5fe302149f817ea9fb4bee6f4199697d04d5b89" {
		t.Fatalf("wrong second request prefix: %s", prefix)
	}
}

func TestOSRandomnessRequired(t *testing.T) {
	var output bytes.Buffer

	err := expand(t.Context(), &output, 1, nil, bytes.NewReader(nil))
	if !errors.Is(err, io.EOF) || output.Len() != 0 {
		t.Fatalf("failed initialization: %d bytes, %v", output.Len(), err)
	}

	random := bytes.NewReader(make([]byte, seedSize))

	err = expand(t.Context(), &output, reseedInterval+1, nil, random)
	if !errors.Is(err, io.EOF) || output.Len() != reseedInterval {
		t.Fatalf("failed reseed: %d bytes, %v", output.Len(), err)
	}
}

func TestPhysicalRequiresFreshHardware(t *testing.T) {
	var output bytes.Buffer

	stream := Generator{Sources: []provider.Source{{Name: "drbg", Kind: provider.Generated, Read: fixedBatch}}}

	err := stream.Physical(t.Context(), &output, 1)
	if !errors.Is(err, ErrNoPhysical) || output.Len() != 0 {
		t.Fatalf("generated-only input: %d bytes, %v", output.Len(), err)
	}

	stream.Sources = append(stream.Sources, provider.Source{Name: "test", Kind: provider.Physical, Read: fixedBatch})

	err = stream.Physical(t.Context(), &output, 33)
	if !errors.Is(err, ErrNoPhysical) || output.Len() != 32 {
		t.Fatalf("replayed batch: %d bytes, %v", output.Len(), err)
	}
}

func fixedBatch(_ context.Context, batch *provider.Batch) error {
	for index := range batch {
		batch[index] = byte(index)
	}

	return nil
}
