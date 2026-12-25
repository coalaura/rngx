package generator

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/coalaura/rngx/internal/provider"
)

// Calculated separately with Python hashlib and hmac.digest. Frame each
// field with struct.pack(">Q", len(field)), starting with rngx/v2 and the
// domain. Append the SHA3-256 digest to OS octets 0..47, then 48..95.
// SP 800-90A HMAC_DRBG generates sixteen 65536-byte requests, then 33
// bytes after reseeding. The hashes cover every byte of each prefix.
type pipelineVector struct {
	local                                  bool
	initial, reseed                        string
	first, requestBoundary, reseedBoundary string
	hashes                                 [3]string
}

var (
	osVector = pipelineVector{
		initial:         "6a981b3c66cb8e5326060b00862c5e2ed982f102fbb039088dab6e0ec3f72004",
		reseed:          "627d12db1f5998d641e64c2bad8c1dc9b6d800d4683001606287e01974fd4c26",
		first:           "4f0028f76b3b0518b14febba560a0b638b57f293ac421ed4b53b9ac4d11f6121",
		requestBoundary: "12f1faaf7f388c16e3daa6d100ad4688ebd291dc3f919be00c51f1c6a11fe725",
		reseedBoundary:  "2a078aeea51297b2bec7bdd8e7da6f7b398bafd1b3741f8aeeca935cbe96abcc",
		hashes: [3]string{
			"cab925d589734e5669d3056fb5564466316f89fb27b6c38fc409fe121eb54436",
			"5b4e5c66e39c752d160963ceee2518123af445f4800dfb6b6f090d8ff0750750",
			"59fa6db4da432466387e8f287db9b4989f9c325ea885a4db620d7ace203c23f1",
		},
	}
	localVector = pipelineVector{
		local:           true,
		initial:         "c21a57b2cd95fbf93fe748e9a552513ccd5764b48702c486fb805231b1fd8c1d",
		reseed:          "e3fc53d10bfc032954528933258e7ac41874f80dc0f8f50c12743cc8f521fbcb",
		first:           "1ac46b6e0f04c72c915b219aa80f2eaa497c2687e10e5ce5770c5bec9130fe5d",
		requestBoundary: "9776203787818e1681b66a7f5879ab1f976e719a4973cfdc6b15d95d5ef1c168",
		reseedBoundary:  "35a7fb21174219c461be0e40ff6ab47ddcb61d9c6baf421044e3800c815364d7",
		hashes: [3]string{
			"4dc0df2f74a9580150adf16e72b6cc938a3f42bc008ff2aca28f984fd27cddd5",
			"d4334aee36006912912597ec1376b414cc7960be79df7461ced46eaf2e1bc36a",
			"a1ef791201dea444eb7b6ba8e7fc4d6e6d3e49a6cc5ac70edfc2fab38039aa8f",
		},
	}
)

func TestSecurePipeline(t *testing.T) {
	t.Run("absent", func(t *testing.T) {
		checkPipeline(t, &osVector, false)
	})

	t.Run("rejected", func(t *testing.T) {
		checkPipeline(t, &osVector, true)
	})

	t.Run("multiple", func(t *testing.T) {
		checkPipeline(t, &localVector, true)
	})
}

func checkPipeline(t *testing.T, vector *pipelineVector, reject bool) {
	var entropy [96]byte

	for index := range entropy {
		entropy[index] = byte(index)
	}

	lengths := [...]int64{65536, 1048576, 1048609}

	for index, length := range lengths {
		var output bytes.Buffer

		input := bytes.NewReader(entropy[:])
		stream := Generator{Stats: new(Stats), registry: new(provider.Registry)}
		seeds := 1

		if length > 1048576 {
			seeds++
		}

		rejections := 0

		stuck := provider.Source{Name: "stuck", Kind: provider.Generated, Read: stuckBatch}

		if reject {
			stream.Report = func(status provider.Status) {
				if status.Source.Name == "stuck" && errors.Is(status.Err, provider.ErrQuarantined) {
					rejections++
				}
			}
		}

		var consumed uint64

		if vector.local {
			stream.Sources = []provider.Source{
				{Name: "zeta", Group: "one", Kind: provider.Physical, Read: vectorReader(0)},
				stuck,
				{Name: "alpha", Group: "two", Kind: provider.Generated, Read: vectorReader(1000)},
			}

			consumed = uint64(seeds * 4096)
		} else if reject {
			stream.Sources = []provider.Source{stuck}
		}

		expected := Stats{ConsumedBytes: consumed, OSSeedBytes: uint64(48 * seeds), OutputBytes: uint64(length)}

		err := stream.expand(t.Context(), &output, length, input)
		if err != nil || int64(output.Len()) != length || input.Len() != 96-48*seeds || *stream.Stats != expected || reject && rejections != seeds {
			t.Fatalf("length %d: %v, stats %+v, OS bytes left %d, rejections %d", length, err, stream.Stats, input.Len(), rejections)
		}

		data := output.Bytes()
		digest := sha256.Sum256(data)

		checkHex(t, digest[:], vector.hashes[index])
		checkHex(t, data[:32], vector.first)

		if seeds == 2 {
			checkHex(t, data[65520:65552], vector.requestBoundary)
			checkHex(t, data[1048560:1048592], vector.reseedBoundary)
		}
	}
}

func TestSeedFraming(t *testing.T) {
	domains := [...]string{"instantiate", "reseed"}
	vectors := []*pipelineVector{&osVector, &localVector}

	for _, vector := range vectors {
		answers := [...]string{vector.initial, vector.reseed}

		for index, domain := range domains {
			var results []provider.Result

			if vector.local {
				results = []provider.Result{
					vectorRecord("zeta", "one", provider.Physical, uint64(index*32)),
					vectorRecord("alpha", "two", provider.Generated, uint64(index*32+1000)),
				}
			}

			var digest [32]byte

			Generator{}.condition(digest[:], domain, results, 0)

			checkHex(t, digest[:], answers[index])
		}
	}
}

func vectorRecord(name, group string, kind provider.Kind, counter uint64) provider.Result {
	source := provider.Source{Name: name, Group: group, Kind: kind}
	status := provider.Status{Source: source, Method: "hardware bytes"}
	data := make([]byte, 0, 2048)

	for offset := range 32 {
		batch := vectorBatch(counter + uint64(offset))
		data = append(data, batch[:]...)
	}

	return provider.Result{Status: status, Data: data}
}

func vectorReader(counter uint64) func(context.Context, *provider.Batch) error {
	return func(_ context.Context, batch *provider.Batch) error {
		*batch = vectorBatch(counter)
		counter++

		return nil
	}
}

func vectorBatch(counter uint64) provider.Batch {
	var input [8]byte

	binary.BigEndian.PutUint64(input[:], counter)

	return sha512.Sum512(input[:])
}

func stuckBatch(_ context.Context, batch *provider.Batch) error {
	clear(batch[:])

	return nil
}

func checkHex(t *testing.T, actual []byte, expected string) {
	t.Helper()

	if hex.EncodeToString(actual) != expected {
		t.Fatalf("got %x, want %s", actual, expected)
	}
}
