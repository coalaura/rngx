package generator

import (
	"crypto/rand"
	"io"
	"testing"
	"time"

	"github.com/coalaura/rngx/internal/provider"
)

func BenchmarkCollection(b *testing.B) {
	b.Run("cold", func(b *testing.B) {
		benchmarkCollection(b, true)
	})

	b.Run("steady", func(b *testing.B) {
		benchmarkCollection(b, false)
	})
}

func BenchmarkSecureFixture(b *testing.B) {
	var reads int

	stream := Generator{Sources: []provider.Source{mockHardware(&reads, 1<<30)}, registry: new(provider.Registry)}
	size := int64(2 * reseedInterval)

	b.ReportAllocs()
	b.SetBytes(size)

	start := processCPU(b)

	for b.Loop() {
		err := stream.Secure(b.Context(), io.Discard, size)
		if err != nil {
			b.Fatal(err)
		}
	}

	reportCPU(b, start)

	if reads != b.N*2*provider.WindowBytes/64 {
		b.Fatal("incomplete local collection")
	}
}

func BenchmarkReseed(b *testing.B) {
	var (
		state drbg
		reads int
	)

	stream := Generator{Sources: []provider.Source{mockHardware(&reads, 1<<30)}, registry: new(provider.Registry)}

	err := stream.seed(b.Context(), &state, rand.Reader, true)
	if err != nil {
		b.Fatal(err)
	}

	defer clear(state.key[:])
	defer clear(state.value[:])

	b.ReportAllocs()

	start := processCPU(b)

	for b.Loop() {
		err = stream.seed(b.Context(), &state, rand.Reader, false)
		if err != nil {
			b.Fatal(err)
		}
	}

	reportCPU(b, start)

	if reads != (b.N+1)*provider.WindowBytes/64 {
		b.Fatal("incomplete reseed")
	}
}

func benchmarkCollection(b *testing.B, cold bool) {
	var reads int

	sources := []provider.Source{mockHardware(&reads, 1<<30)}
	registry := new(provider.Registry)

	b.ReportAllocs()
	b.SetBytes(provider.WindowBytes)

	start := processCPU(b)

	for b.Loop() {
		if cold {
			registry = new(provider.Registry)
		}

		results := registry.Collect(b.Context(), sources)
		provider.Clear(results)

		if results[0].Err != nil || results[0].FreshBytes != provider.WindowBytes {
			b.Fatal("incomplete hardware window", results[0].Err)
		}
	}

	reportCPU(b, start)
}

// Process user + kernel time includes collector workers and runtime overhead.
func reportCPU(b *testing.B, start time.Duration) {
	elapsed := processCPU(b) - start
	if elapsed > 0 {
		b.ReportMetric(float64(elapsed)/float64(b.N), "cpu-ns/op")
	}
}
