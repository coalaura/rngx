package generator

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"testing"

	"github.com/coalaura/rngx/internal/provider"
)

func TestAdaptiveMixedDraws(t *testing.T) {
	var (
		reads [3]int
		stats Stats
	)

	small := mockHardware(&reads[0], 96)
	large := mockHardware(&reads[1], 192)

	large.Group = "second"
	large.MinimumInput = 3904

	duplicate := mockHardware(&reads[2], 96)
	stream := Generator{Sources: []provider.Source{small, large, duplicate}, Stats: &stats, registry: new(provider.Registry)}

	stream.Consumed = func(status provider.Status, count int) {
		if status.Assurance() != provider.Qualified || count != status.Source.InputSize() || status.FreshBytes < count {
			t.Fatal("wrong conditioning size or assurance")
		}
	}

	request := stream.Request(true)

	err := request.Generate(t.Context(), io.Discard, 33)
	if err != nil {
		t.Fatal(err)
	}

	err = request.Generate(t.Context(), io.Discard, 1)
	if err != nil || reads != [3]int{96, 192, 32} || stats.ConsumedBytes != 3*(128+3904) || stats.OutputBytes != 34 || stats.OSSeedBytes != 0 {
		t.Fatalf("draws: %+v, %v, %v", stats, reads, err)
	}

	large.MinimumInput = math.MaxInt
	stream.Sources[1] = large

	err = stream.Physical(t.Context(), io.Discard, 1)
	if !errors.Is(err, ErrNoPhysical) || reads != [3]int{96, 192, 32} {
		t.Fatal("unrepresentable requirement was ignored")
	}
}

func TestAdaptiveReplay(t *testing.T) {
	var (
		reads  int
		output bytes.Buffer
		staged []*provider.Batch
	)

	source := mockHardware(&reads, 128)
	source.MinimumInput = 4784
	read := source.Read

	source.Read = func(ctx context.Context, batch *provider.Batch) error {
		if reads == 64 {
			reads = 0
		}

		staged = append(staged, batch)

		return read(ctx, batch)
	}

	stream := Generator{Sources: []provider.Source{source}, registry: new(provider.Registry)}

	err := stream.Physical(t.Context(), &output, 1)
	if !errors.Is(err, ErrNoPhysical) || len(staged) != 65 || output.Len() != 0 {
		t.Fatalf("third window replay: %v", err)
	}

	for _, batch := range staged {
		if *batch != (provider.Batch{}) {
			t.Fatal("retained rejected staging")
		}
	}

	err = stream.Physical(t.Context(), &output, 1)
	if !errors.Is(err, ErrNoPhysical) || len(staged) != 65 {
		t.Fatal("quarantine did not survive request")
	}
}

func BenchmarkAdaptive(b *testing.B) {
	sizes := []int{128, 3904, 7808}

	for _, size := range sizes {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			var reads int

			source := mockHardware(&reads, math.MaxInt)
			source.MinimumInput = size

			stream := Generator{Sources: []provider.Source{source}, registry: new(provider.Registry)}

			b.ReportAllocs()
			b.SetBytes(32)

			for b.Loop() {
				err := stream.Physical(b.Context(), io.Discard, 32)
				if err != nil {
					b.Fatal(err)
				}
			}

			b.ReportMetric(float64(reads)*64/float64(b.N), "hardware-B/op")
		})
	}
}
