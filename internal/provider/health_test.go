package provider

import (
	"context"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
)

var fixtureID atomic.Uint64

func TestHardwareFaults(t *testing.T) {
	cases := []string{"stuck", "biased", "sustained", "lane", "alternating", "repeated", "unaligned", "partial"}

	for _, fault := range cases {
		t.Run(fault, func(t *testing.T) {
			calls := 0

			read := func(_ context.Context, batch *Batch) error {
				calls++
				*batch = sha512.Sum512([]byte{byte(calls)})

				switch fault {
				case "stuck":
					clear(batch[:])
				case "biased":
					for index := range batch {
						batch[index] &= 127
					}
				case "sustained":
					for index := range batch {
						batch[index] &^= 1 << ((index + calls) % 8)
					}
				case "lane":
					for index := 0; index < len(batch); index += 8 {
						batch[index] &= 127
					}
				case "alternating":
					*batch = sha512.Sum512([]byte{byte(calls % 2)})
				case "repeated":
					*batch = sha512.Sum512(nil)
				case "unaligned":
					pattern := sha512.Sum512(nil)

					for index := range batch {
						batch[index] = pattern[(calls*64+index)%61]
					}
				case "partial":
					clear(batch[32:])
				}

				return nil
			}

			name := fmt.Sprintf("fault-%d", fixtureID.Add(1))
			sources := []Source{{Name: name, Kind: Physical, Read: read}}

			for range 2 {
				result := Collect(t.Context(), sources)[0]
				if !errors.Is(result.Err, ErrQuarantined) || result.Data != nil {
					t.Fatalf("fault passed: %v", result.Err)
				}
			}
		})
	}
}

func TestUnavailableRecovers(t *testing.T) {
	var calls byte

	read := func(_ context.Context, batch *Batch) error {
		calls++
		if calls == 1 {
			return ErrUnavailable
		}

		*batch = sha512.Sum512([]byte{calls})

		return nil
	}

	sources := []Source{{Name: fmt.Sprintf("recover-%d", fixtureID.Add(1)), Kind: Physical, Read: read}}

	result := Collect(t.Context(), sources)[0]
	if !errors.Is(result.Err, ErrUnavailable) || result.Data != nil {
		t.Fatal(result.Err)
	}

	sizes := []int{512, 128}

	for _, size := range sizes {
		result = Collect(t.Context(), sources)[0]
		if result.Err != nil || len(result.Data) != size {
			t.Fatalf("recovery: %d bytes, %v", len(result.Data), result.Err)
		}
	}
}

func TestStalledRead(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	release := make(chan struct{})
	defer close(release)

	read := func(context.Context, *Batch) error {
		cancel()
		<-release

		return ErrUnavailable
	}

	sources := []Source{{Name: fmt.Sprintf("stalled-%d", fixtureID.Add(1)), Kind: Physical, Read: read}}

	result := Collect(ctx, sources)[0]
	if !errors.Is(result.Err, context.Canceled) {
		t.Fatal(result.Err)
	}

	for range 50 {
		result = Collect(t.Context(), sources)[0]
		if !errors.Is(result.Err, ErrUnavailable) {
			t.Fatalf("reentered stalled source: %v", result.Err)
		}
	}
}

func TestTimingHealth(t *testing.T) {
	cases := []string{"frozen", "backwards", "periodic", "linear", "biased", "active"}

	for _, pattern := range cases {
		var (
			stamp  uint64
			index  uint64
			result Result
		)

		read := func() uint64 {
			return stamp
		}

		work := func() {
			index++

			switch pattern {
			case "backwards":
				stamp--
			case "periodic":
				stamp += 1 + index%2
			case "linear":
				stamp += index
			case "biased":
				stamp++

				if index%32 == 0 {
					stamp += index
				}
			case "active":
				stamp += 1 + index*index%701
			}
		}

		err := measure(t.Context(), &result, read, jitterSamples, work)

		if pattern == "active" {
			if err != nil || result.Samples != jitterSamples || binary.LittleEndian.Uint64(result.Data[8:]) != 5 {
				t.Fatalf("active: %d samples, %v", result.Samples, err)
			}
		} else if !errors.Is(err, errTimer) {
			t.Errorf("%s: %v", pattern, err)
		}
	}
}

func TestPointerCycle(t *testing.T) {
	links, err := cycle(t.Context(), 64<<10, 64)
	if err != nil {
		t.Fatal(err)
	}

	var cursor uint32

	seen := make([]bool, len(links))

	for range 1024 {
		if cursor%16 != 0 || seen[cursor] {
			t.Fatal("short cycle or unaligned link")
		}

		seen[cursor] = true
		cursor = links[cursor]
	}

	if cursor != 0 {
		t.Fatal("cycle did not close")
	}
}

func BenchmarkRawTiming(b *testing.B) {
	for _, source := range appendTiming(nil) {
		b.Run(source.Name, func(b *testing.B) {
			b.ReportAllocs()

			var (
				rejected int
				samples  int
				changed  int
			)

			for b.Loop() {
				var result Result

				err := source.observe(b.Context(), &result)
				if err != nil {
					rejected++
				}

				samples += result.Samples

				if source.Group == "cpu-timing" {
					for offset := 8; offset < len(result.Data); offset += 8 {
						if binary.LittleEndian.Uint64(result.Data[offset:]) != binary.LittleEndian.Uint64(result.Data[offset-8:]) {
							changed++
						}
					}
				}

				clear(result.Data)
			}

			b.ReportMetric(float64(samples)/b.Elapsed().Seconds(), "samples/s")
			b.ReportMetric(100*float64(rejected)/float64(b.N), "reject-%")

			if source.Group == "cpu-timing" && samples > b.N {
				b.ReportMetric(100*float64(changed)/float64(samples-b.N), "changed-%")
			}
		})
	}
}
