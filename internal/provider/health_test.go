package provider

import (
	"context"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sync/atomic"
	"testing"
	"time"
)

var fixtureID atomic.Uint64

func TestHealthBudget(t *testing.T) {
	// Union bound, including the 384 extra bytes at startup. Count every
	// possible start even for overlapping runs. Lane tests see 64 trials.
	volume := float64(1<<42 + 384)
	batches := volume / 64
	windows := volume / 512

	bound := volume * math.Pow(1.0/256, byteRun-1)
	bound += windows * binomialTail(511, 1.0/256, byteMatches-1)
	bound += batches * 256 * binomialTail(64, 1.0/256, batchFrequency)
	bound += batches * 2 * binomialTail(512, 0.5, 257+batchDeviation)
	bound += windows * 2 * binomialTail(4096, 0.5, 2049+windowDeviation)
	bound += windows / 4 * 2 * binomialTail(16384, 0.5, 8193+longDeviation)
	bound += (batches*(2*16+28) + windows*2*64) / (1 << 64)

	// Allow for 16-byte matches and hash collisions, including all
	// unaligned comparisons. Landmark selection fixes six bits.
	bound += volume * (2*replayBlocks + 512) * 2 / math.Exp2(122)

	durations := float64(1 << 30)
	timing := durations * math.Pow(0.875, timerRun-1)
	timing += durations / 512 * binomialTail(511, 0.875, timerMatches-1)

	t.Logf("hardware union bound %.3g, timing run + proportion %.3g", bound, timing)

	if !(bound < 1e-6 && timing < 1e-6) {
		t.Fatal("cumulative false positive budget exceeded")
	}
}

func binomialTail(trials int, probability float64, cutoff int) float64 {
	var total float64

	factorial, _ := math.Lgamma(float64(trials + 1))

	for count := cutoff; count <= trials; count++ {
		left, _ := math.Lgamma(float64(count + 1))
		right, _ := math.Lgamma(float64(trials - count + 1))
		weight := float64(count)*math.Log(probability) + float64(trials-count)*math.Log1p(-probability)
		total += math.Exp(factorial - left - right + weight)
	}

	return total
}

func TestRunAcrossBatches(t *testing.T) {
	var state history

	first := Batch(sha512.Sum512(nil))
	second := Batch(sha512.Sum512([]byte{1}))

	clear(first[59:])
	clear(second[:5])

	err := state.check(&first)
	if err != nil {
		t.Fatalf("five bytes rejected: %v", err)
	}

	err = state.check(&second)
	if err == nil {
		t.Fatal("missed ten-byte run")
	}
}

func TestLongReplay(t *testing.T) {
	periods := []int{8192, 8191, replayBlocks * 16}

	for _, period := range periods {
		pattern := make([]byte, period)

		for offset := 0; offset < period; offset += 64 {
			digest := sha512.Sum512(binary.LittleEndian.AppendUint64(nil, uint64(offset)))
			copy(pattern[offset:], digest[:])
		}

		position := 0

		read := func(_ context.Context, batch *Batch) error {
			for index := range batch {
				batch[index] = pattern[position%period]
				position++
			}

			return nil
		}

		sources := []Source{{Name: fmt.Sprintf("long-%d", fixtureID.Add(1)), Kind: Physical, Read: read}}

		for position <= period+1024 {
			result := Collect(t.Context(), sources)[0]
			if result.Err == nil {
				continue
			}

			if position <= period || !errors.Is(result.Err, ErrQuarantined) || result.Data != nil {
				t.Fatalf("period %d, position %d: %v", period, position, result.Err)
			}

			break
		}

		if position > period+1024 {
			t.Fatalf("missed period %d", period)
		}
	}
}

func TestReplayWindowWrap(t *testing.T) {
	var window replayWindow

	for index := range replayBlocks * 10 {
		data := binary.LittleEndian.AppendUint64(nil, uint64(index))
		if !window.remember(data, replayBlocks) || window.next >= replayBlocks || len(window.seen) > replayBlocks {
			t.Fatalf("window invariant at %d", index)
		}
	}

	oldest := binary.LittleEndian.AppendUint64(nil, 9*replayBlocks)
	if window.remember(oldest, replayBlocks) || !window.remember(make([]byte, 8), replayBlocks) {
		t.Fatal("incorrect eviction")
	}
}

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

func TestPollLimits(t *testing.T) {
	var (
		active atomic.Int32
		peak   atomic.Int32
		calls  atomic.Int32
	)

	observe := func(context.Context, *Result) error {
		current := active.Add(1)
		defer active.Add(-1)

		for old := peak.Load(); old < current && !peak.CompareAndSwap(old, current); old = peak.Load() {
		}

		calls.Add(1)

		return ErrInactive
	}

	sources := make([]Source, maxWorkers+1)

	for index := range sources {
		name := fmt.Sprintf("poll-%d", index)
		sources[index] = Source{Name: name, Kind: Observation, observe: observe, nextPoll: time.Now}
	}

	results := Collect(t.Context(), sources)

	for index := range results {
		if !errors.Is(results[index].Err, ErrInactive) {
			t.Fatal(results[index].Err)
		}
	}

	if int(calls.Load()) != maxPolls*len(sources) || peak.Load() > sensorWorkers {
		t.Fatalf("%d calls, peak %d", calls.Load(), peak.Load())
	}
}

func TestObservationRecovery(t *testing.T) {
	var state history

	sequence := []error{ErrInactive, ErrUnavailable, nil, errTimer, nil}

	for index, failure := range sequence {
		observe := func(_ context.Context, result *Result) error {
			result.sample(int64(index))

			return failure
		}

		result := Result{Source: Source{Kind: Observation, observe: observe}}
		err := state.collect(t.Context(), &result)

		if index >= 3 {
			if !errors.Is(err, ErrQuarantined) || !errors.Is(err, errTimer) {
				t.Fatal("lost quarantine", err)
			}
		} else if !errors.Is(err, failure) {
			t.Fatal("transient fault did not recover", err)
		}
	}
}

func TestCounterResolution(t *testing.T) {
	var (
		ticks  uint64
		calls  int
		result Result
	)

	read := func() uint64 {
		ticks++

		return ticks / 16
	}

	work := func() {
		calls++
		ticks += uint64(calls*calls%701 + 1)
	}

	err := measureAdaptive(t.Context(), &result, read, memorySamples, work)
	if err != nil || calls != 1+8*memorySamples || result.Samples != memorySamples {
		t.Fatalf("coarse timer: %d work calls, %v", calls, err)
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
