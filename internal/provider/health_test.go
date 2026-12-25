package provider

import (
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

const tibibyte = 1 << 40

type physicalWorkload struct {
	request int64
	raw     int64
	budget  float64
}

// Count every possible start even for overlapping runs. Lane tests see 64 trials.
func hardwareUnionBound(staged int64) float64 {
	volume := float64(staged)
	batches := volume / float64(len(Batch{}))
	windows := volume / proportionBytes

	bound := volume * math.Pow(1.0/256, byteRun-1)
	bound += windows * binomialTail(511, 1.0/256, byteMatches-1)
	bound += batches * 256 * binomialTail(64, 1.0/256, batchFrequency)
	bound += batches * 2 * binomialTail(512, 0.5, 257+batchDeviation)
	bound += windows * 2 * binomialTail(4096, 0.5, 2049+windowDeviation)
	bound += volume / WindowBytes * 2 * binomialTail(16384, 0.5, 8193+longDeviation)
	bound += (batches*(2*16+28) + windows*2*64) / (1 << 64)

	// Allow for 16-byte matches and hash collisions, including all
	// unaligned comparisons. Landmark selection fixes six bits.
	bound += volume * (2*replayBlocks + 512) * 2 / math.Exp2(122)

	return bound
}

func TestHealthBudget(t *testing.T) {
	bound := hardwareUnionBound(4 * tibibyte)
	t.Logf("4 TiB raw hardware input per source: union bound %.3g", bound)

	if !(bound < 1e-6) {
		t.Fatal("raw input false positive budget exceeded")
	}

	// Charge the full last window of each successful physical request,
	// including unused digest slices. No sharing between requests.
	workloads := []physicalWorkload{
		{tibibyte, 4 * tibibyte, 1e-6},
		{1, 2048 * tibibyte, 2e-4},
		{32, 64 * tibibyte, 6e-6},
		{512, 4 * tibibyte, 1e-6},
		{4096, 4 * tibibyte, 1e-6},
	}

	for _, workload := range workloads {
		requests := tibibyte / workload.request
		perWindow := int64(WindowBytes / InputBytes * 32)
		windows := (workload.request + perWindow - 1) / perWindow
		staged := requests * windows * WindowBytes
		bound := hardwareUnionBound(staged)

		t.Logf("1 TiB physical output, %d requests of %d B: %d TiB raw per source, union bound %.3g", requests, workload.request, staged/tibibyte, bound)

		if staged != workload.raw || !(bound > 0 && bound < workload.budget) {
			t.Fatalf("unexpected staging or output budget for %d B requests", workload.request)
		}
	}

	// Per source per TiB at the normal reseed cadence, including startup.
	// IID diagnostic references, not claims about the underlying clocks.
	// The activity floor, read failures and replay policy are separate.
	models := map[int]float64{threadSamples: 0.125, cachedSamples: 0.5, schedulerSamples: 0.75, memorySamples: 0.875, jitterSamples: 0.875}

	for count, probability := range models {
		series := float64(1<<20 + 1)
		durations := series * float64(count)

		run, mode := timingLimits(count)
		width := min(count, 512)

		if run > width || mode > width || mode <= width/2 {
			t.Fatal("invalid timing cutoffs", count, run, mode)
		}

		// A modal fault implicates at least mode anchors; bound the
		// expected number of implicated positions, then divide by mode.
		timing := durations * math.Pow(probability, float64(run-1))
		timing += durations / float64(mode) * binomialTail(width-1, probability, mode-1)
		timing += math.Ceil(durations/512) * binomialTail(511, probability, timerMatches-1)

		// Two values determine a line; lag values determine a period.
		timing += series * math.Pow(probability, float64(count-2))

		for lag := 1; lag <= count/2; lag++ {
			timing += series * math.Pow(probability, float64(count-lag))
		}

		t.Logf("n=%d pmax=%g timing union bound %.3g", count, probability, timing)

		if !(timing < 1e-6) {
			t.Fatal("cumulative timing budget exceeded")
		}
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
	periods := []int{503, 513, 641, 1003, 4097, 8192, 8191, replayBlocks*16 - 1, replayBlocks * 16}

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

		var registry Registry

		sources := []Source{{Name: "long", Kind: Physical, Read: read}}

		// A mixed collection can end with fewer than 16 repeated bytes.
		// The next, entirely repeated collection must never pass.
		for position < period+256 {
			start := position

			result := registry.Collect(t.Context(), sources)[0]
			if result.Err == nil {
				if start >= period {
					t.Fatalf("fully replayed collection at %d, period %d", start, period)
				}

				continue
			}

			if position <= period || !errors.Is(result.Err, ErrQuarantined) || result.Data != nil {
				t.Fatalf("period %d, position %d: %v", period, position, result.Err)
			}

			break
		}

		if position > period+255 {
			t.Fatalf("missed period %d", period)
		}
	}
}

func TestReplayAlignments(t *testing.T) {
	var state history

	for index := range 3*replayBlocks + 7 {
		block := sha512.Sum512(binary.LittleEndian.AppendUint64(nil, uint64(index)))
		state.recent.rememberBlock(block[:16])
	}

	oldest := sha512.Sum512(binary.LittleEndian.AppendUint64(nil, 2*replayBlocks+7))

	for shift := range 16 {
		var data [128]byte

		first := sha512.Sum512([]byte{1})
		second := sha512.Sum512([]byte{2})

		copy(data[:], first[:])
		copy(data[64:], second[:])
		copy(data[64+shift:], oldest[:16])

		if !state.recent.matches(data[:]) {
			t.Fatalf("missed oldest match at shift %d", shift)
		}
	}

	// The only match straddles the two incoming batches.
	position := 0
	data := make([]byte, 128)

	for offset := 0; offset < len(data); offset += 64 {
		batch := sha512.Sum512([]byte{byte(offset)})
		copy(data[offset:], batch[:])
	}

	copy(data[57:], oldest[:16])

	read := func(_ context.Context, batch *Batch) error {
		position += copy(batch[:], data[position:])

		return nil
	}

	result := Result{Source: Source{Kind: Physical, Read: read}}

	err := state.collect(t.Context(), &result)
	if !errors.Is(err, ErrQuarantined) || position != 128 {
		t.Fatalf("lost match across batch boundary: %v after %d bytes", err, position)
	}
}

func TestBatchIndex(t *testing.T) {
	var original [WindowBytes]byte

	for offset := 0; offset < len(original); offset += 64 {
		batch := sha512.Sum512([]byte{byte(offset / 64)})
		copy(original[offset:], batch[:])
	}

	// Force all aligned starts into the same chain, including the oldest.
	for offset := 0; offset < len(original); offset += 16 {
		clear(original[offset : offset+2])
	}

	for shift := -1; shift < 16; shift++ {
		data := original

		if shift >= 0 {
			copy(data[WindowBytes-16-shift:], data[:16])
		}

		var seen batchIndex

		for end := 64; end <= len(data); end += 64 {
			start := max(0, end-64-15)
			want := false

			for prior := 0; prior+16 < end; prior += 16 {
				if bytes.Contains(data[max(start, prior+1):end], data[prior:prior+16]) {
					want = true

					break
				}
			}

			got := seen.repeated(data[:end], start)
			if got != want || got != (end == len(data) && shift >= 0) {
				t.Fatal(shift, end, got, want)
			}
		}
	}
}

func BenchmarkReplay(b *testing.B) {
	var window replayWindow

	for index := range replayBlocks {
		block := sha512.Sum512(binary.LittleEndian.AppendUint64(nil, uint64(index)))
		window.rememberBlock(block[:16])
	}

	var data [128]byte

	for offset := 0; offset < len(data); offset += 64 {
		batch := sha512.Sum512([]byte{byte(offset)})
		copy(data[offset:], batch[:])
	}

	b.ReportAllocs()
	b.SetBytes(128)

	for b.Loop() {
		if window.matches(data[:]) {
			b.Fatal("unexpected replay")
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

			var registry Registry

			sources := []Source{{Name: fault, Kind: Physical, Read: read}}

			for range 2 {
				result := registry.Collect(t.Context(), sources)[0]
				if !errors.Is(result.Err, ErrQuarantined) || result.Data != nil {
					t.Fatalf("fault passed: %v", result.Err)
				}
			}
		})
	}
}

func TestInterruptedWindowRecovery(t *testing.T) {
	var (
		registry Registry
		calls    byte
		staged   []*Batch
	)

	read := func(_ context.Context, batch *Batch) error {
		calls++
		*batch = sha512.Sum512([]byte{calls})
		staged = append(staged, batch)

		if calls == 14 {
			return ErrUnavailable
		}

		return nil
	}

	sources := []Source{{Name: "interrupted", Kind: Physical, Read: read}}
	failed := registry.Collect(t.Context(), sources)[0]

	if failed.Assurance() != Rejected || failed.Data != nil || calls != 14 {
		t.Fatalf("interrupted read: %v", failed.Err)
	}

	for _, batch := range staged {
		if *batch != (Batch{}) {
			t.Fatal("retained partial input")
		}
	}

	results := registry.Collect(t.Context(), sources)
	defer Clear(results)

	result := results[0]
	if result.Err != nil || calls != 65 || result.FreshBytes != WindowBytes || result.Samples != 51*64 {
		t.Fatalf("realignment: %v after %d calls", result.Err, calls)
	}

	for index := range 32 {
		if Batch(result.Data[index*64:]) != sha512.Sum512([]byte{byte(index + 34)}) {
			t.Fatal("included discarded tail or skipped fresh data")
		}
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

	var registry Registry

	sources := []Source{{Name: "recover", Kind: Physical, Read: read}}

	result := registry.Collect(t.Context(), sources)[0]
	if !errors.Is(result.Err, ErrUnavailable) || result.Data != nil {
		t.Fatal(result.Err)
	}

	sizes := []int{WindowBytes, WindowBytes}

	for _, size := range sizes {
		result = registry.Collect(t.Context(), sources)[0]
		if result.Err != nil || len(result.Data) != size {
			t.Fatalf("recovery: %d bytes, %v", len(result.Data), result.Err)
		}
	}
}

func TestStalledRead(t *testing.T) {
	// Join the cancelled worker before the next test measures shared capacity.
	synctest.Test(t, stalledRead)
}

func stalledRead(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	release := make(chan struct{})
	defer close(release)

	read := func(context.Context, *Batch) error {
		cancel()
		<-release

		return ErrUnavailable
	}

	var registry Registry

	sources := []Source{{Name: "stalled", Kind: Physical, Read: read}}

	result := registry.Collect(ctx, sources)[0]
	if !errors.Is(result.Err, context.Canceled) {
		t.Fatal(result.Err)
	}

	for range 50 {
		result = registry.Collect(t.Context(), sources)[0]
		if !errors.Is(result.Err, ErrUnavailable) {
			t.Fatalf("reentered stalled source: %v", result.Err)
		}
	}
}

func TestFullRegistryKeepsQuarantine(t *testing.T) {
	var registry Registry

	stuck := func(context.Context, *Batch) error {
		return nil
	}

	sources := []Source{{Name: "failed", Kind: Physical, Read: stuck}}

	result := registry.Collect(t.Context(), sources)[0]
	if !errors.Is(result.Err, ErrQuarantined) {
		t.Fatal(result.Err)
	}

	for index := range 255 {
		registry.Collect(t.Context(), []Source{{Name: fmt.Sprint(index)}})
	}

	sources[0].Name = "overflow"

	result = registry.Collect(t.Context(), sources)[0]
	if !errors.Is(result.Err, ErrUnavailable) {
		t.Fatal(result.Err)
	}

	sources[0].Name = "failed"
	sources[0].Read = nil

	result = registry.Collect(t.Context(), sources)[0]
	if !errors.Is(result.Err, ErrQuarantined) {
		t.Fatal("quarantine evicted")
	}
}

func TestSharedWorkerAdmission(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var registry Registry

		busy := make([]Source, maxWorkers)
		release := make(chan struct{})

		for index := range busy {
			busy[index] = Source{
				Name: fmt.Sprintf("busy%d", index),
				Kind: Observation,
				observe: func(context.Context, *Result) error {
					<-release

					return ErrInactive
				},
			}
		}

		go registry.Collect(t.Context(), busy)

		synctest.Wait()

		probe := &activity{name: "activity", read: func() (counters, error) {
			return counters{1}, nil
		}}

		sources := []Source{probe.source()}
		denied := registry.Collect(t.Context(), sources)[0]

		time.AfterFunc(time.Millisecond, func() {
			close(release)
		})

		admitted := registry.Collect(t.Context(), sources)[0]

		if denied.attempted || !errors.Is(denied.Err, errBusy) || !admitted.attempted || !errors.Is(admitted.Err, errBaseline) {
			t.Fatal(denied.Err, admitted.Err)
		}
	})
}

func TestAdaptiveRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var (
			registry Registry
			calls    int
			tap      capture
		)

		observe := func(_ context.Context, result *Result) error {
			calls++

			if calls <= 3 {
				return errVariation
			}

			if calls == 4 {
				result.sample(123)

				return nil
			}

			return errors.ErrUnsupported
		}

		sources := []Source{{Name: "probe", Kind: Observation, observe: observe}}

		for range 4 {
			result := registry.Collect(t.Context(), sources)[0]
			tap.record(&result)
		}

		var trial rawSeries

		tap.statistics(&trial)

		report := acquisitionOf(&trial, 1, 1)
		if calls != 3 || report.Scheduled != 4 || report.Deferred != 1 || report.Attempts != 3 || report.Accepted != 0 || report.Status != "insufficient variation" {
			t.Fatal(calls, report)
		}

		time.Sleep(time.Second)

		recovered := registry.Collect(t.Context(), sources)[0]
		unsupported := registry.Collect(t.Context(), sources)[0]

		time.Sleep(time.Minute)

		skipped := registry.Collect(t.Context(), sources)[0]

		if calls != 5 || recovered.Err != nil || !unsupported.attempted || skipped.attempted || Rejection(skipped.Err) != "unsupported" {
			t.Fatal(calls, recovered.Err, unsupported.Err, skipped.Err)
		}
	})
}

func TestPollFairness(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var (
			registry Registry
			blocked  atomic.Int32
		)

		release := make(chan struct{})
		defer close(release)

		slow := func(context.Context, *Result) error {
			blocked.Add(1)
			<-release

			return ErrInactive
		}

		sources := make([]Source, sensorWorkers*2)
		order := make([]string, 0, sensorWorkers*maxPolls)

		for index := range sensorWorkers {
			name := fmt.Sprintf("channel%d", index)
			sources[index] = Source{Name: "slow" + name, Group: "slow", Kind: Observation, observe: slow, nextPoll: time.Now}

			fast := func(context.Context, *Result) error {
				order = append(order, name)

				return ErrInactive
			}

			sources[index+sensorWorkers] = Source{Name: name, Group: "fast", Kind: Observation, observe: fast, nextPoll: time.Now}
		}

		registry.Collect(t.Context(), sources)
		registry.Collect(t.Context(), sources[1:sensorWorkers])

		if blocked.Load() != 1 || len(order) != sensorWorkers*maxPolls {
			t.Fatalf("blocked %d, fast polls %d", blocked.Load(), len(order))
		}

		for index, name := range order {
			if name != sources[sensorWorkers+index%sensorWorkers].Name {
				t.Fatalf("channel %s polled out of turn at %d", name, index)
			}
		}
	})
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

	var registry Registry

	results := registry.Collect(t.Context(), sources)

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

func TestClockRejections(t *testing.T) {
	reasons := map[error]string{
		errUnresolved:  "insufficient clock resolution",
		errSharedClock: "shared rate or within bracket uncertainty",
	}

	for cause, want := range reasons {
		err := fmt.Errorf("private device: %w", cause)
		got := Rejection(err)

		if !errors.Is(err, ErrInactive) || got != want {
			t.Errorf("%v: got %q, want inactive with reason %q", cause, got, want)
		}
	}
}

func TestClockRetryRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var (
			registry Registry
			calls    int
			tap      capture
		)

		source := Source{Name: "clock", Group: "clock", Kind: Observation}

		source.observe = func(_ context.Context, result *Result) error {
			calls++
			result.Method = "PTP extended"
			result.sample(int64(calls))

			if calls <= 9 || calls == 11 {
				return errClockBracket
			}

			return nil
		}

		sources := []Source{source}

		for attempt := range 12 {
			results := registry.Collect(t.Context(), sources)

			tap.record(&results[0])

			if attempt < 9 && (results[0].Data != nil || !errors.Is(results[0].Err, errClockBracket)) {
				t.Fatal("invalid rejected clock acquisition")
			}

			Clear(results)

			delay := results[0].retryDelay
			if delay > 0 {
				deferred := registry.Collect(t.Context(), sources)
				tap.record(&deferred[0])

				if delay > 4*time.Second || deferred[0].attempted || !errors.Is(deferred[0].Err, errCooling) {
					t.Fatal("unbounded or bypassed cooldown")
				}

				time.Sleep(delay)
			}
		}

		trial := tap.series("clock", new(Result))
		row := acquisitionOf(&trial, 1, 1)

		if calls != 12 || row.Attempts != 12 || row.Accepted != 2 || row.Deferred != 7 || row.RetryDelay != 4*time.Second || row.Scheduled != 19 || row.Reasons["deferred"] != 7 {
			t.Fatal(row)
		}
	})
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
	if err != nil || calls != 3+8*memorySamples || result.Samples != memorySamples {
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

func TestShortTiming(t *testing.T) {
	counts := []int{threadSamples, cachedSamples, schedulerSamples}

	for _, count := range counts {
		var (
			state history
			stamp uint64
		)

		deltas := make([]uint64, count)
		method := "test counter"

		observe := func(ctx context.Context, result *Result) error {
			result.Method = method
			index := 0

			read := func() uint64 {
				return stamp
			}

			return measure(ctx, result, read, count, func() {
				stamp += deltas[index]
				index++
			})
		}

		check := func(want error) {
			t.Helper()

			result := Result{Source: Source{Kind: Observation, observe: observe}}

			err := state.collect(t.Context(), &result)
			if !errors.Is(err, want) {
				t.Fatalf("n=%d: %v, want %v", count, err, want)
			}
		}

		for index := range deltas {
			deltas[index] = 7

			if index%16 == 0 {
				deltas[index] += uint64(index + 1)
			}
		}

		check(ErrInactive)

		for index := range deltas {
			deltas[index] = uint64(1 + index*index)
		}

		check(nil)

		if state.timing.tests.size != 2*count%512 {
			t.Fatal("lost continuous state")
		}

		method += ", 2x"
		deltas[0]++
		check(nil)

		if state.timing.tests.size != count {
			t.Fatal("retained incompatible measurements")
		}

		// Neither half alone reaches the run cutoff. A continuous test
		// must notice a run straddling two compatible reads.
		run, _ := timingLimits(count)

		for index := range run / 2 {
			deltas[count-index-1] = 17
		}

		check(nil)

		for index := range run - run/2 {
			deltas[index] = 17
		}

		check(ErrInactive)

		for index := range deltas {
			deltas[index] = uint64(index%3 + 1)
		}

		check(ErrQuarantined)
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
	benchmarkTiming(b, appendTiming(nil))
}

func benchmarkTiming(b *testing.B, sources []Source) {
	for _, source := range sources {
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

				if source.Group == "cpu-timing" || source.Group == "storage" {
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

			if (source.Group == "cpu-timing" || source.Group == "storage") && samples > b.N {
				b.ReportMetric(100*float64(changed)/float64(samples-b.N), "changed-%")
			}
		})
	}
}
