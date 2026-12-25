package provider

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/maphash"
	"math/bits"
	"slices"
	"sync"
	"time"
)

const (
	proportionBytes = 512
	longWindows     = 4
	WindowBytes     = longWindows * proportionBytes

	// Per source: budget < 1e-6 over 4 TiB of IID raw input.
	// Output coverage depends on the discarded tail of every request.
	byteRun         = 10
	byteMatches     = 25
	batchFrequency  = 15
	batchDeviation  = 100
	windowDeviation = 288
	longDeviation   = 576

	replayBlocks       = 1024
	replayObservations = 256
)

type history struct {
	mu                sync.Mutex
	failure           error
	unsupported       bool
	misses            int
	retry             time.Time
	tests             healthTests
	timing            timingHistory
	oneBits, zeroBits uint64
	windowOnes        int
	longOnes, windows int
	recent            replayWindow
	observations      replayWindow
	landmarks         replayWindow
}

type fingerprint [16]byte

type replayWindow struct {
	ring   []fingerprint
	seen   map[fingerprint]struct{}
	next   int
	filter *replayFilter
}

// Negative lookup accelerator for hardware only. Each ring slot owns
// one count, so even all 1024 blocks colliding cannot overflow a bucket.
type replayFilter struct {
	seed   maphash.Seed
	tags   [replayBlocks]uint16
	counts [1 << 14]uint16
}

type healthTests struct {
	last, anchor       uint64
	run, matches, size int
}

// Index aligned starts within one acquisition by the low ten bits of
// their prefix. Slots are one-based; collisions keep every candidate.
type batchIndex struct {
	head [1024]uint8
	next [WindowBytes/16 + 1]uint8
}

func (state *history) observe(ctx context.Context, result *Result) error {
	if state.failure != nil {
		return state.failure
	}

	if result.Source.observe == nil {
		return ErrUnavailable
	}

	result.timing = &state.timing
	err := result.Source.observe(ctx, result)
	result.timing = nil

	if errors.Is(err, errTimer) {
		return state.fail(err)
	}

	if err != nil {
		return err
	}

	if result.Samples == 0 || len(result.Data) == 0 {
		return ErrInactive
	}

	return nil
}

// Repeated bursts within a series are legitimate. Check replay once,
// on the same complete series that will go to the conditioner.
func (state *history) finishSeries(ctx context.Context, data []byte) error {
	err := ctx.Err()
	if err != nil {
		return err
	}

	if !state.mu.TryLock() {
		return errBusy
	}

	defer state.mu.Unlock()

	return state.checkSeries(data)
}

func (state *history) checkSeries(data []byte) error {
	if state.failure != nil {
		return state.failure
	}

	if !state.observations.remember(data, replayObservations) {
		return state.fail(errors.New("replayed observations"))
	}

	return nil
}

func (state *history) collect(ctx context.Context, result *Result) error {
	source := result.Source
	if source.Kind == Observation {
		err := state.observe(ctx, result)
		if err != nil {
			return err
		}

		result.compactChannels()

		return state.checkSeries(result.Data)
	}

	if state.failure != nil {
		return state.failure
	}

	if source.Read == nil {
		return ErrUnavailable
	}

	result.Method = "hardware bytes"
	result.Data = make([]byte, max(WindowBytes, source.stageBytes))

	// An interrupted window stays in the continuous tests. Finish it into
	// scratch space, discard even its healthy suffix, then start aligned.
	partial := state.windows*proportionBytes + state.tests.size
	if partial != 0 {
		err := state.readWindow(ctx, result, result.Data[:WindowBytes-partial])
		clear(result.Data)

		if err != nil {
			return err
		}
	}

	// Hold the source reservation across the entire input. Each complete
	// window advances the same replay and continuous health histories.
	for offset := 0; offset < len(result.Data); offset += WindowBytes {
		err := state.readWindow(ctx, result, result.Data[offset:offset+WindowBytes])
		if err != nil {
			return err
		}
	}

	return nil
}

func (state *history) readWindow(ctx context.Context, result *Result, data []byte) error {
	var seen batchIndex

	completed := 0

	// Keep the entire old window searchable until the last batch, even
	// when inserting the first block would evict the only match. Retain
	// completed batches on transient read failures as well.
	defer func() {
		if state.failure != nil {
			return
		}

		for offset := 0; offset < completed; offset += 16 {
			state.recent.rememberBlock(data[offset : offset+16])
		}
	}()

	for offset := 0; offset < len(data); offset += len(Batch{}) {
		err := ctx.Err()
		if err != nil {
			return err
		}

		batch := (*Batch)(data[offset:])

		err = result.Source.Read(ctx, batch)
		if err != nil {
			return err
		}

		result.Samples += len(batch)
		completed += len(batch)

		err = state.check(batch)
		if err != nil {
			return state.fail(err)
		}

		// Probe all 16 alignments, including starts straddling batches.
		start := max(0, offset-15)
		if state.recent.matches(data[start:completed]) {
			return state.fail(errors.New("replayed hardware sequence"))
		}

		// Check within this acquisition too, before inserting any blocks
		// into the history. Include matches crossing a batch boundary.
		if seen.repeated(data[:completed], start) {
			return state.fail(errors.New("periodic hardware data"))
		}
	}

	return ctx.Err()
}

func (seen *batchIndex) repeated(data []byte, start int) bool {
	// Each newly complete 16-byte span is checked once, including
	// unaligned and overlapping matches. Insert only after comparison.
	for offset := start; offset+16 <= len(data); offset++ {
		block := data[offset : offset+16]
		bucket := binary.LittleEndian.Uint16(block) % uint16(len(seen.head))

		for slot := seen.head[bucket]; slot != 0; slot = seen.next[slot] {
			prior := (int(slot) - 1) * 16
			if [16]byte(data[prior:]) == [16]byte(block) {
				return true
			}
		}

		if offset%16 == 0 {
			slot := uint8(offset/16 + 1)
			seen.next[slot] = seen.head[bucket]
			seen.head[bucket] = slot
		}
	}

	return false
}

func (state *history) fail(err error) error {
	state.failure = fmt.Errorf("%w: %w", ErrQuarantined, err)

	return state.failure
}

// SP 800-90B 4.4.1/2 style tests, non-binary W=512. For IID maximum
// symbol probability p, bound each run by p^(repetition-1) and each
// anchor count by the upper tail of 1+Binomial(511,p).
// These are diagnostic models, not estimates of source min-entropy.
func (tests *healthTests) accept(symbol uint64, repetition, proportion int) bool {
	if symbol != tests.last {
		tests.last = symbol
		tests.run = 0
	}

	tests.run++

	if tests.size == 0 {
		tests.anchor = symbol
		tests.matches = 0
	}

	if symbol == tests.anchor {
		tests.matches++
	}

	tests.size = (tests.size + 1) % proportionBytes

	return tests.run < repetition && tests.matches < proportion
}

// Conditioned/generated bytes should look uniform (p=1/256). These checks
// cannot see or validate any tests inside the underlying noise source.
func (state *history) check(batch *Batch) error {
	var (
		counts      [256]byte
		ones        int
		seenOne     byte
		seenZero    byte
		rotatedOne  byte
		rotatedZero byte
	)

	for index, value := range batch {
		counts[value]++
		if counts[value] >= batchFrequency || !state.tests.accept(uint64(value), byteRun, byteMatches) {
			return errors.New("hardware repetition or proportion failure")
		}

		ones += bits.OnesCount8(value)
		seenOne |= value
		seenZero |= ^value

		// Also check a stuck lane that advances one bit per byte.
		rotated := bits.RotateLeft8(value, -index)
		rotatedOne |= rotated
		rotatedZero |= ^rotated
	}

	state.windowOnes += ones

	if ones < 256-batchDeviation || ones > 256+batchDeviation || seenOne&seenZero&rotatedOne&rotatedZero != 255 {
		return errors.New("hardware bit bias")
	}

	var words [8]uint64

	defer clear(words[:])

	for index := range words {
		word := binary.LittleEndian.Uint64(batch[index*8:])
		if slices.Contains(words[:index], word) {
			return errors.New("repeated hardware word")
		}

		words[index] = word
		state.oneBits |= word
		state.zeroBits |= ^word
	}

	// Catch a stuck bit in a particular instruction/register lane over
	// each full 512-byte test window, even if other lanes vary normally.
	if state.tests.size == 0 {
		if state.windowOnes < 2048-windowDeviation || state.windowOnes > 2048+windowDeviation {
			return errors.New("sustained hardware bit bias")
		}

		if state.oneBits&state.zeroBits != ^uint64(0) {
			return errors.New("stuck hardware bit lane")
		}

		state.longOnes += state.windowOnes
		state.windows++

		if state.windows == longWindows {
			if state.longOnes < 8192-longDeviation || state.longOnes > 8192+longDeviation {
				return errors.New("long-term hardware bit bias")
			}

			state.longOnes = 0
			state.windows = 0
		}

		state.oneBits = 0
		state.zeroBits = 0
		state.windowOnes = 0
	}

	// Content-selected starts survive changes in alignment. On uniform
	// data this second window covers ~85 KiB on average; detection beyond
	// the aligned window is opportunistic, not guaranteed.
	for offset, value := range batch[:len(batch)-15] {
		if value&63 == 0 && !state.landmarks.remember(batch[offset:offset+16], replayBlocks) {
			return errors.New("replayed hardware landmark")
		}
	}

	return nil
}

func (filter *replayFilter) tag(data []byte) uint16 {
	return uint16(maphash.Bytes(filter.seed, data)) % uint16(len(filter.counts))
}

func (window *replayWindow) rememberBlock(data []byte) {
	if window.filter == nil {
		window.filter = &replayFilter{seed: maphash.MakeSeed()}
	}

	index := window.next
	full := len(window.seen) == replayBlocks

	if !window.remember(data, replayBlocks) {
		return
	}

	filter := window.filter

	if full {
		filter.counts[filter.tags[index]]--
	}

	tag := filter.tag(data)

	filter.tags[index] = tag
	filter.counts[tag]++
}

func (window *replayWindow) matches(data []byte) bool {
	filter := window.filter
	if filter == nil {
		return false
	}

	for offset := 0; offset+16 <= len(data); offset++ {
		block := data[offset : offset+16]
		if filter.counts[filter.tag(block)] == 0 {
			continue
		}

		if _, exists := window.seen[blockKey(block)]; exists {
			return true
		}
	}

	return false
}

func blockKey(data []byte) fingerprint {
	digest := sha256.Sum256(data)

	return fingerprint(digest[:16])
}

func (window *replayWindow) reserve(capacity int) {
	window.ring = make([]fingerprint, capacity)
	window.seen = make(map[fingerprint]struct{}, capacity)
}

func (window *replayWindow) remember(data []byte, capacity int) bool {
	key := blockKey(data)

	if _, exists := window.seen[key]; exists {
		return false
	}

	if window.ring == nil {
		window.reserve(capacity)
	}

	if len(window.seen) == len(window.ring) {
		delete(window.seen, window.ring[window.next])
	}

	window.seen[key] = struct{}{}
	window.ring[window.next] = key
	window.next = (window.next + 1) % len(window.ring)

	return true
}
