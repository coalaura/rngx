package provider

import (
	"errors"
	"fmt"
)

const (
	EvidenceVersion = "v3"
	uncertainHost   = "inconclusive host provenance"
	virtualHost     = "virtualization detected"

	Validated             Assurance = "Validated"
	Qualified             Assurance = "Qualified"
	AssuranceSupplemental Assurance = "Supplemental"
	Rejected              Assurance = "Rejected"

	NativeSeed Provenance = "Intel/AMD RDSEEDQ, no detected hypervisor"
	SoCSeed    Provenance = "exclusive Linux stm32-rng, platform binding"

	InputBytes      = 128
	TargetBits      = 256 + 64
	microbitsPerBit = 1_000_000
	maxInputBytes   = 1 << 20 // Reject unstageable claims; never clamp a rate.
)

type Assurance string

type Provenance string

// PhysicalPolicy belongs to one request. Only selected contributors are
// collected again, so a failed path cannot rejoin partway through a stream.
type PhysicalPolicy struct {
	floor  Assurance
	groups map[string]int
}

type WindowAssurance struct {
	Level        Assurance
	BoundBits    int
	BoundBytes   int
	Contributors int
}

// Only install after verifying identity, reuse, environment and acquisition.
// A fixed bound covers one InputBytes slice and must never be multiplied.
// A rate requires an explicit conditional guarantee for each successive
// unit given prior outputs and other inputs. No current path has one.
type entropyBound struct {
	reference string
	bits      int
	rate      entropyRate
}

type entropyRate struct {
	unitBytes int
	microbits int64
}

var ErrGroupSelected = errors.New("dependency group already selected")

func (rate entropyRate) size(minimum int) (int, int) {
	if rate.unitBytes < 1 || rate.unitBytes > maxInputBytes || rate.microbits < 1 || rate.microbits > int64(rate.unitBytes)*8*microbitsPerBit {
		return 0, 0
	}

	// Round up to complete units without rounding a fractional bound up.
	units := 1 + (TargetBits*microbitsPerBit-1)/rate.microbits
	units = max(units, int64(1+(minimum-1)/rate.unitBytes))

	if units > maxInputBytes/int64(rate.unitBytes) {
		return 0, 0
	}

	return int(units) * rate.unitBytes, int(units * rate.microbits / microbitsPerBit)
}

func (source Source) conditioning() (int, int) {
	minimum := max(InputBytes, source.MinimumInput)
	if minimum > maxInputBytes {
		return 0, 0
	}

	bound := source.bound
	if bound == nil {
		return minimum, 0
	}

	if bound.rate != (entropyRate{}) {
		size, bits := bound.rate.size(minimum)

		if bound.reference == "" {
			return size, 0
		}

		return size, bits
	}

	if bound.reference != "" && bound.bits >= TargetBits && bound.bits <= InputBytes*8 {
		return minimum, bound.bits
	}

	return minimum, 0
}

func (source Source) InputSize() int {
	size, _ := source.conditioning()

	return size
}

func (source Source) DocumentedBound() string {
	return source.documented
}

// ForPhysical changes only the request copy. Probes and secure-mode
// personalization continue to sample a single window.
func (source Source) ForPhysical() Source {
	size := source.InputSize()
	source.stageBytes = ((size + WindowBytes - 1) / WindowBytes) * WindowBytes

	return source
}

func (source Source) Provenance() Provenance {
	if source.Origin != "" {
		return source.Origin
	}

	switch source.Kind {
	case Observation:
		return "local observation"
	case Generated:
		return "device generator"
	default:
		return "unverified hardware path"
	}
}

func (source Source) PhysicalCandidate() bool {
	if source.Kind != Physical || source.Exclusion != "" || source.Read == nil || source.Name == "" || source.Group == "" {
		return false
	}

	return source.Origin == NativeSeed || source.Origin == SoCSeed
}

func (status Status) Assurance() Assurance {
	if status.Err != nil || status.FreshBytes == 0 {
		return Rejected
	}

	if status.Source.Kind != Observation && status.FreshBytes != max(WindowBytes, status.Source.stageBytes) {
		return Rejected
	}

	if !status.Source.PhysicalCandidate() {
		return AssuranceSupplemental
	}

	size, bits := status.Source.conditioning()
	if size == 0 {
		return Rejected
	}

	if status.FreshBytes >= size && bits >= TargetBits {
		return Validated
	}

	return Qualified
}

func (status Status) EntropyBits() int {
	if status.Assurance() == Validated {
		_, bits := status.Source.conditioning()

		return bits
	}

	return 0
}

// Select keeps discovery order on ties. A validated bound is conditional
// on the other inputs, so use the strongest single bound, never their sum.
func (policy *PhysicalPolicy) Select(results []Result) (WindowAssurance, error) {
	if policy.groups == nil {
		policy.groups = make(map[string]int, len(results))
	}

	clear(policy.groups)

	for index := range results {
		result := &results[index]
		if result.Err != nil {
			continue
		}

		level := result.Assurance()
		if len(result.Data) != result.FreshBytes || len(result.Data) < result.Source.InputSize() || (level != Qualified && level != Validated) {
			result.Err = errors.New("incomplete or unqualified window")

			continue
		}

		group := result.Source.Group

		previous, found := policy.groups[group]
		if !found || result.EntropyBits() > results[previous].EntropyBits() {
			policy.groups[group] = index
		}
	}

	window := WindowAssurance{Level: Rejected, Contributors: len(policy.groups)}

	for index := range results {
		result := &results[index]
		if result.Err == nil && policy.groups[result.Source.Group] != index {
			result.Err = ErrGroupSelected
		}

		if result.Err != nil {
			clear(result.Data)
			result.Data = nil

			continue
		}

		if window.Level == Rejected || result.EntropyBits() > window.BoundBits {
			window.Level = result.Assurance()
			window.BoundBits = result.EntropyBits()

			if window.BoundBits > 0 {
				window.BoundBytes = result.Source.InputSize()
			}
		}
	}

	required := policy.floor
	if required == "" {
		required = Qualified
	}

	if window.Level == Rejected || (required == Validated && window.Level != Validated) {
		Clear(results)

		return window, fmt.Errorf("physical assurance below required %s: got %s", required, window.Level)
	}

	if policy.floor == "" {
		policy.floor = window.Level
	}

	return window, nil
}
