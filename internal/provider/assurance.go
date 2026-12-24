package provider

import (
	"errors"
	"fmt"
)

const (
	EvidenceVersion = "v2"
	uncertainHost   = "inconclusive host provenance"
	virtualHost     = "virtualization detected"

	Validated             Assurance = "Validated"
	Qualified             Assurance = "Qualified"
	AssuranceSupplemental Assurance = "Supplemental"
	Rejected              Assurance = "Rejected"

	NativeSeed Provenance = "Intel/AMD RDSEEDQ, no detected hypervisor"
	SoCSeed    Provenance = "exclusive Linux stm32-rng, platform binding"

	InputBytes = 128
	TargetBits = 256 + 64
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
	Contributors int
}

// Requires evidence for EACH fresh InputBytes slice, conditional on prior
// output and potentially correlated inputs. No discovered path has this yet.
type entropyBound struct {
	reference string
	bits      int
}

var ErrGroupSelected = errors.New("dependency group already selected")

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

	if status.Source.Kind != Observation && status.FreshBytes != WindowBytes {
		return Rejected
	}

	if !status.Source.PhysicalCandidate() {
		return AssuranceSupplemental
	}

	bound := status.Source.bound
	if bound != nil && bound.reference != "" && bound.bits >= TargetBits && bound.bits <= InputBytes*8 {
		return Validated
	}

	return Qualified
}

func (status Status) EntropyBits() int {
	if status.Assurance() == Validated {
		return status.Source.bound.bits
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
		if len(result.Data) != WindowBytes || (level != Qualified && level != Validated) {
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
