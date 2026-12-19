package provider

const (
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

// Requires evidence for EACH fresh InputBytes slice, conditional on prior
// output and potentially correlated inputs. No discovered path has this yet.
type entropyBound struct {
	reference string
	bits      int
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
