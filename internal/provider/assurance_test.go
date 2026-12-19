package provider

import (
	"context"
	"testing"
)

func TestAssurancePolicy(t *testing.T) {
	read := func(context.Context, *Batch) error {
		return ErrUnavailable
	}

	source := Source{Name: "test", Group: "hardware", Kind: Physical, Read: read}
	status := Status{Source: source, FreshBytes: WindowBytes}

	if status.Assurance() != AssuranceSupplemental || source.PhysicalCandidate() {
		t.Fatal("physical label alone admitted")
	}

	status.Source.Origin = NativeSeed
	status.Source.Exclusion = "hypervisor present"

	if status.Assurance() != AssuranceSupplemental || status.Source.PhysicalCandidate() {
		t.Fatal("excluded hardware admitted")
	}

	status.Source.Exclusion = ""
	status.Source.Group = ""

	if status.Source.PhysicalCandidate() {
		t.Fatal("missing dependency group admitted")
	}

	status.Source.Group = "hardware"
	bounds := []*entropyBound{nil, {bits: 320}, {reference: "test", bits: 319}, {reference: "test", bits: 1025}}

	for _, bound := range bounds {
		status.Source.bound = bound

		if status.Assurance() != Qualified || status.EntropyBits() != 0 {
			t.Fatal("unsupported entropy claim")
		}
	}

	status.Source.bound = &entropyBound{reference: "test", bits: 320}

	if status.Assurance() != Validated || status.EntropyBits() != 320 {
		t.Fatal("missing documented bound")
	}

	status.FreshBytes--

	if status.Assurance() != Rejected || status.EntropyBits() != 0 {
		t.Fatal("credited incomplete window")
	}

	status.FreshBytes++
	status.Err = ErrQuarantined

	if status.Assurance() != Rejected || status.EntropyBits() != 0 {
		t.Fatal("credited failed window")
	}
}
