package provider

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestPhysicalPolicy(t *testing.T) {
	fixture := func(name, group string, bits int) Result {
		source := Source{Name: name, Group: group, Origin: NativeSeed, Kind: Physical}

		source.Read = func(context.Context, *Batch) error {
			return nil
		}

		if bits > 0 {
			source.bound = &entropyBound{reference: "fixture", bits: bits}
		}

		return Result{Source: source, FreshBytes: WindowBytes, Data: bytes.Repeat([]byte{1}, WindowBytes)}
	}

	var policy PhysicalPolicy

	first := []Result{fixture("weak", "one", 0), fixture("strong", "one", 384), fixture("tie", "one", 384), fixture("other", "two", 320), fixture("stable", "three", 0)}
	discarded := first[0].Data

	window, err := policy.Select(first)
	if err != nil || window.Level != Validated || window.BoundBits != 384 || window.Contributors != 3 {
		t.Fatalf("initial selection: %+v, %v", window, err)
	}

	if first[0].Err == nil || first[1].Err != nil || first[2].Err == nil || !bytes.Equal(discarded, make([]byte, WindowBytes)) {
		t.Fatal("did not keep the first strongest eligible source")
	}

	second := []Result{fixture("strong", "one", 384), fixture("other", "two", 320), fixture("stable", "three", 0)}
	second[0].Err = ErrUnavailable

	window, err = policy.Select(second)
	if err != nil || window.Level != Validated || window.BoundBits != 320 || window.Contributors != 2 {
		t.Fatalf("surviving validated contributor: %+v, %v", window, err)
	}

	third := []Result{fixture("other", "two", 320), fixture("stable", "three", 0)}
	third[0].Data = third[0].Data[:WindowBytes-1]

	discarded = third[1].Data
	_, err = policy.Select(third)

	if err == nil || !strings.Contains(err.Error(), "required Validated") || third[1].Data != nil || !bytes.Equal(discarded, make([]byte, WindowBytes)) {
		t.Fatalf("downgrade did not fail closed: %v", err)
	}

	var next PhysicalPolicy

	restart := []Result{fixture("stable", "three", 0), fixture("broken", "three", 384)}
	restart[1].Err = ErrQuarantined

	window, err = next.Select(restart)
	if err != nil || window.Level != Qualified || window.BoundBits != 0 || restart[0].Err != nil {
		t.Fatalf("new request: %+v, %v", window, err)
	}
}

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
