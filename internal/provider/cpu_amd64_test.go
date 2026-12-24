package provider

import "testing"

func TestMaskedHypervisor(t *testing.T) {
	native := func() string {
		return ""
	}

	leaf := uint32(0x40000001)

	query := func(uint32) (uint32, uint32, uint32, uint32) {
		return leaf, 0, 0, 0
	}

	if cpuHost(0, query, native) == "" {
		t.Fatal("ignored hypervisor leaf")
	}

	leaf = 0

	if cpuHost(1<<31, query, native) == "" || cpuHost(0, query, native) != "" {
		t.Fatal("incorrect CPUID feature handling")
	}

	legacy := func(uint32) (uint32, uint32, uint32, uint32) {
		return 0, 0x4b4d564b, 0x564b4d56, 0x4d
	}

	if cpuHost(0, legacy, native) == "" {
		t.Fatal("ignored legacy KVM signature")
	}

	if fallbackCPU()[0].PhysicalCandidate() {
		t.Fatal("qualified discovery timeout")
	}
}

func TestPhysicalQualification(t *testing.T) {
	if seedExclusion("", true, true, false) != "" {
		t.Fatal("excluded supported native CPU")
	}

	blocked := []string{
		seedExclusion("Hyper-V", true, true, false),
		seedExclusion("emulated", true, true, false),
		seedExclusion("", false, true, false),
		seedExclusion("", true, false, false),
		seedExclusion("", true, true, true),
	}

	for index, reason := range blocked {
		if reason == "" {
			t.Fatalf("qualified unsafe configuration %d", index)
		}
	}
}
