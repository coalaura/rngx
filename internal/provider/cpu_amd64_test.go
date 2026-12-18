package provider

import "testing"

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
