package provider

import "testing"

type identityFixture struct {
	vendor    string
	signature uint32
	brand     string
	want      string
}

func TestHypervisorInterface(t *testing.T) {
	var privileges uint32

	query := func(leaf uint32) (uint32, uint32, uint32, uint32) {
		switch leaf {
		case 0x40000000:
			return 0x40000003, 0, 0, 0
		case 0x40000001:
			return 0x31237648, 0, 0, 0
		case 0x40000003:
			return 0, privileges, 0, 0
		}

		t.Fatal("unexpected leaf")

		return 0, 0, 0, 0
	}

	guest := hypervisorIdentity(query)
	privileges = 1
	host := hypervisorIdentity(query)

	if guest == host || seedExclusion(guest, true, true, false) == "" || seedExclusion(host, true, true, false) == "" {
		t.Fatal("Hyper-V privileges must not establish physical eligibility")
	}
}

func TestCapturedIdentities(t *testing.T) {
	// Independent lscpu captures (family/model/stepping):
	// https://github.com/vllm-project/vllm/issues/28460 (26/36/0)
	// https://github.com/pytorch/pytorch/issues/163062 (6/143/8)
	fixtures := []identityFixture{
		{"AuthenticAMD", 0x00b20f40, "AMD Ryzen AI 9 HX PRO 370 w/ Radeon 890M", "E183:related/r32-only"},
		{"GenuineIntel", 0x000806f8, "Intel(R) Xeon(R) Platinum 8480C", "E293:related/restricted"},
		{"AuthenticAMD", 0x00b20f40, "100-000001569", "unknown"},
		{"AuthenticAMD", 0x00b20f40, "AMD Ryzen AI 9 HX 370 w/ Radeon 890M", "unknown"},
		{"AuthenticAMD", 0x00b20f40, "AMD Ryzen AI 9 HX PRO 375 w/ Radeon 890M", "unknown"},
		{"AuthenticAMD", 0x00b20f41, "AMD Ryzen AI 9 HX PRO 370 w/ Radeon 890M", "unknown"},
		{"GenuineIntel", 0x000806f8, "Intel(R) Xeon(R) Platinum 8480+", "unknown"},
		{"GenuineIntel", 0x000806f8, "Intel(R) Xeon(R) w9-3475X", "unknown"},
		{"GenuineIntel", 0x000806f7, "Intel(R) Xeon(R) Platinum 8480C", "unknown"},
	}

	for _, fixture := range fixtures {
		got := seedEvidence(seedRecords[:], fixture.vendor, fixture.signature, fixture.brand)
		if got != fixture.want {
			t.Errorf("%#x %q: got %q, want %q", fixture.signature, fixture.brand, got, fixture.want)
		}
	}
}

func TestSeedEvidence(t *testing.T) {
	for index := range seedRecords {
		record := seedRecords[index]
		brand := record.brand

		match := seedEvidence(seedRecords[:], record.vendor, record.signature, brand)

		if record.vendor == "AuthenticAMD" && record.signature != 0 && record.opn != "100-000001569" {
			t.Fatal("missing Strix1 ordering part number")
		}

		if record.signature == 0 {
			if match != "unknown" || record.brand != "" || record.design == "" || record.publicUse == "" {
				t.Fatal("invalid documentation-only record", index)
			}

			continue
		}

		if match != record.label || record.documented == "" || record.design == "" || record.acquisition == "" || record.conditions == "" || record.certificate == "" || record.publicUse == "" || record.errata == "" {
			t.Fatal("incomplete evidence record", index)
		}

		source := Source{Name: "rdseed", Group: "cpu-rng", Kind: Physical, Origin: NativeSeed, Evidence: match, Read: instruction(true, rdseed)}

		status := Status{Source: source, FreshBytes: WindowBytes}
		if status.Assurance() != Qualified || status.EntropyBits() != 0 {
			t.Fatal("documentation gave entropy credit")
		}

		if seedEvidence(seedRecords[:], "other", record.signature, brand) != "unknown" || seedEvidence(seedRecords[:], record.vendor, record.signature+1, brand) != "unknown" || seedEvidence(seedRecords[:], record.vendor, record.signature, brand+"X") != "unknown" {
			t.Fatal("partial identity matched")
		}

		if seedEvidence([]seedRecord{record, record}, record.vendor, record.signature, brand) != "ambiguous" {
			t.Fatal("ambiguous identity matched")
		}
	}
}
