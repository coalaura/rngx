package provider

import "testing"

func TestSeedEvidence(t *testing.T) {
	for index := range seedRecords {
		record := seedRecords[index]
		brand := record.brand

		match := seedEvidence(seedRecords[:], record.vendor, record.signature, brand)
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
