package provider

const (
	certBase   = "https://csrc.nist.gov/projects/cryptographic-module-validation-program/entropy-validations/certificate/"
	publicBase = "https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/entropy/"
)

// Lookup keys deliberately cover only a subset of related processors. Even
// an exact CPUID match cannot attest the die, IP revision or environment.
type seedRecord struct {
	vendor      string
	signature   uint32
	brand       string
	opn         string // Documentation only; never a CPUID lookup key.
	design      string
	conditions  string
	acquisition string
	documented  string
	certificate string
	publicUse   string
	errata      string
	label       string
}

func amdRecord(design, opn string, signature uint32, brand string) seedRecord {
	return seedRecord{
		vendor:      "AuthenticAMD",
		signature:   signature,
		brand:       brand,
		opn:         opn,
		design:      design + " (PUD 1.3, table 1)",
		conditions:  "0..100 C, -0.3..1.3 V relative to VSS",
		acquisition: "RDSEED r32, CF=1",
		documented:  "29 bits per 32-bit output (certificate)",
		certificate: certBase + "183",
		publicUse:   publicBase + "E183_PublicUse.pdf",
		errata:      "https://www.amd.com/en/resources/product-security/bulletin/amd-sb-7055.html",
		label:       "E183:related/r32-only",
	}
}

var seedRecords = [...]seedRecord{
	amdRecord("Strix1 TRNG 2.0-55cc84d4", "100-000001569", 0x00b20f40, "AMD Ryzen AI 9 HX PRO 370 w/ Radeon 890M"),
	// Documentation only: no independently verified CPUID mapping for
	// Krackan1. E183 does not expose a software identity for the I/O dies.
	amdRecord("Krackan1 TRNG 2.0-01f56106", "100-000000713", 0, ""),
	amdRecord("EPYC EIOD2.0 TRNG 2.0-55cc84d4", "", 0, ""),
	amdRecord("Ryzen RIOD2.0 TRNG 2.0-55cc84d4", "", 0, ""),
	{
		vendor:      "GenuineIntel",
		signature:   0x000806f8,
		brand:       "Intel(R) Xeon(R) Platinum 8480C",
		design:      "Sapphire Rapids XCC-L IP-DRNG3.0_PIC9 (783023 rev 0.3.8)",
		conditions:  "SKU datasheet; standard Xeon -10..100 C (table 3-1)",
		acquisition: "NRBG FIFO, RDSEED r16/r32/r64, CF=1",
		documented:  "full entropy per 128-bit conditioner output; vendor-restricted reuse",
		certificate: certBase + "293",
		publicUse:   publicBase + "E293_PublicUse.pdf",
		errata:      "https://docs.kernel.org/admin-guide/hw-vuln/special-register-buffer-data-sampling.html",
		label:       "E293:related/restricted",
	},
}

func seedEvidence(records []seedRecord, vendor string, signature uint32, brand string) string {
	if signature == 0 || brand == "" {
		return "unknown"
	}

	match := "unknown"

	for index := range records {
		record := &records[index]
		if record.vendor != vendor || record.signature != signature || record.brand != brand {
			continue
		}

		if match != "unknown" {
			return "ambiguous"
		}

		match = record.label
	}

	return match
}
