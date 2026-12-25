package provider

import "fmt"

const (
	certBase    = "https://csrc.nist.gov/projects/cryptographic-module-validation-program/entropy-validations/certificate/"
	publicBase  = "https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/entropy/"
	intelErrata = "https://docs.kernel.org/admin-guide/hw-vuln/special-register-buffer-data-sampling.html"
	amdErrata   = "https://www.amd.com/en/resources/product-security/bulletin/AMD-SB-7055.html"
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
	reuse       string
	sizing      entropyRate
	certificate string
	publicUse   string
	errata      string
	label       string
}

// E27 PUD 0.7 tables 1-3 and section 7. Match the listed tested part,
// vendor, family, model and stepping together.
var e27Records = [...]seedRecord{
	e27Record("EPYC 7xx2", 0x00830f10, "AMD EPYC 7742 64-Core Processor", 100, 1_312_210),
	e27Record("EPYC 7xx3", 0x00a00f11, "AMD EPYC 7713 64-Core Processor", 100, 1_312_210),
	e27Record("EPYC 9xx4/8xx4", 0x00a10f11, "AMD EPYC 9654 96-Core Embedded Processor", 100, 1_073_550),
	e27Record("EPYC 3xxx", 0x00800f12, "AMD EPYC 3451 16-Core Processor", 95, 796_275),
	e27Record("Ryzen V1xxxx", 0x00810f81, "AMD Ryzen Embedded V1500B", 100, 656_040),
	e27Record("Ryzen V3xxx", 0x00a40f40, "AMD Ryzen Embedded V3C48 8-Core Processor", 100, 1_630_070),
	e27Record("Ryzen V2xxx", 0x00860f01, "AMD Ryzen Embedded V2546 with Radeon Graphics", 105, 1_029_130),
	e27Record("Ryzen 5xxxE", 0x00a20f10, "AMD Ryzen Embedded R5000 16C", 85, 1_326_220),
}

var seedRecords = [...]seedRecord{
	amdRecord("Strix1 TRNG 2.0-55cc84d4", "100-000001569", 0x00b20f40, "AMD Ryzen AI 9 HX PRO 370 w/ Radeon 890M"),
	// No independently verified CPUID mapping for Krackan1 or the I/O dies.
	amdRecord("Krackan1 TRNG 2.0-01f56106", "100-000000713", 0, ""),
	amdRecord("EPYC EIOD2.0 TRNG 2.0-55cc84d4", "", 0, ""),
	amdRecord("Ryzen RIOD2.0 TRNG 2.0-55cc84d4", "", 0, ""),
	{
		vendor:      "GenuineIntel",
		signature:   0x000906ea,
		brand:       "Intel(R) Core(TM) i5-9400F CPU @ 2.90GHz",
		design:      "Coffee Lake 6 Core Die FCLGA1151 COOP_DRNG_CFL_RTL_1.0 (714056 rev 0.3.6 table 1-1)",
		conditions:  "SKU datasheet envelope; package, die and SRBDS mitigation unverified",
		acquisition: "NRBG FIFO, RDSEED r16/r32/r64, CF=1",
		documented:  "full entropy per 128-bit conditioner output; die, package and SRBDS mitigation unverified",
		reuse:       "open",
		certificate: certBase + "232",
		publicUse:   publicBase + "E232_PublicUse.pdf",
		errata:      intelErrata,
		label:       "E232:related/die-unverified",
	},
	intelRecord("Sapphire Rapids XCC-L IP-DRNG3.0_PIC9", 0x000806f8, "Intel(R) Xeon(R) Platinum 8480C"),
	intelRecord("Sapphire Rapids MCC; Emerald Rapids MCC/XCC-N", 0, ""),
	intelRecord("Ice Lake 28/40 Core; Ice Lake-D D-10/D-22", 0, ""),
	intelRecord("Alder Lake S; Raptor Lake (including Xeon 6 and E)", 0, ""),
}

func (source *Source) identifySeed(vendor string, signature uint32, brand string) {
	label, record := matchSeed(vendor, signature, brand, e27Records[:], seedRecords[:])
	source.Evidence = label

	if record == nil {
		return
	}

	source.documented = record.documented

	// Two successful RDSEEDQ calls do not attest an intact E27 output.
	// Use the published rate only to demand more input, never for credit.
	if record.sizing != (entropyRate{}) {
		size, _ := record.sizing.size(InputBytes)
		if size == 0 {
			// A malformed requirement must stop the request, even if
			// another qualified contributor would have passed.
			source.MinimumInput = maxInputBytes + 1

			return
		}

		source.MinimumInput = max(source.MinimumInput, size)
	}
}

func e27Record(family string, signature uint32, brand string, maximum int, microbits int64) seedRecord {
	return seedRecord{
		vendor:      "AuthenticAMD",
		signature:   signature,
		brand:       brand,
		design:      family + " AMD RNG 1.0",
		conditions:  fmt.Sprintf("0..%d C, -0.3..1.3 V relative to VSS", maximum),
		acquisition: "RDSEED CF=1, complete 128-bit CBC-MAC outputs only; no truncation",
		documented:  fmt.Sprintf("%d.%06d bits per complete 128-bit output; pairing and conditions unverified", microbits/microbitsPerBit, microbits%microbitsPerBit),
		reuse:       "open",
		sizing:      entropyRate{unitBytes: 16, microbits: microbits},
		certificate: certBase + "27",
		publicUse:   publicBase + "E27_PublicUse.pdf",
		errata:      "https://github.com/torvalds/linux/blob/master/arch/x86/kernel/cpu/amd.c",
		label:       "E27:exact/unsupported-pairing",
	}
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
		documented:  "29 bits per RDSEED r32 (PUD 29.06); inapplicable to RDSEEDQ",
		reuse:       "open",
		certificate: certBase + "183",
		publicUse:   publicBase + "E183_PublicUse.pdf",
		errata:      amdErrata,
		label:       "E183:related/r32-only",
	}
}

func intelRecord(design string, signature uint32, brand string) seedRecord {
	return seedRecord{
		vendor:      "GenuineIntel",
		signature:   signature,
		brand:       brand,
		design:      design + " (783023 rev 0.3.8)",
		conditions:  "SKU datasheet; Xeon standard -10..100 C, extended -40..110 C (table 3-1)",
		acquisition: "NRBG FIFO, RDSEED r16/r32/r64, CF=1",
		documented:  "full entropy per 128-bit conditioner output; vendor-restricted reuse",
		reuse:       "Intel only",
		certificate: certBase + "293",
		publicUse:   publicBase + "E293_PublicUse.pdf",
		errata:      intelErrata,
		label:       "E293:related/restricted",
	}
}

func matchSeed(vendor string, signature uint32, brand string, tables ...[]seedRecord) (string, *seedRecord) {
	if signature == 0 || brand == "" {
		return "unknown", nil
	}

	var match *seedRecord

	for _, records := range tables {
		for index := range records {
			record := &records[index]
			if record.vendor != vendor || record.signature != signature || record.brand != brand {
				continue
			}

			if match != nil {
				return "ambiguous", nil
			}

			match = record
		}
	}

	if match == nil {
		return "unknown", nil
	}

	return match.label, match
}
