package provider

import "golang.org/x/sys/cpu"

func cpuid(leaf uint32) (eax, ebx, ecx, edx uint32)

func ticks() uint64

func rdseed() (value uint64, valid bool)

func rdrand() (value uint64, valid bool)

func appendCPU(sources []Source) []Source {
	_, vendorB, vendorC, vendorD := cpuid(0)
	signature, _, features, _ := cpuid(1)
	intel := vendorB == 0x756e6547 && vendorD == 0x49656e69 && vendorC == 0x6c65746e
	amd := vendorB == 0x68747541 && vendorD == 0x69746e65 && vendorC == 0x444d4163
	virtual := features>>31 != 0
	kind := Physical
	group := "cpu-rng"

	if virtual || (!intel && !amd) {
		kind = Supplemental
	}

	if virtual {
		group = "virtual-rng"
	}

	// Cyan Skillfish (family 17h, model 47h, stepping 0). Use only
	// RDSEEDQ, never the affected 16/32-bit forms on Zen 5.
	broken := amd && signature&0x0fff0fff == 0x00840f70

	return append(sources,
		Source{Name: "rdseed", Group: group, Kind: kind, Read: instruction(cpu.X86.HasRDSEED && !broken, rdseed)},
		Source{Name: "rdrand", Group: group, Kind: Generated, Read: instruction(cpu.X86.HasRDRAND, rdrand)},
	)
}

func counter() (string, func() uint64) {
	maximum, _, _, _ := cpuid(0x80000000)
	if maximum >= 0x80000001 {
		_, _, _, flags := cpuid(0x80000001)
		if flags&(1<<27) != 0 {
			return "rdtscp", ticks
		}
	}

	return portableCounter()
}
