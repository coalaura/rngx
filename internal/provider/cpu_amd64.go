package provider

import (
	"encoding/binary"
	"strings"

	"golang.org/x/sys/cpu"
)

func cpuid(leaf uint32) (eax, ebx, ecx, edx uint32)

func ticks() uint64

func rdseed() (value uint64, valid bool)

func rdrand() (value uint64, valid bool)

func appendCPU(sources []Source) []Source {
	return cpuSources(sources, nativeCPU)
}

func fallbackCPU() []Source {
	return cpuSources(nil, func() string {
		return uncertainHost
	})
}

func cpuSources(sources []Source, provenance func() string) []Source {
	maximum, vendorB, vendorC, vendorD := cpuid(0)
	signature, _, features, _ := cpuid(1)
	intel := vendorB == 0x756e6547 && vendorD == 0x49656e69 && vendorC == 0x6c65746e
	amd := vendorB == 0x68747541 && vendorD == 0x69746e65 && vendorC == 0x444d4163

	var extended uint32

	if maximum >= 7 {
		_, extended, _, _ = cpuid(7)
	}

	host := cpuHost(features, cpuid, provenance)
	group := "cpu-rng"

	if host != "" && host != uncertainHost {
		group = "virtual-rng"
	}

	// Cyan Skillfish (family 17h, model 47h, stepping 0). Use only
	// RDSEEDQ, never the affected 16/32-bit forms on Zen 5.
	broken := amd && signature&0x0fff0fff == 0x00840f70
	supported := extended&(1<<18) != 0 && cpu.X86.HasRDSEED
	reason := seedExclusion(host, intel || amd, supported, broken)
	kind := Physical
	origin := NativeSeed

	if reason != "" {
		kind = Supplemental
		origin = "unverified RDSEEDQ"
	}

	random := features&(1<<30) != 0 && cpu.X86.HasRDRAND
	evidence := "ineligible"

	if reason == "" {
		vendor := "AuthenticAMD"

		if intel {
			vendor = "GenuineIntel"
		}

		evidence = seedEvidence(seedRecords[:], vendor, signature, processorBrand())
	}

	return append(sources,
		Source{Name: "rdseed", Group: group, Kind: kind, Origin: origin, Evidence: evidence, Exclusion: reason, Read: instruction(supported && !broken, rdseed)},
		Source{Name: "rdrand", Group: group, Kind: Generated, Exclusion: "DRBG output", Read: instruction(random, rdrand)},
	)
}

func cpuHost(features uint32, query func(uint32) (uint32, uint32, uint32, uint32), provenance func() string) string {
	// Some VMMs hide the feature bit but leave the hypervisor namespace.
	// An out-of-range query on bare metal can echo the last basic leaf.
	maximum, first, second, third := query(0x40000000)

	// Older KVM versions advertise KVMKVMKVM with a zero maximum.
	legacyKVM := first == 0x4b4d564b && second == 0x564b4d56 && third == 0x4d

	if features>>31 != 0 || legacyKVM || maximum >= 0x40000000 && maximum < 0x40010000 {
		return hypervisorIdentity(query)
	}

	return provenance()
}

// Microsoft TLFS, Feature Discovery and HV_PARTITION_PRIVILEGE_MASK.
// Hv#1 can also be exposed by other hypervisors. CreatePartitions is a
// privilege, not proof of a physical root partition or of VBS state.
func hypervisorIdentity(query func(uint32) (uint32, uint32, uint32, uint32)) string {
	maximum, _, _, _ := query(0x40000000)
	if maximum >= 0x40000001 && maximum < 0x40000100 {
		identity, _, _, _ := query(0x40000001)
		if identity == 0x31237648 {
			if maximum >= 0x40000003 {
				_, privileges, _, _ := query(0x40000003)
				if privileges&1 != 0 {
					return "Hyper-V interface with CreatePartitions; VBS state unknown"
				}
			}

			return "Hyper-V interface; VBS state unknown"
		}
	}

	return "hypervisor present; RDSEED provenance unverified"
}

func processorBrand() string {
	maximum, _, _, _ := cpuid(0x80000000)
	if maximum < 0x80000004 {
		return ""
	}

	var brand [48]byte

	for index := range 3 {
		first, second, third, fourth := cpuid(0x80000002 + uint32(index))

		part := brand[index*16:]
		binary.LittleEndian.PutUint32(part, first)
		binary.LittleEndian.PutUint32(part[4:], second)
		binary.LittleEndian.PutUint32(part[8:], third)
		binary.LittleEndian.PutUint32(part[12:], fourth)
	}

	return strings.Trim(string(brand[:]), " \x00")
}

func seedExclusion(host string, qualified, supported, broken bool) string {
	if !supported {
		if host != "" {
			return host + "; RDSEED hidden or disabled"
		}

		return "RDSEED not advertised by CPUID or disabled"
	}

	switch {
	case broken:
		return "RDSEED disabled for affected AMD stepping"
	case host != "":
		return host
	case !qualified:
		return "unqualified CPU vendor"
	default:
		return ""
	}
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
