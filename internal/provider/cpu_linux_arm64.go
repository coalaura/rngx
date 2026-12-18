package provider

import "golang.org/x/sys/unix"

func rndr() (value uint64, valid bool)

func rndrrs() (value uint64, valid bool)

func counter() (string, func() uint64) {
	return portableCounter()
}

func appendCPU(sources []Source) []Source {
	// Use the process-wide EL0 capability, never CPU model strings or a
	// speculative MRS. The kernel or hypervisor may emulate either read.
	vector, err := unix.Auxv()
	if err != nil {
		return sources
	}

	return appendARM(sources, vector, rndr, rndrrs)
}
