package provider

import (
	"errors"

	"golang.org/x/sys/unix"
)

func nativeCPU() string {
	translated, err := unix.SysctlUint32("sysctl.proc_translated")
	if err != nil && !errors.Is(err, unix.ENOENT) {
		return "cannot verify native architecture"
	}

	if translated != 0 {
		return "Rosetta translation"
	}

	return ""
}
