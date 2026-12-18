package provider

import "golang.org/x/sys/windows"

func nativeCPU() string {
	var (
		process uint16
		native  uint16
	)

	err := windows.IsWow64Process2(windows.CurrentProcess(), &process, &native)
	if err != nil {
		return "cannot verify native architecture with IsWow64Process2"
	}

	if process != 0 || native != 0x8664 {
		return "emulated x86-64 CPU"
	}

	return ""
}
