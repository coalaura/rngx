package provider

import (
	"os"
	"syscall"
	"unsafe"
)

const rusageInfoV4 = 4

// XNU sys/resource.h, rusage_info_v4. Unavailable fields may be zero
// even on successful calls. Never infer events from elapsed time.
type usageInfo struct {
	uuid                          [16]byte
	user, system                  uint64
	idleWakeups, interruptWakeups uint64
	other                         [25]uint64
	instructions, cycles          uint64
	billedEnergy, servicedEnergy  uint64
	maxFootprint, runnable        uint64
}

var procUsageAddr uintptr

// Use the libSystem ABI like x/sys/unix; Darwin's raw system calls aren't stable.
//
//go:cgo_import_dynamic libc_proc_pid_rusage proc_pid_rusage "/usr/lib/libSystem.B.dylib"
//go:linkname callLibSystem syscall.syscall
//go:uintptrescapes
func callLibSystem(fn, pid, flavor, buffer uintptr) (uintptr, uintptr, syscall.Errno)

func processUsage() (usageInfo, error) {
	var usage usageInfo

	_, _, errno := callLibSystem(procUsageAddr, uintptr(os.Getpid()), rusageInfoV4, uintptr(unsafe.Pointer(&usage)))
	if errno != 0 {
		return usageInfo{}, errno
	}

	return usage, nil
}

func (scan *discovery) appendNative(sources []Source) []Source {
	sources = scan.appendUsage(sources)
	sources = scan.appendMachMemory(sources)
	sources = scan.appendDarwinLinks(sources)
	sources = scan.appendDarwinDisks(sources)

	sources = scan.appendProbe(sources, &activity{
		name:    "process-performance",
		process: true,
		group:   "cpu-timing",
		method:  "proc_pid_rusage v4",
		labels:  []string{"cycles", "instructions", "runnable"},
		read: func() (counters, error) {
			usage, err := processUsage()

			return counters{usage.cycles, usage.instructions, usage.runnable}, err
		},
	})

	return scan.appendProbe(sources, &activity{
		name:    "process-power",
		process: true,
		group:   "cpu-timing",
		method:  "proc_pid_rusage v4, energy accounting and wakeups",
		labels:  []string{"interrupt-wakeups", "idle-wakeups", "billed-energy", "serviced-energy"},
		read: func() (counters, error) {
			usage, err := processUsage()

			return counters{usage.interruptWakeups, usage.idleWakeups, usage.billedEnergy, usage.servicedEnergy}, err
		},
	})
}
