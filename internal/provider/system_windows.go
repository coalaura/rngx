package provider

import (
	"context"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const processorInformation = 11

type processorTimes struct {
	idle, kernel, user, dpc, interrupt uint64
	interrupts                         uint32
	_                                  uint32
}

type processorPower struct {
	number, maximum, current, limit, maxIdle, idle uint32
}

type memoryCounters struct {
	size, faults uint32
	other        [8]uintptr
}

var (
	kernel         = windows.NewLazySystemDLL("kernel32.dll")
	queryCycles    = kernel.NewProc("QueryProcessCycleTime")
	queryMemory    = kernel.NewProc("K32GetProcessMemoryInfo")
	queryPower     = windows.NewLazySystemDLL("powrprof.dll").NewProc("CallNtPowerInformation")
	allocateMemory = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtAllocateVirtualMemory")
)

func (region pages) release() error {
	return windows.VirtualFree(uintptr(unsafe.Pointer(&region[0])), 0, windows.MEM_RELEASE)
}

func allocatePages(size int) (pages, error) {
	err := allocateMemory.Find()
	if err != nil {
		return nil, err
	}

	var address *byte

	length := uintptr(size)

	status, _, _ := syscall.SyscallN(allocateMemory.Addr(), uintptr(windows.CurrentProcess()), uintptr(unsafe.Pointer(&address)), 0, uintptr(unsafe.Pointer(&length)), windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_READWRITE)
	if status != 0 {
		return nil, windows.NTStatus(status)
	}

	return unsafe.Slice(address, size), nil
}

func processClock() (string, eventReader, bool) {
	return "process cycles", processCycles, true
}

func processCycles() (uint64, error) {
	err := queryCycles.Find()
	if err != nil {
		return 0, err
	}

	var cycles uint64

	ok, _, failure := syscall.SyscallN(queryCycles.Addr(), uintptr(windows.CurrentProcess()), uintptr(unsafe.Pointer(&cycles)))
	if ok == 0 {
		return 0, failure
	}

	return cycles, nil
}

func (scan *discovery) appendNative(sources []Source) []Source {
	sources = scan.appendWindowsActivity(sources)

	_, err := processCycles()
	if err == nil {
		sources = append(sources, Source{Name: "process-cycles", Group: "cpu-timing", Kind: Observation, observe: cycleDeltas})
	} else {
		scan.failed("process-cycles", "cpu-timing", err)
	}

	sources = scan.appendProbe(sources, &activity{
		name:    "process-faults",
		process: true,
		group:   "cpu-timing",
		method:  "GetProcessMemoryInfo",
		labels:  []string{"page-faults"},
		read:    processFaults,
	})

	sources = scan.appendProbe(sources, &activity{
		name:   "context-switches",
		group:  "cpu-timing",
		method: "SystemContextSwitchInformation",
		labels: []string{"switches"},
		read:   contextSwitches,
	})

	count := windows.GetActiveProcessorCount(0xffff)
	if count == 0 || count > 1024 {
		scan.failed("interrupts", "cpu-timing", errInitialization)
		scan.failed("processor-power", "cpu-timing", errInitialization)

		return sources
	}

	times := make([]processorTimes, count)

	sources = scan.appendProbe(sources, &activity{
		name:   "interrupts",
		group:  "cpu-timing",
		method: "SystemProcessorPerformanceInformation",
		labels: []string{"interrupts", "dpc-100ns", "irq-100ns", "idle-100ns"},
		read: func() (counters, error) {
			var written uint32

			size := uint32(unsafe.Sizeof(times[0]))

			err := windows.NtQuerySystemInformation(windows.SystemProcessorPerformanceInformation, unsafe.Pointer(&times[0]), count*size, &written)
			if err != nil {
				return counters{}, err
			}

			if written == 0 || written%size != 0 || written > count*size {
				return counters{}, errMeasurement
			}

			var values counters

			for _, processor := range times[:written/size] {
				values[0] += uint64(processor.interrupts)
				values[1] += processor.dpc
				values[2] += processor.interrupt
				values[3] += processor.idle
			}

			return values, nil
		},
	})

	power := make([]processorPower, count)

	return scan.appendProbe(sources, &activity{
		name:   "processor-power",
		group:  "cpu-timing",
		method: "CallNtPowerInformation, aggregate MHz and idle states",
		gauge:  true,
		labels: []string{"MHz", "idle-state"},
		read: func() (counters, error) {
			err := queryPower.Find()
			if err != nil {
				return counters{}, err
			}

			size := uintptr(count) * unsafe.Sizeof(power[0])

			status, _, _ := syscall.SyscallN(queryPower.Addr(), processorInformation, 0, 0, uintptr(unsafe.Pointer(&power[0])), size)
			if status != 0 {
				return counters{}, windows.NTStatus(status)
			}

			var values counters

			for _, processor := range power {
				values[0] += uint64(processor.current)
				values[1] += uint64(processor.idle)
			}

			return values, nil
		},
	})
}

func cycleDeltas(ctx context.Context, result *Result) error {
	defer beginWorkload()()

	result.Method = "QueryProcessCycleTime"

	return eventDeltas(ctx, result, processCycles)
}

func processFaults() (counters, error) {
	err := queryMemory.Find()
	if err != nil {
		return counters{}, err
	}

	var memory memoryCounters

	memory.size = uint32(unsafe.Sizeof(memory))

	ok, _, failure := syscall.SyscallN(queryMemory.Addr(), uintptr(windows.CurrentProcess()), uintptr(unsafe.Pointer(&memory)), uintptr(memory.size))
	if ok == 0 {
		return counters{}, failure
	}

	return counters{uint64(memory.faults)}, nil
}

func contextSwitches() (counters, error) {
	var (
		info    [12]uint32
		written uint32
	)

	err := windows.NtQuerySystemInformation(windows.SystemContextSwitchInformation, unsafe.Pointer(&info), uint32(unsafe.Sizeof(info)), &written)
	if err != nil {
		return counters{}, err
	}

	if written < 4 {
		return counters{}, errMeasurement
	}

	return counters{uint64(info[0])}, nil
}
