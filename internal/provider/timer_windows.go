package provider

import (
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const timerName = "QPC ns"

var (
	queryCounter = kernel.NewProc("QueryPerformanceCounter")
	frequency    = performanceValue(kernel.NewProc("QueryPerformanceFrequency"))
	firstTick    = performanceValue(queryCounter)
	timerOrigin  = time.Now()
)

func performanceValue(proc *windows.LazyProc) int64 {
	var ticks int64

	// SyscallN keeps the synchronous output on the stack. LazyProc.Call
	// forces a heap allocation for every assessment timestamp.
	ok, _, _ := syscall.SyscallN(proc.Addr(), uintptr(unsafe.Pointer(&ticks)))
	if ok == 0 {
		return 0
	}

	return ticks
}

// Keep deadlines on Go's runtime clock. Only subtract measurements made
// with this clock. Split seconds before converting to avoid uptime overflow.
func measurementNow() time.Time {
	ticks := performanceValue(queryCounter)
	if frequency <= 0 || firstTick <= 0 || ticks < firstTick {
		return timerOrigin
	}

	ticks -= firstTick
	elapsed := ticks/frequency*1e9 + ticks%frequency*1e9/frequency

	return timerOrigin.Add(time.Duration(elapsed))
}
