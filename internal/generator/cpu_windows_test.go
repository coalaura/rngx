package generator

import (
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func processCPU(b *testing.B) time.Duration {
	var (
		created windows.Filetime
		exited  windows.Filetime
		kernel  windows.Filetime
		user    windows.Filetime
	)

	err := windows.GetProcessTimes(windows.CurrentProcess(), &created, &exited, &kernel, &user)
	if err != nil {
		b.Fatal(err)
	}

	// These FILETIMEs are counts of 100 ns units, without an epoch.
	ticks := uint64(kernel.HighDateTime)<<32 | uint64(kernel.LowDateTime)
	ticks += uint64(user.HighDateTime)<<32 | uint64(user.LowDateTime)

	return time.Duration(ticks) * 100
}
