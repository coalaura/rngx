//go:build !windows

package generator

import (
	"syscall"
	"testing"
	"time"
)

func processCPU(b *testing.B) time.Duration {
	var usage syscall.Rusage

	err := syscall.Getrusage(syscall.RUSAGE_SELF, &usage)
	if err != nil {
		b.Fatal(err)
	}

	return time.Duration(usage.Utime.Nano() + usage.Stime.Nano())
}
