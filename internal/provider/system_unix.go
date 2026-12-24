//go:build linux || darwin

package provider

import "golang.org/x/sys/unix"

func (region pages) release() error {
	return unix.Munmap(region)
}

func allocatePages(size int) (pages, error) {
	return unix.Mmap(-1, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON)
}

func processClock() (string, eventReader, bool) {
	return "process CPU ns", func() (uint64, error) {
		var stamp unix.Timespec

		err := unix.ClockGettime(unix.CLOCK_PROCESS_CPUTIME_ID, &stamp)

		return uint64(stamp.Nano()), err
	}, false
}

func (scan *discovery) appendUsage(sources []Source) []Source {
	return scan.appendProbe(sources, &activity{
		name:    "process-activity",
		process: true,
		group:   "cpu-timing",
		method:  "getrusage, faults and context switches",
		labels:  []string{"faults", "switches", "major-faults", "involuntary"},
		read: func() (counters, error) {
			var usage unix.Rusage

			err := unix.Getrusage(unix.RUSAGE_SELF, &usage)

			return counters{uint64(usage.Minflt + usage.Majflt), uint64(usage.Nvcsw + usage.Nivcsw), uint64(usage.Majflt), uint64(usage.Nivcsw)}, err
		},
	})
}
