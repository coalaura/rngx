package provider

import (
	"context"

	"golang.org/x/sys/unix"
)

const executable = "/proc/self/exe"

// Measure only the cached read path. Do not fall back to blocking I/O,
// modify access times, evict pages, or search for user files to sample.
func appendReadLatency(sources []Source) []Source {
	var stat unix.Stat_t

	err := unix.Stat(executable, &stat)
	if err != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || unix.Major(uint64(stat.Dev)) == 0 {
		return sources
	}

	var filesystem unix.Statfs_t

	err = unix.Statfs(executable, &filesystem)
	if err != nil || (filesystem.Type != unix.EXT4_SUPER_MAGIC && filesystem.Type != unix.XFS_SUPER_MAGIC) {
		return sources
	}

	file, err := openExecutable()
	if err != nil {
		return sources
	}

	defer unix.Close(file)

	if !cachedRead(file, make([]byte, 1)) {
		return sources
	}

	return append(sources, Source{Name: "storage:cached-read", Group: "storage", Kind: Observation, observe: readLatency})
}

func openExecutable() (int, error) {
	return unix.Open(executable, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOATIME, 0)
}

func cachedRead(file int, buffer []byte) bool {
	count, err := unix.Preadv2(file, [][]byte{buffer}, 0, unix.RWF_NOWAIT)

	return err == nil && count == len(buffer)
}

func readLatency(ctx context.Context, result *Result) error {
	err := ctx.Err()
	if err != nil {
		return err
	}

	file, err := openExecutable()
	if err != nil {
		return err
	}

	defer unix.Close(file)

	method, read := counter()
	result.Method = method + ", cached executable preadv2 NOWAIT"

	buffer := make([]byte, 1)

	return measureChecked(ctx, result, read, 128, func() bool {
		return cachedRead(file, buffer)
	})
}
