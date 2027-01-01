package main

import "golang.org/x/sys/unix"

func excludeFromDump(buffers []byte) error {
	return unix.Madvise(buffers, unix.MADV_DONTDUMP)
}
