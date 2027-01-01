//go:build !windows

package pages

import "golang.org/x/sys/unix"

func (region Region) Release() error {
	return unix.Munmap(region)
}

func Allocate(size int) (Region, error) {
	return unix.Mmap(-1, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON)
}
