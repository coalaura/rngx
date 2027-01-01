package pages

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var allocateMemory = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtAllocateVirtualMemory")

func (region Region) Release() error {
	return windows.VirtualFree(uintptr(unsafe.Pointer(&region[0])), 0, windows.MEM_RELEASE)
}

func Allocate(size int) (Region, error) {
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
