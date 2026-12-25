package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

func openExclusive(path string) (*os.File, error) {
	if !filepath.IsLocal(filepath.Base(path)) || strings.Contains(path[len(filepath.VolumeName(path)):], ":") {
		return nil, &os.PathError{Op: "create", Path: path, Err: os.ErrInvalid}
	}

	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}

	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}

	// Protect the DACL at creation so permissive directory ACEs never apply.
	sid := user.User.Sid.String()

	descriptor, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;;FA;;;" + sid + ")")
	if err != nil {
		return nil, err
	}

	attributes := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: descriptor}

	access := uint32(windows.GENERIC_WRITE | windows.FILE_READ_ATTRIBUTES | windows.READ_CONTROL | windows.DELETE)

	handle, err := windows.CreateFile(name, access, 0, &attributes, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &os.PathError{Op: "create", Path: path, Err: err}
	}

	// Filesystems without persistent ACLs can ignore the supplied descriptor.
	err = checkOwnerACL(handle, user.User.Sid)
	if err != nil {
		return nil, errors.Join(err, deleteOnClose(handle), windows.CloseHandle(handle))
	}

	return os.NewFile(uintptr(handle), path), nil
}

func discardUnverified(file *os.File) error {
	err := deleteOnClose(windows.Handle(file.Fd()))
	if err != nil {
		return &os.PathError{Op: "delete on close", Path: file.Name(), Err: err}
	}

	return nil
}

func deleteOnClose(handle windows.Handle) error {
	remove := byte(1)

	return windows.SetFileInformationByHandle(handle, windows.FileDispositionInfo, &remove, 1)
}

func checkOwnerACL(handle windows.Handle, user *windows.SID) error {
	descriptor, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}

	owner, _, err := descriptor.Owner()
	if err != nil || owner == nil || !owner.Equals(user) {
		return errors.New("file owner does not match the current user")
	}

	control, _, err := descriptor.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		return errors.New("file ACL is not protected against inheritance")
	}

	acl, _, err := descriptor.DACL()
	if err != nil || acl == nil || acl.AceCount != 1 {
		return errors.New("expected an owner-only file ACL")
	}

	var entry *windows.ACCESS_ALLOWED_ACE

	err = windows.GetAce(acl, 0, &entry)
	if err != nil || entry.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || entry.Header.AceFlags != 0 {
		return errors.New("invalid file access entry")
	}

	// SidStart is the first DWORD of the inline, variable-length SID.
	trustee := (*windows.SID)(unsafe.Pointer(&entry.SidStart))
	if !trustee.Equals(user) {
		return errors.New("file ACL grants access to a different user")
	}

	return nil
}
