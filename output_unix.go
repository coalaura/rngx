//go:build !windows

package main

import (
	"fmt"
	"os"
)

func openExclusive(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
}

func discardUnverified(file *os.File) error {
	return fmt.Errorf("cannot verify output identity, leaving %q untouched", file.Name())
}
