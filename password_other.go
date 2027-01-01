//go:build !linux && !windows

package main

func excludeFromDump([]byte) error {
	return nil
}
