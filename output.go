package main

import (
	"errors"
	"fmt"
	"os"
	"runtime"
)

type createdFile struct {
	file *os.File
	info os.FileInfo
}

type outputs struct {
	files [2]createdFile
}

func (out *outputs) create(path string) (*os.File, error) {
	return out.createWithStat(path, (*os.File).Stat)
}

func (out *outputs) createWithStat(path string, stat func(*os.File) (os.FileInfo, error)) (*os.File, error) {
	file, err := openExclusive(path)
	if err != nil {
		return nil, err
	}

	info, err := stat(file)
	if err != nil {
		// Retry on the open handle only to establish identity for cleanup.
		var retryErr error

		info, retryErr = stat(file)
		if retryErr != nil {
			return nil, errors.Join(err, retryErr, discardUnverified(file), file.Close())
		}
	}

	index := 0

	if out.files[0].file != nil {
		index++
	}

	out.files[index] = createdFile{file: file, info: info}

	if err != nil {
		return nil, err
	}

	if !info.Mode().IsRegular() || runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("cannot create an owner-only regular file at %q", path)
	}

	return file, nil
}

// Check both close results. Only clean up names that still identify files
// we created. As with creation, the parent directory must be trusted.
func (out *outputs) finish(result *error) {
	for _, created := range out.files {
		if created.file == nil {
			continue
		}

		err := created.file.Close()
		if err != nil {
			*result = errors.Join(*result, err)
		}
	}

	if *result == nil {
		return
	}

	for _, created := range out.files {
		if created.file == nil {
			continue
		}

		path := created.file.Name()

		current, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}

		if err == nil && !os.SameFile(created.info, current) {
			err = fmt.Errorf("output replaced, leaving %q untouched", path)
		}

		if err == nil {
			err = os.Remove(path)
		}

		if err != nil {
			*result = errors.Join(*result, err)
		}
	}
}
