//go:build !windows

package fileio

import (
	"errors"
	"os"
	"syscall"
)

// replaceNoOverwrite atomically moves srcPath to dstPath without replacing an
// existing destination by linking first and unlinking srcPath. On filesystems
// that do not support hard links (such as FAT/exFAT mounts), it falls back to
// an Lstat guard followed by os.Rename.
func replaceNoOverwrite(srcPath, dstPath string) error {
	err := os.Link(srcPath, dstPath)
	if err == nil {
		return os.Remove(srcPath)
	}
	if errors.Is(err, os.ErrExist) {
		return os.ErrExist
	}
	if errors.Is(err, syscall.EXDEV) || errors.Is(err, syscall.EOPNOTSUPP) || errors.Is(err, syscall.EPERM) {
		if _, statErr := os.Lstat(dstPath); statErr == nil {
			return os.ErrExist
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return statErr
		}
		return os.Rename(srcPath, dstPath)
	}
	return err
}
