// Package fileio provides cross-platform atomic file writes, Windows-safe
// file replacement, extension helpers, and directory-excluding glob expansion.
package fileio

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// ErrIsDir indicates the target path is a directory rather than a regular file.
var ErrIsDir = errors.New("path is a directory")

// SamePathOrFile reports whether a and b refer to the same file on disk or
// normalize to the same cleaned path.
func SamePathOrFile(a, b string) bool {
	if filepath.Clean(a) == filepath.Clean(b) {
		return true
	}
	fiA, errA := os.Stat(a)
	fiB, errB := os.Stat(b)
	if errA == nil && errB == nil {
		return os.SameFile(fiA, fiB)
	}
	return false
}

// ReplaceFile renames srcPath to dstPath, enforcing directory and overwrite
// guards. Both paths must have all open file handles closed before calling ReplaceFile.
func ReplaceFile(srcPath, dstPath string, overwrite bool) error {
	if SamePathOrFile(srcPath, dstPath) {
		return nil
	}
	if fi, err := os.Lstat(dstPath); err == nil {
		if fi.IsDir() {
			return ErrIsDir
		}
		if !overwrite {
			return os.ErrExist
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.Rename(srcPath, dstPath)
}

// AtomicWrite streams output from writeFn into a temporary file in dst's
// directory, syncs and closes it, and renames it to dst. On any error or
// context cancellation, the temp file is removed and any pre-existing dst is
// untouched.
func AtomicWrite(ctx context.Context, dst string, perm os.FileMode, overwrite bool, writeFn func(w io.Writer) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	if fi, err := os.Lstat(dst); err == nil {
		if fi.IsDir() {
			return ErrIsDir
		}
		if !overwrite {
			return os.ErrExist
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	dir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dir, ".celo-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if runtime.GOOS != "windows" && perm != 0 {
		_ = tmp.Chmod(perm)
	}

	writeErr := writeFn(tmp)
	if ctxErr := ctx.Err(); writeErr == nil && ctxErr != nil {
		writeErr = ctxErr
	}
	if writeErr != nil {
		_ = tmp.Close()
		return writeErr
	}

	syncErr := tmp.Sync()
	closeErr := tmp.Close()
	if err := errors.Join(syncErr, closeErr); err != nil {
		return err
	}

	if err := ReplaceFile(tmpName, dst, overwrite); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// OutputPathForAddExt appends ext (normalized with a leading dot) to src.
// If ext is empty, src is returned unchanged.
func OutputPathForAddExt(src, ext string) string {
	ext = strings.TrimPrefix(ext, ".")
	if ext == "" {
		return src
	}
	return src + "." + ext
}

// OutputPathForStripExt removes a trailing .ext suffix from the base filename
// of src. If ext is empty or stripping it would produce an empty filename (e.g.
// "dir/.celo"), src is returned unchanged.
func OutputPathForStripExt(src, ext string) string {
	ext = strings.TrimPrefix(ext, ".")
	if ext == "" {
		return src
	}
	dir := filepath.Dir(src)
	base := filepath.Base(src)
	trimmed, ok := strings.CutSuffix(base, "."+ext)
	if !ok || trimmed == "" {
		return src
	}
	if dir == "." && !strings.HasPrefix(src, "."+string(filepath.Separator)) {
		return trimmed
	}
	return filepath.Join(dir, trimmed)
}

// GlobFiles expands patterns, filters out directories (even when exclude is
// empty), excludes paths matching exclude, and deduplicates results while
// preserving order.
func GlobFiles(patterns []string, exclude string) ([]string, error) {
	seen := make(map[string]struct{})
	var out []string

	for _, pattern := range patterns {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			return nil, err
		}
		for _, m := range matches {
			fi, err := os.Stat(m)
			if err != nil || fi.IsDir() {
				continue
			}
			if exclude != "" {
				excluded, err := matchExclude(exclude, m)
				if err != nil {
					return nil, err
				}
				if excluded {
					continue
				}
			}
			clean := filepath.Clean(m)
			if _, ok := seen[clean]; ok {
				continue
			}
			seen[clean] = struct{}{}
			out = append(out, m)
		}
	}
	return out, nil
}

// matchExclude matches pattern against path's base filename when pattern
// contains no path separator, or against the full path otherwise.
func matchExclude(pattern, path string) (bool, error) {
	target := path
	if !strings.ContainsRune(pattern, filepath.Separator) && !strings.ContainsRune(pattern, '/') {
		target = filepath.Base(path)
	}
	return filepath.Match(pattern, target)
}
