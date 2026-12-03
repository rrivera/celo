// Package fileio provides cross-platform atomic file writes, Windows-safe
// file replacement, extension helpers, and literal-safe glob expansion.
package fileio

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

var (
	// ErrIsDir indicates the target path is a directory rather than a regular file.
	ErrIsDir = errors.New("path is a directory")
	// ErrIrregular indicates the target path is a symlink, FIFO, socket, or device node.
	ErrIrregular = errors.New("path is not a regular file")
	// ErrInvalidExt indicates an extension contains path separators, traversal, or control characters.
	ErrInvalidExt = errors.New("invalid file extension")
)

// LstatRegular checks path without following symlinks and ensures it is a regular file.
func LstatRegular(path string) (os.FileInfo, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if fi.IsDir() {
		return nil, ErrIsDir
	}
	if !fi.Mode().IsRegular() {
		return nil, ErrIrregular
	}
	return fi, nil
}

// ValidateExtension verifies ext is either empty (explicit in-place mode) or a
// clean filename suffix without path separators, traversal, or control characters.
func ValidateExtension(ext string) error {
	if ext == "" {
		return nil
	}
	if strings.Contains(ext, "..") || strings.ContainsAny(ext, "/\\\x00") {
		return ErrInvalidExt
	}
	trimmed := strings.TrimPrefix(ext, ".")
	if trimmed == "" {
		return ErrInvalidExt
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			return ErrInvalidExt
		}
	}
	return nil
}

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

// ReplaceFile renames srcPath to dstPath, enforcing directory, irregular-target,
// and non-overwriting guards. Both paths must have all open file handles closed
// before calling ReplaceFile.
func ReplaceFile(srcPath, dstPath string, overwrite bool) error {
	if filepath.Clean(srcPath) == filepath.Clean(dstPath) {
		return nil
	}
	if fi, err := os.Lstat(dstPath); err == nil {
		if fi.IsDir() {
			return ErrIsDir
		}
		if !fi.Mode().IsRegular() {
			return ErrIrregular
		}
		if !overwrite {
			return os.ErrExist
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if !overwrite {
		return replaceNoOverwrite(srcPath, dstPath)
	}
	return os.Rename(srcPath, dstPath)
}

// AtomicWrite streams output from writeFn into a 0600 temporary file in dst's
// directory, applies final permissions only after writeFn succeeds, syncs and
// closes it, and moves it to dst. On any error, panic, or context cancellation,
// the temp file is closed and removed while any pre-existing dst is untouched.
func AtomicWrite(ctx context.Context, dst string, perm os.FileMode, overwrite bool, writeFn func(w io.Writer) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	if fi, err := os.Lstat(dst); err == nil {
		if fi.IsDir() {
			return ErrIsDir
		}
		if !fi.Mode().IsRegular() {
			return ErrIrregular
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
	closed := false
	cleanup := true
	defer func() {
		if !closed {
			_ = tmp.Close()
		}
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	writeErr := writeFn(tmp)
	if ctxErr := ctx.Err(); writeErr == nil && ctxErr != nil {
		writeErr = ctxErr
	}
	if writeErr != nil {
		_ = tmp.Close()
		closed = true
		return writeErr
	}

	if runtime.GOOS != "windows" && perm != 0 {
		if err := tmp.Chmod(perm); err != nil {
			_ = tmp.Close()
			closed = true
			return err
		}
	}

	syncErr := tmp.Sync()
	closeErr := tmp.Close()
	closed = true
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

// canonicalKey returns an absolute, OS-appropriate deduplication key for p.
func canonicalKey(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		abs = filepath.Clean(p)
	}
	if runtime.GOOS == "windows" {
		return strings.ToLower(abs)
	}
	return abs
}

// ResolveInputs resolves CLI file arguments and glob patterns into deduplicated
// regular file paths. Arguments that exist literally on disk (including names
// containing '[' or ']') are handled as literal paths rather than glob patterns,
// and missing or invalid literal paths are reported in errs instead of silently
// matching zero files.
func ResolveInputs(patterns []string, exclude string) ([]string, []error) {
	seen := make(map[string]struct{})
	var (
		out  []string
		errs []error
	)

	addIfValid := func(path string) {
		if exclude != "" {
			excluded, err := matchExclude(exclude, path)
			if err != nil {
				errs = append(errs, err)
				return
			}
			if excluded {
				return
			}
		}
		key := canonicalKey(path)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, path)
	}

	for _, pattern := range patterns {
		if fi, err := os.Lstat(pattern); err == nil {
			if fi.IsDir() {
				errs = append(errs, fmt.Errorf("%s: %w", pattern, ErrIsDir))
				continue
			}
			if !fi.Mode().IsRegular() {
				errs = append(errs, fmt.Errorf("%s: %w", pattern, ErrIrregular))
				continue
			}
			addIfValid(pattern)
			continue
		} else if !strings.ContainsAny(pattern, "*?[") {
			errs = append(errs, err)
			continue
		}

		matches, err := filepath.Glob(pattern)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, m := range matches {
			fi, err := os.Lstat(m)
			if err != nil || fi.IsDir() || !fi.Mode().IsRegular() {
				continue
			}
			addIfValid(m)
		}
	}
	return out, errs
}

// GlobFiles expands patterns, filters out directories and irregular files,
// excludes paths matching exclude, and deduplicates results while preserving
// order. Existing literal paths (such as names with brackets) are matched
// directly before falling back to filepath.Glob.
func GlobFiles(patterns []string, exclude string) ([]string, error) {
	seen := make(map[string]struct{})
	var out []string

	addIfIncluded := func(path string) error {
		if exclude != "" {
			excluded, err := matchExclude(exclude, path)
			if err != nil {
				return err
			}
			if excluded {
				return nil
			}
		}
		key := canonicalKey(path)
		if _, ok := seen[key]; ok {
			return nil
		}
		seen[key] = struct{}{}
		out = append(out, path)
		return nil
	}

	for _, pattern := range patterns {
		if fi, err := os.Lstat(pattern); err == nil {
			if fi.IsDir() || !fi.Mode().IsRegular() {
				continue
			}
			if err := addIfIncluded(pattern); err != nil {
				return nil, err
			}
			continue
		}
		matches, err := filepath.Glob(pattern)
		if err != nil {
			return nil, err
		}
		for _, m := range matches {
			fi, err := os.Lstat(m)
			if err != nil || fi.IsDir() || !fi.Mode().IsRegular() {
				continue
			}
			if err := addIfIncluded(m); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// matchExclude matches one or more comma-separated glob patterns against
// path's base filename when a sub-pattern contains no path separator, or
// against the full path otherwise.
func matchExclude(pattern, path string) (bool, error) {
	for raw := range strings.SplitSeq(pattern, ",") {
		sub := strings.TrimSpace(raw)
		if sub == "" {
			continue
		}
		target := path
		if !strings.ContainsRune(sub, filepath.Separator) && !strings.ContainsRune(sub, '/') {
			target = filepath.Base(path)
		}
		matched, err := filepath.Match(sub, target)
		if err != nil {
			return false, err
		}
		if matched {
			return true, nil
		}
	}
	return false, nil
}
