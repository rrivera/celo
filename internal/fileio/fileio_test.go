package fileio

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestAtomicWriteErrorAndCancelCleanup(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "existing.bin")
	if err := os.WriteFile(dst, []byte("original"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Write failure must not clobber existing file and must clean up temp file.
	wantErr := errors.New("boom")
	err := AtomicWrite(t.Context(), dst, 0o644, true, func(w io.Writer) error {
		_, _ = w.Write([]byte("partial"))
		return wantErr
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("got %v, want %v", err, wantErr)
	}
	got, _ := os.ReadFile(dst)
	if string(got) != "original" {
		t.Fatalf("existing file mutated: %q", string(got))
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".celo-tmp-") {
			t.Fatalf("leftover temp file: %s", e.Name())
		}
	}

	// Context cancellation also cleans up temp file.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := AtomicWrite(ctx, dst, 0o644, true, func(w io.Writer) error {
		return ctx.Err()
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled AtomicWrite: got %v, want context.Canceled", err)
	}

	// overwrite=false refuses existing destination.
	if err := AtomicWrite(t.Context(), dst, 0o644, false, func(w io.Writer) error {
		_, err := w.Write([]byte("new"))
		return err
	}); !errors.Is(err, os.ErrExist) {
		t.Fatalf("overwrite=false: got %v, want os.ErrExist", err)
	}

	// Temp file must stay 0600 during writeFn and receive final perm only after success.
	if runtime.GOOS != "windows" {
		if err := AtomicWrite(t.Context(), dst, 0o644, true, func(w io.Writer) error {
			f, ok := w.(*os.File)
			if !ok {
				t.Fatalf("expected *os.File writer")
			}
			fi, err := f.Stat()
			if err != nil {
				return err
			}
			if perm := fi.Mode().Perm(); perm != 0o600 {
				t.Fatalf("temp file perm during stream = %04o, want 0600", perm)
			}
			_, err = w.Write([]byte("replaced"))
			return err
		}); err != nil {
			t.Fatalf("overwrite=true: %v", err)
		}
		fi, err := os.Stat(dst)
		if err != nil || fi.Mode().Perm() != 0o644 {
			t.Fatalf("final perm = %v (err=%v), want 0644", fi.Mode().Perm(), err)
		}
	} else {
		if err := AtomicWrite(t.Context(), dst, 0o644, true, func(w io.Writer) error {
			_, err := w.Write([]byte("replaced"))
			return err
		}); err != nil {
			t.Fatalf("overwrite=true: %v", err)
		}
	}
	got, _ = os.ReadFile(dst)
	if string(got) != "replaced" {
		t.Fatalf("got %q, want replaced", string(got))
	}
}

func TestReplaceFileNoOverwriteAndLstatRegular(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src.bin")
	dst := filepath.Join(dir, "dst.bin")
	if err := os.WriteFile(src, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := ReplaceFile(src, dst, false); !errors.Is(err, os.ErrExist) {
		t.Fatalf("ReplaceFile(overwrite=false): got %v, want os.ErrExist", err)
	}
	if got, _ := os.ReadFile(dst); string(got) != "old" {
		t.Fatalf("dst clobbered: %q", string(got))
	}

	if _, err := LstatRegular(dir); !errors.Is(err, ErrIsDir) {
		t.Fatalf("LstatRegular(dir): got %v, want ErrIsDir", err)
	}
	if runtime.GOOS != "windows" {
		link := filepath.Join(dir, "link.bin")
		if err := os.Symlink(src, link); err == nil {
			if _, err := LstatRegular(link); !errors.Is(err, ErrIrregular) {
				t.Fatalf("LstatRegular(symlink): got %v, want ErrIrregular", err)
			}
		}
	}
}

func TestOutputPathHelpersAndValidateExtension(t *testing.T) {
	if got := OutputPathForAddExt("a/b.txt", "celo"); got != "a/b.txt.celo" {
		t.Fatalf("AddExt = %q", got)
	}
	if got := OutputPathForAddExt("a/b.txt", ".celob"); got != "a/b.txt.celob" {
		t.Fatalf("AddExt dot = %q", got)
	}
	if got := OutputPathForAddExt("a/b.txt", ""); got != "a/b.txt" {
		t.Fatalf("AddExt empty = %q", got)
	}
	if got := OutputPathForStripExt("a/b.txt.celo", "celo"); got != filepath.Join("a", "b.txt") {
		t.Fatalf("StripExt = %q", got)
	}
	// Hidden file named ".celo" in a subdirectory must NOT become "dir/".
	hidden := filepath.Join("dir", ".celo")
	if got := OutputPathForStripExt(hidden, "celo"); got != hidden {
		t.Fatalf("StripExt hidden = %q, want %q", got, hidden)
	}

	for _, okExt := range []string{"", "celo", ".celob", "enc.v2"} {
		if err := ValidateExtension(okExt); err != nil {
			t.Fatalf("ValidateExtension(%q) unexpected err: %v", okExt, err)
		}
	}
	for _, badExt := range []string{".", "..", "../evil", "a/b", `a\b`, "a\x00b", "a\nb"} {
		if err := ValidateExtension(badExt); !errors.Is(err, ErrInvalidExt) {
			t.Fatalf("ValidateExtension(%q) = %v, want ErrInvalidExt", badExt, err)
		}
	}
}

func TestGlobFilesAndResolveInputs(t *testing.T) {
	dir := t.TempDir()
	subDir := filepath.Join(dir, "subdir")
	if err := os.Mkdir(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	f1 := filepath.Join(dir, "a.txt")
	f2 := filepath.Join(dir, "b.celo")
	bracketed := filepath.Join(dir, "Movie [1080p].mp4")
	_ = os.WriteFile(f1, []byte("a"), 0o644)
	_ = os.WriteFile(f2, []byte("b"), 0o644)
	_ = os.WriteFile(bracketed, []byte("mp4"), 0o644)

	got, err := GlobFiles([]string{filepath.Join(dir, "*")}, "")
	if err != nil {
		t.Fatalf("GlobFiles: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("GlobFiles empty exclude = %v, want 3 files (no subdir)", got)
	}

	gotFiltered, err := GlobFiles([]string{filepath.Join(dir, "*")}, "*.celo")
	if err != nil {
		t.Fatalf("GlobFiles filtered: %v", err)
	}
	if len(gotFiltered) != 2 {
		t.Fatalf("GlobFiles filtered = %v, want 2 files", gotFiltered)
	}

	// Literal filename containing brackets must resolve directly without globbing failure.
	resolved, errs := ResolveInputs([]string{bracketed}, "*.celob")
	if len(errs) != 0 || len(resolved) != 1 || resolved[0] != bracketed {
		t.Fatalf("ResolveInputs bracketed = %v errs=%v, want [%s]", resolved, errs, bracketed)
	}

	// Missing literal path and directory must be returned in errs instead of silently matching 0.
	missing := filepath.Join(dir, "does_not_exist.bin")
	resolved2, errs2 := ResolveInputs([]string{missing, subDir, f1, f1}, "")
	if len(resolved2) != 1 || resolved2[0] != f1 {
		t.Fatalf("ResolveInputs dedup = %v, want [%s]", resolved2, f1)
	}
	if len(errs2) != 2 {
		t.Fatalf("ResolveInputs errs = %v (len=%d), want 2 errors (missing + dir)", errs2, len(errs2))
	}
}

func TestCommaSeparatedExcludePatterns(t *testing.T) {
	dir := t.TempDir()
	keep := filepath.Join(dir, "keep.txt")
	skipTmp := filepath.Join(dir, "scratch.tmp")
	skipLog := filepath.Join(dir, "debug.log")
	for _, p := range []string{keep, skipTmp, skipLog} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	resolved, errs := ResolveInputs([]string{filepath.Join(dir, "*")}, "*.tmp, *.log")
	if len(errs) != 0 {
		t.Fatalf("ResolveInputs unexpected errs: %v", errs)
	}
	if len(resolved) != 1 || resolved[0] != keep {
		t.Fatalf("ResolveInputs comma exclude = %v, want [%s]", resolved, keep)
	}

	globbed, err := GlobFiles([]string{filepath.Join(dir, "*")}, "*.tmp, *.log")
	if err != nil {
		t.Fatalf("GlobFiles unexpected err: %v", err)
	}
	if len(globbed) != 1 || globbed[0] != keep {
		t.Fatalf("GlobFiles comma exclude = %v, want [%s]", globbed, keep)
	}
}
