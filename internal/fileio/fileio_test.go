package fileio

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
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

	// overwrite=true replaces atomically.
	if err := AtomicWrite(t.Context(), dst, 0o644, true, func(w io.Writer) error {
		_, err := w.Write([]byte("replaced"))
		return err
	}); err != nil {
		t.Fatalf("overwrite=true: %v", err)
	}
	got, _ = os.ReadFile(dst)
	if string(got) != "replaced" {
		t.Fatalf("got %q, want replaced", string(got))
	}
}

func TestOutputPathHelpers(t *testing.T) {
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
}

func TestGlobFilesExcludesDirectoriesEvenWithoutExcludePattern(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "subdir"), 0o755); err != nil {
		t.Fatal(err)
	}
	f1 := filepath.Join(dir, "a.txt")
	f2 := filepath.Join(dir, "b.celo")
	_ = os.WriteFile(f1, []byte("a"), 0o644)
	_ = os.WriteFile(f2, []byte("b"), 0o644)

	got, err := GlobFiles([]string{filepath.Join(dir, "*")}, "")
	if err != nil {
		t.Fatalf("GlobFiles: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("GlobFiles empty exclude = %v, want 2 files (no subdir)", got)
	}

	gotFiltered, err := GlobFiles([]string{filepath.Join(dir, "*")}, "*.celo")
	if err != nil {
		t.Fatalf("GlobFiles filtered: %v", err)
	}
	if len(gotFiltered) != 1 || gotFiltered[0] != f1 {
		t.Fatalf("GlobFiles filtered = %v, want [%s]", gotFiltered, f1)
	}
}
