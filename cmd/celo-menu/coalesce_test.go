package main

import (
	"net"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"
)

func TestCoalesceFilesConcurrentInvocations(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "coalesce.sock")
	tr := PipeTransport{
		Listen: func(_ string) (net.Listener, error) {
			return net.Listen("unix", sockPath)
		},
		Dial: func(_ string, timeout time.Duration) (net.Conn, error) {
			return net.DialTimeout("unix", sockPath, timeout)
		},
	}

	const count = 6
	var (
		mu             sync.Mutex
		primaryCount   int
		primaryFiles   []string
		secondaryCount int
		errs           []error
	)

	var wg sync.WaitGroup
	for i := range count {
		file := filepath.Join("/tmp", "file-"+string(rune('a'+i))+".bin")
		wg.Go(func() {
			batch, isPrimary, err := CoalesceFiles(t.Context(), "encrypt-rm", []string{file}, 120*time.Millisecond, 1*time.Second, tr)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs = append(errs, err)
				return
			}
			if isPrimary {
				primaryCount++
				primaryFiles = batch
			} else {
				secondaryCount++
			}
		})
	}
	wg.Wait()

	if len(errs) > 0 {
		t.Fatalf("coalesce errors: %v", errs)
	}
	if primaryCount != 1 {
		t.Fatalf("primaryCount = %d, want 1", primaryCount)
	}
	if secondaryCount != count-1 {
		t.Fatalf("secondaryCount = %d, want %d", secondaryCount, count-1)
	}
	if len(primaryFiles) != count {
		t.Fatalf("primaryFiles = %v (len=%d), want %d", primaryFiles, len(primaryFiles), count)
	}
	slices.Sort(primaryFiles)
	for i := range count {
		want := filepath.Join("/tmp", "file-"+string(rune('a'+i))+".bin")
		if primaryFiles[i] != want {
			t.Fatalf("primaryFiles[%d] = %q, want %q", i, primaryFiles[i], want)
		}
	}
}
