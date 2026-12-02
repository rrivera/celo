package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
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

	// Launch 40 concurrent sibling invocations (>32 incoming channel capacity)
	// to verify coalescing never deadlocks under burst load.
	const count = 40
	var (
		mu             sync.Mutex
		primaryCount   int
		primaryFiles   []string
		secondaryCount int
		errs           []error
	)

	var wg sync.WaitGroup
	for i := range count {
		file := filepath.Join(t.TempDir(), fmt.Sprintf("file-%02d.bin", i))
		wg.Go(func() {
			batch, isPrimary, err := CoalesceFiles(t.Context(), "encrypt-rm", []string{file}, 150*time.Millisecond, 2*time.Second, tr)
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
		t.Fatalf("primaryFiles len = %d, want %d", len(primaryFiles), count)
	}
}

func TestCoalesceFilesValidationAndPermissionFailClosed(t *testing.T) {
	// 1. Dial returning os.ErrPermission (squatted pipe) must fail closed without local fallback.
	trDenied := PipeTransport{
		Listen: func(_ string) (net.Listener, error) {
			return nil, os.ErrExist
		},
		Dial: func(_ string, _ time.Duration) (net.Conn, error) {
			return nil, os.ErrPermission
		},
	}
	_, isPrimary, err := CoalesceFiles(t.Context(), "encrypt", []string{"/tmp/a.txt"}, 50*time.Millisecond, 200*time.Millisecond, trDenied)
	if !errors.Is(err, os.ErrPermission) || isPrimary {
		t.Fatalf("denied dial = (isPrimary=%v, err=%v), want (false, os.ErrPermission)", isPrimary, err)
	}

	// 2. Relative, empty, and newline-injected IPC paths are rejected by the primary.
	sockPath := filepath.Join(t.TempDir(), "validate.sock")
	tr := PipeTransport{
		Listen: func(_ string) (net.Listener, error) {
			return net.Listen("unix", sockPath)
		},
		Dial: func(_ string, timeout time.Duration) (net.Conn, error) {
			return net.DialTimeout("unix", sockPath, timeout)
		},
	}

	primaryFile := filepath.Join(t.TempDir(), "primary.bin")
	validSibling := filepath.Join(t.TempDir(), "sibling.bin")

	doneCh := make(chan []string, 1)
	go func() {
		batch, _, _ := CoalesceFiles(t.Context(), "encrypt", []string{primaryFile}, 120*time.Millisecond, 1*time.Second, tr)
		doneCh <- batch
	}()

	var conn net.Conn
	for range 20 {
		var err error
		conn, err = net.DialTimeout("unix", sockPath, 100*time.Millisecond)
		if err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if conn == nil {
		t.Fatal("failed to connect to coalesce socket")
	}
	payload := []string{"", "relative/path.txt", "/tmp/bad\nline.txt", validSibling}
	_ = json.NewEncoder(conn).Encode(payload)
	_ = conn.Close()

	got := <-doneCh
	slices.Sort(got)
	want := []string{primaryFile, validSibling}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("filtered batch = %v, want %v", got, want)
	}
}
