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

// testPipeHub emulates a single-owner named pipe over loopback TCP (127.0.0.1:0).
// Loopback TCP avoids Windows' 108-byte UNIX_PATH_MAX limit on t.TempDir()
// paths and avoids unbuffered net.Pipe() write races when json.Decoder closes
// immediately after reading a JSON array before the trailing newline is flushed.
type testPipeHub struct {
	mu           sync.Mutex
	active       net.Listener
	addr         string
	listenedOnce sync.Once
	listened     chan struct{}
}

// newTestPipeHub creates a loopback IPC hub with a readiness signal channel.
func newTestPipeHub() *testPipeHub {
	return &testPipeHub{listened: make(chan struct{})}
}

// transport returns a PipeTransport wired to this hub's listen and dial methods.
func (h *testPipeHub) transport() PipeTransport {
	return PipeTransport{
		Listen: h.listen,
		Dial:   h.dial,
	}
}

// listen binds an ephemeral loopback listener if no active primary owns the hub.
func (h *testPipeHub) listen(_ string) (net.Listener, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.active != nil {
		return nil, os.ErrExist
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	wrapped := &hubListener{Listener: ln, hub: h}
	h.active = wrapped
	h.addr = ln.Addr().String()
	h.listenedOnce.Do(func() { close(h.listened) })
	return wrapped, nil
}

// dial connects to the active primary listener, returning os.ErrNotExist if none is bound.
func (h *testPipeHub) dial(_ string, timeout time.Duration) (net.Conn, error) {
	h.mu.Lock()
	active := h.active
	addr := h.addr
	h.mu.Unlock()
	if active == nil {
		return nil, os.ErrNotExist
	}
	return net.DialTimeout("tcp", addr, timeout)
}

// hubListener clears the hub's active slot when the primary closes its listener.
type hubListener struct {
	net.Listener
	hub       *testPipeHub
	closeOnce sync.Once
}

func (l *hubListener) Close() error {
	var err error
	l.closeOnce.Do(func() {
		l.hub.mu.Lock()
		if l.hub.active == l {
			l.hub.active = nil
		}
		l.hub.mu.Unlock()
		err = l.Listener.Close()
	})
	return err
}

func TestCoalesceFilesConcurrentInvocations(t *testing.T) {
	tr := newTestPipeHub().transport()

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
	hub := newTestPipeHub()
	tr := hub.transport()

	primaryFile := filepath.Join(t.TempDir(), "primary.bin")
	validSibling := filepath.Join(t.TempDir(), "sibling.bin")

	type coalesceResult struct {
		batch []string
		err   error
	}
	doneCh := make(chan coalesceResult, 1)
	go func() {
		batch, _, err := CoalesceFiles(t.Context(), "encrypt", []string{primaryFile}, 120*time.Millisecond, 1*time.Second, tr)
		doneCh <- coalesceResult{batch: batch, err: err}
	}()

	select {
	case <-hub.listened:
	case <-time.After(1 * time.Second):
		t.Fatal("timed out waiting for coalesce listener")
	}

	conn, err := tr.Dial("encrypt", 500*time.Millisecond)
	if err != nil {
		t.Fatalf("failed to connect to coalesce socket: %v", err)
	}
	payload := []string{"", "relative/path.txt", "/tmp/bad\nline.txt", validSibling}
	if err := json.NewEncoder(conn).Encode(payload); err != nil {
		_ = conn.Close()
		t.Fatalf("failed to encode payload: %v", err)
	}
	_ = conn.Close()

	res := <-doneCh
	if res.err != nil {
		t.Fatalf("CoalesceFiles returned error: %v", res.err)
	}
	got := res.batch
	slices.Sort(got)
	want := []string{primaryFile, validSibling}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("filtered batch = %v, want %v", got, want)
	}
}
