package main

import (
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"sync"
	"time"
)

const (
	// defaultCoalesceDebounce is the idle window the primary instance waits
	// after the last sibling arrival before closing the pipe and running the batch.
	defaultCoalesceDebounce = 250 * time.Millisecond
	// defaultCoalesceMaxWait caps total coalescing delay when many files are selected.
	defaultCoalesceMaxWait = 1 * time.Second
)

// PipeTransport abstracts OS-specific named-pipe / socket listeners so the
// batch coalescing state machine is cross-platform testable.
type PipeTransport struct {
	// Listen binds the per-action IPC endpoint for the primary instance.
	Listen func(key string) (net.Listener, error)
	// Dial connects a secondary instance to an already-bound primary endpoint.
	Dial func(key string, timeout time.Duration) (net.Conn, error)
}

// CoalesceFiles elects a single primary instance for actionKey. Secondary
// launches forward their file paths over the transport and return isPrimary=false.
func CoalesceFiles(ctx context.Context, actionKey string, files []string, debounce, maxWait time.Duration, tr PipeTransport) ([]string, bool, error) {
	if len(files) == 0 {
		return nil, true, nil
	}
	if tr.Listen == nil || tr.Dial == nil {
		return dedupePaths(files), true, nil
	}

	ln, err := tr.Listen(actionKey)
	if err != nil {
		// Another instance owns the pipe; forward our paths and exit cleanly.
		if sendErr := sendToPrimary(actionKey, files, tr); sendErr != nil {
			// If primary already closed its pipe before we connected, fall back to processing locally.
			return dedupePaths(files), true, nil
		}
		return nil, false, nil
	}

	incoming := make(chan []string, 32)
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			var batch []string
			_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			if err := json.NewDecoder(conn).Decode(&batch); err == nil && len(batch) > 0 {
				select {
				case incoming <- batch:
				case <-ctx.Done():
				}
			}
			_ = conn.Close()
		}
	})

	collected := append([]string(nil), files...)
	debounceTimer := time.NewTimer(debounce)
	maxTimer := time.NewTimer(maxWait)
	defer debounceTimer.Stop()
	defer maxTimer.Stop()

	done := false
	for !done {
		select {
		case batch := <-incoming:
			collected = append(collected, batch...)
			if !debounceTimer.Stop() {
				select {
				case <-debounceTimer.C:
				default:
				}
			}
			debounceTimer.Reset(debounce)
		case <-debounceTimer.C:
			done = true
		case <-maxTimer.C:
			done = true
		case <-ctx.Done():
			done = true
		}
	}

	_ = ln.Close()
	wg.Wait()

	// Drain any messages buffered just before close.
	for {
		select {
		case batch := <-incoming:
			collected = append(collected, batch...)
		default:
			return dedupePaths(collected), true, nil
		}
	}
}

// sendToPrimary dials the primary instance's pipe with short retries (handling
// startup races) and forwards files as a JSON array.
func sendToPrimary(actionKey string, files []string, tr PipeTransport) error {
	var lastErr error
	for range 5 {
		conn, err := tr.Dial(actionKey, 500*time.Millisecond)
		if err != nil {
			lastErr = err
			time.Sleep(20 * time.Millisecond)
			continue
		}
		_ = conn.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
		encErr := json.NewEncoder(conn).Encode(files)
		closeErr := conn.Close()
		if encErr != nil {
			return encErr
		}
		return closeErr
	}
	return lastErr
}

// dedupePaths removes duplicate paths after filepath.Clean while preserving order.
func dedupePaths(paths []string) []string {
	seen := make(map[string]struct{}, len(paths))
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		clean := filepath.Clean(p)
		if _, ok := seen[clean]; ok {
			continue
		}
		seen[clean] = struct{}{}
		out = append(out, p)
	}
	return out
}
