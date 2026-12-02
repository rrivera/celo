package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// maxCoalesceMessageBytes bounds memory allocated per incoming IPC batch.
	maxCoalesceMessageBytes = 1 << 20
	// maxCoalesceBatchFiles caps the number of file paths accepted from one sibling.
	maxCoalesceBatchFiles = 4096
	// maxCoalesceWorkers bounds concurrent IPC decode workers so one slow client
	// cannot stall Accept or exhaust goroutines.
	maxCoalesceWorkers = 16
)

// PipeTransport abstracts OS-specific named-pipe / socket listeners so the
// batch coalescing state machine is cross-platform testable.
type PipeTransport struct {
	// Listen binds the per-action IPC endpoint for the primary instance.
	Listen func(key string) (net.Listener, error)
	// Dial connects a secondary instance to an already-bound primary endpoint.
	Dial func(key string, timeout time.Duration) (net.Conn, error)
}

// validateIPCPath ensures a path received over local IPC is a clean absolute
// path free of control characters or newlines.
func validateIPCPath(p string) bool {
	if p == "" || !filepath.IsAbs(p) {
		return false
	}
	return !strings.ContainsAny(p, "\x00\r\n")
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
			// Fail closed on permission/ownership errors (e.g. a squatted pipe).
			if errors.Is(sendErr, os.ErrPermission) {
				return nil, false, sendErr
			}
			// If primary already closed its pipe before we connected, fall back to processing locally.
			return dedupePaths(files), true, nil
		}
		return nil, false, nil
	}

	incoming := make(chan []string, 32)
	stopAccept := make(chan struct{})
	sem := make(chan struct{}, maxCoalesceWorkers)

	var acceptWg, workerWg sync.WaitGroup
	acceptWg.Go(func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			select {
			case sem <- struct{}{}:
			case <-stopAccept:
				_ = conn.Close()
				return
			case <-ctx.Done():
				_ = conn.Close()
				return
			}
			workerWg.Go(func() {
				defer func() {
					<-sem
					_ = conn.Close()
				}()
				var rawBatch []string
				_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
				dec := json.NewDecoder(io.LimitReader(conn, maxCoalesceMessageBytes))
				if err := dec.Decode(&rawBatch); err != nil || len(rawBatch) == 0 {
					return
				}
				if len(rawBatch) > maxCoalesceBatchFiles {
					rawBatch = rawBatch[:maxCoalesceBatchFiles]
				}
				valid := make([]string, 0, len(rawBatch))
				for _, p := range rawBatch {
					if validateIPCPath(p) {
						valid = append(valid, p)
					}
				}
				if len(valid) == 0 {
					return
				}
				select {
				case incoming <- valid:
				case <-stopAccept:
				case <-ctx.Done():
				}
			})
		}
	})

	collected := slices.Clone(files)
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

	// Signal workers before Wait so a full incoming channel can never deadlock.
	close(stopAccept)
	_ = ln.Close()
	acceptWg.Wait()
	workerWg.Wait()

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
			if errors.Is(err, os.ErrPermission) {
				return err
			}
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

// dedupePaths removes duplicate paths after filepath.Clean (case-folded on
// Windows) while preserving order.
func dedupePaths(paths []string) []string {
	seen := make(map[string]struct{}, len(paths))
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		clean := filepath.Clean(p)
		if runtime.GOOS == "windows" {
			clean = strings.ToLower(clean)
		}
		if _, ok := seen[clean]; ok {
			continue
		}
		seen[clean] = struct{}{}
		out = append(out, p)
	}
	return out
}
