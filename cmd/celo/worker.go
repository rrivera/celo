// Package main implements the "celo worker" NDJSON subcommand used by external
// frontends (such as the Rust GPUI desktop app) to drive Celo's Go core without
// duplicating cryptography or binary-format logic.
//
// Wire protocol:
//   - stdin:  One newline-delimited JSON request line, optionally followed by
//     {"action":"cancel"} on a subsequent line to request graceful cancellation.
//     Passphrases travel over stdin rather than CLI arguments or environment
//     variables so they are never exposed in process listings.
//   - stdout: A stream of newline-delimited JSON events ("inspect", "start",
//     "progress", "file_done", "done", "error").
//   - exit:   0 on success, 1 on operation failure, 2 on invalid request,
//     130 (exitInterrupted) when canceled.
package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/rrivera/celo"
	"github.com/rrivera/celo/desktop/menu"
	"github.com/rrivera/celo/internal/fileio"
)

const (
	// maxWorkerInputBytes caps the total stdin budget read by a worker session
	// to bound memory on malformed or oversized requests.
	maxWorkerInputBytes = 4 << 20
	// workerProgressThrottle limits progress event frequency so large files
	// stream smooth updates without flooding stdout or the UI event loop.
	workerProgressThrottle = 50 * time.Millisecond
)

// workerRequest is the single JSON command object sent by the frontend on stdin.
type workerRequest struct {
	// Action selects the operation: "inspect", "encrypt", "decrypt",
	// "obfuscate", "unobfuscate", "keygen", "install-menu", "uninstall-menu",
	// or "version".
	Action string `json:"action"`
	// Files holds the input file paths or glob patterns for file operations.
	Files []string `json:"files,omitempty"`
	// Credential specifies how encryption/decryption keys are derived.
	Credential workerCredential `json:"credential,omitzero"`
	// Options holds per-operation flags mirroring the human-facing CLI.
	Options workerOptions `json:"options,omitzero"`
}

// workerCredential selects the key source for an operation.
type workerCredential struct {
	// Mode is "phrase", "keyfile", "keyless", or "auto" (empty implies "auto").
	Mode string `json:"mode,omitempty"`
	// Phrase carries the UTF-8 passphrase over stdin (never logged or echoed).
	Phrase string `json:"phrase,omitempty"`
	// KeyPath points to a Celo v2 .key file on disk.
	KeyPath string `json:"key_path,omitempty"`
}

// workerOptions mirrors the CLI flags supported by file, keygen, and menu commands.
type workerOptions struct {
	// Overwrite allows replacing an existing destination file.
	Overwrite bool `json:"overwrite,omitzero"`
	// RemoveSource deletes the source file after a successful encrypt/decrypt.
	RemoveSource bool `json:"remove_source,omitzero"`
	// Ext overrides the default file extension when HasCustomExt is true.
	Ext string `json:"ext,omitempty"`
	// HasCustomExt distinguishes an explicit empty Ext (in-place mode) from
	// an omitted Ext (use default .celo / .celob).
	HasCustomExt bool `json:"has_custom_ext,omitzero"`
	// Exclude is an optional glob pattern of filenames to skip.
	Exclude string `json:"exclude,omitempty"`
	// OutputPath sets the destination path for "keygen" (defaults to "celo.key").
	OutputPath string `json:"output_path,omitempty"`
	// MenuBinPath optionally overrides the celo-menu executable path for "install-menu".
	MenuBinPath string `json:"menu_bin_path,omitempty"`
}

// workerInspectFile describes the detected Celo v2 format and key mode of a file.
type workerInspectFile struct {
	// Path is the inspected file path as supplied in the request.
	Path string `json:"path"`
	// Kind is "plain", "encrypted", "obfuscated", or "unknown" on I/O failure.
	Kind string `json:"kind"`
	// KeyMode is "phrase", "keyfile", or "keyless" for Celo-formatted files.
	KeyMode string `json:"key_mode,omitempty"`
	// Size is the file length in bytes from os.Lstat.
	Size int64 `json:"size"`
	// Error holds any stat or header/footer parsing error for this file.
	Error string `json:"error,omitempty"`
}

// workerEvent is a single NDJSON message written to stdout.
type workerEvent struct {
	// Type identifies the event variant: "inspect", "start", "progress",
	// "file_done", "done", or "error".
	Type string `json:"type"`
	// Files carries per-file inspection results for "inspect" events.
	Files []workerInspectFile `json:"files,omitempty"`
	// File is the path currently being processed in a "progress" event.
	File string `json:"file,omitempty"`
	// FileIndex is the 1-based index of File in the active batch.
	FileIndex int `json:"file_index,omitzero"`
	// TotalFiles is the total number of files in the batch ("start" / "progress").
	TotalFiles int `json:"total_files,omitzero"`
	// FileBytes is the cumulative bytes processed for the current file.
	FileBytes int64 `json:"file_bytes,omitzero"`
	// FileTotal is the expected byte length of the current file.
	FileTotal int64 `json:"file_total,omitzero"`
	// OverallBytes is the cumulative bytes processed across the entire batch.
	OverallBytes int64 `json:"overall_bytes,omitzero"`
	// OverallTotal is the sum of regular input file sizes in the batch.
	OverallTotal int64 `json:"overall_total,omitzero"`
	// Input is the source path for a "file_done" event.
	Input string `json:"input,omitempty"`
	// Output is the destination path written for a successful "file_done" event.
	Output string `json:"output,omitempty"`
	// Error describes a per-file failure in "file_done".
	Error string `json:"error,omitempty"`
	// Succeeded lists all output paths produced when "done" is emitted.
	Succeeded []string `json:"succeeded,omitempty"`
	// Failed is the count of files that failed in the batch.
	Failed int `json:"failed,omitzero"`
	// Canceled reports whether the operation stopped due to a cancel request.
	Canceled bool `json:"canceled,omitzero"`
	// Message carries human-readable status text (used by "error", "version", "keygen").
	Message string `json:"message,omitempty"`
	// Targets lists desktop menu integration targets modified by install/uninstall-menu.
	Targets []string `json:"targets,omitempty"`
}

// ndjsonEmitter serializes concurrent workerEvent writes onto stdout and
// notifies onError once if the output pipe breaks so active batches cancel
// cleanly instead of continuing invisibly or terminating mid-write on SIGPIPE.
type ndjsonEmitter struct {
	mu      sync.Mutex
	enc     *json.Encoder
	onError func()
}

// newNDJSONEmitter returns a thread-safe NDJSON writer with HTML escaping
// disabled so file paths and error messages remain readable.
func newNDJSONEmitter(w io.Writer) *ndjsonEmitter {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return &ndjsonEmitter{enc: enc}
}

// setOnError registers a callback invoked once if encoding to stdout fails.
func (e *ndjsonEmitter) setOnError(fn func()) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.onError = fn
}

// emit writes a single JSON line to the underlying writer.
func (e *ndjsonEmitter) emit(ev workerEvent) {
	e.mu.Lock()
	err := e.enc.Encode(ev)
	var errFn func()
	if err != nil && e.onError != nil {
		errFn = e.onError
		e.onError = nil
	}
	e.mu.Unlock()
	if errFn != nil {
		errFn()
	}
}

// runWorker executes a single request read from stdin and streams NDJSON events
// to stdout until the requested action completes or is canceled.
func runWorker(ctx context.Context, args []string, env func(string) string, stdin io.Reader, stdout, _ io.Writer) int {
	// Ignore SIGPIPE so a closed UI stdout pipe returns EPIPE to emit() rather
	// than killing the worker mid-operation without running defers or sealing footers.
	signal.Ignore(syscall.SIGPIPE)

	emit := newNDJSONEmitter(stdout)
	if len(args) > 0 {
		emit.emit(workerEvent{Type: "error", Message: fmt.Sprintf("unexpected worker arguments: %v", args)})
		return 2
	}
	if stdin == nil {
		emit.emit(workerEvent{Type: "error", Message: "stdin is required for worker mode"})
		return 2
	}
	if env == nil {
		env = os.Getenv
	}

	reader := bufio.NewReaderSize(io.LimitReader(stdin, maxWorkerInputBytes), 64*1024)
	rawLine, err := reader.ReadBytes('\n')
	defer clear(rawLine)
	if err != nil && !errors.Is(err, io.EOF) {
		emit.emit(workerEvent{Type: "error", Message: fmt.Sprintf("read worker request: %v", err)})
		return 2
	}
	line := bytes.TrimSpace(rawLine)
	if len(line) == 0 {
		emit.emit(workerEvent{Type: "error", Message: "empty worker request"})
		return 2
	}

	var req workerRequest
	if err := json.Unmarshal(line, &req); err != nil {
		emit.emit(workerEvent{Type: "error", Message: fmt.Sprintf("invalid worker request JSON: %v", err)})
		return 2
	}
	clear(rawLine)

	reqCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	emit.setOnError(cancel)

	// Listen for subsequent {"action":"cancel"} control lines on stdin.
	// Immediate EOF must NOT cancel so single-line piped invocations (e.g. CLI
	// tests or one-shot callers) complete normally.
	go func() {
		for {
			nextRaw, readErr := reader.ReadBytes('\n')
			nextLine := bytes.TrimSpace(nextRaw)
			if len(nextLine) > 0 {
				var ctrl struct {
					Action string `json:"action"`
				}
				if json.Unmarshal(nextLine, &ctrl) == nil && ctrl.Action == "cancel" {
					clear(nextRaw)
					cancel()
					return
				}
			}
			clear(nextRaw)
			if readErr != nil {
				return
			}
		}
	}()

	switch req.Action {
	case "version":
		emit.emit(workerEvent{Type: "done", Message: version})
		return 0
	case "inspect":
		return workerInspect(req, emit)
	case "encrypt":
		return workerEncrypt(reqCtx, req, env, emit)
	case "decrypt":
		return workerDecrypt(reqCtx, req, env, emit)
	case "obfuscate":
		return workerObfuscate(reqCtx, req, env, emit)
	case "unobfuscate":
		return workerUnobfuscate(reqCtx, req, env, emit)
	case "keygen":
		return workerKeygen(req, emit)
	case "install-menu":
		rep, err := menu.Install(menu.Options{MenuBinaryPath: req.Options.MenuBinPath})
		if err != nil {
			emit.emit(workerEvent{Type: "error", Message: err.Error()})
			return 1
		}
		emit.emit(workerEvent{Type: "done", Targets: rep.Targets})
		return 0
	case "uninstall-menu":
		rep, err := menu.Uninstall(menu.Options{})
		if err != nil {
			emit.emit(workerEvent{Type: "error", Message: err.Error()})
			return 1
		}
		emit.emit(workerEvent{Type: "done", Targets: rep.Targets})
		return 0
	default:
		emit.emit(workerEvent{Type: "error", Message: fmt.Sprintf("unknown worker action %q", req.Action)})
		return 2
	}
}

// workerInspect detects each file's Celo v2 kind and required key mode without
// decrypting or modifying any file contents.
func workerInspect(req workerRequest, emit *ndjsonEmitter) int {
	results := make([]workerInspectFile, 0, len(req.Files))
	for _, p := range req.Files {
		item := workerInspectFile{Path: p, Kind: "unknown"}
		fi, err := os.Lstat(p)
		if err != nil {
			item.Error = err.Error()
			results = append(results, item)
			continue
		}
		item.Size = fi.Size()

		kind, err := celo.DetectFileKind(p)
		if err != nil {
			item.Error = err.Error()
			results = append(results, item)
			continue
		}
		switch kind {
		case celo.FileKindEncrypted:
			item.Kind = "encrypted"
			hdr, err := celo.PeekEncryptHeader(p)
			if err != nil {
				item.Error = err.Error()
			} else {
				item.KeyMode = keyModeString(hdr.KeyMode)
			}
		case celo.FileKindObfuscated:
			item.Kind = "obfuscated"
			ftr, err := celo.PeekObfuscateFooter(p)
			if err != nil {
				item.Error = err.Error()
			} else {
				item.KeyMode = keyModeString(ftr.KeyMode)
			}
		default:
			item.Kind = "plain"
		}
		results = append(results, item)
	}
	emit.emit(workerEvent{Type: "inspect", Files: results})
	emit.emit(workerEvent{Type: "done"})
	return 0
}

// keyModeString maps a celo.KeyMode enum to its wire-protocol string.
func keyModeString(m celo.KeyMode) string {
	switch m {
	case celo.KeyModeKeyless:
		return "keyless"
	case celo.KeyModePhrase:
		return "phrase"
	case celo.KeyModeKeyFile:
		return "keyfile"
	default:
		return "unknown"
	}
}

// workerKeygen writes a new 32-byte Celo v2 keyfile at req.Options.OutputPath.
func workerKeygen(req workerRequest, emit *ndjsonEmitter) int {
	outPath := cmp.Or(strings.TrimSpace(req.Options.OutputPath), "celo.key")
	if abs, err := filepath.Abs(outPath); err == nil {
		outPath = abs
	}
	if err := celo.GenerateKeyFile(outPath, req.Options.Overwrite); err != nil {
		emit.emit(workerEvent{Type: "error", Message: err.Error()})
		return 1
	}
	emit.emit(workerEvent{
		Type:      "done",
		Succeeded: []string{outPath},
		Message:   fmt.Sprintf("Keyfile generated: %s", outPath),
	})
	return 0
}

// workerEncrypt validates options, resolves inputs and credentials, and
// streams each file through celo.EncryptFile.
func workerEncrypt(ctx context.Context, req workerRequest, env func(string) string, emit *ndjsonEmitter) int {
	if err := fileio.ValidateExtension(req.Options.Ext); err != nil {
		emit.emit(workerEvent{Type: "error", Message: err.Error()})
		return 2
	}
	files, failed, ok := resolveWorkerInputs(req.Files, req.Options.Exclude, emit)
	if !ok {
		if failed > 0 {
			return 1
		}
		return 0
	}

	cred, err := resolveWorkerForwardCredential(req.Credential, "phrase", env)
	if err != nil {
		emit.emit(workerEvent{Type: "error", Message: err.Error()})
		return 1
	}
	defer cred.Wipe()

	opts := celo.FileOptions{
		Extension:    req.Options.Ext,
		HasCustomExt: req.Options.HasCustomExt,
		Overwrite:    req.Options.Overwrite,
		RemoveSource: req.Options.RemoveSource,
	}
	return runWorkerFileBatch(ctx, files, failed, emit, func(f string, progress celo.ProgressFunc) (string, error) {
		fileOpts := opts
		fileOpts.OnProgress = progress
		return celo.EncryptFile(ctx, f, cred, fileOpts)
	})
}

// workerObfuscate validates options and runs in-place sparse obfuscation on
// all matched files, defaulting to keyless unless a phrase or keyfile is given.
func workerObfuscate(ctx context.Context, req workerRequest, env func(string) string, emit *ndjsonEmitter) int {
	if err := fileio.ValidateExtension(req.Options.Ext); err != nil {
		emit.emit(workerEvent{Type: "error", Message: err.Error()})
		return 2
	}
	files, failed, ok := resolveWorkerInputs(req.Files, req.Options.Exclude, emit)
	if !ok {
		if failed > 0 {
			return 1
		}
		return 0
	}

	cred, err := resolveWorkerForwardCredential(req.Credential, "keyless", env)
	if err != nil {
		emit.emit(workerEvent{Type: "error", Message: err.Error()})
		return 1
	}
	defer cred.Wipe()

	opts := celo.ObfuscateOptions{
		Extension:    req.Options.Ext,
		HasCustomExt: req.Options.HasCustomExt,
		Overwrite:    req.Options.Overwrite,
	}
	return runWorkerFileBatch(ctx, files, failed, emit, func(f string, progress celo.ProgressFunc) (string, error) {
		fileOpts := opts
		fileOpts.OnProgress = progress
		return celo.ObfuscateFile(ctx, f, cred, fileOpts)
	})
}

// workerDecrypt pre-scans each file's CELO v2 header so credentials for each
// detected KeyMode are constructed once per batch, then decrypts all valid files.
func workerDecrypt(ctx context.Context, req workerRequest, env func(string) string, emit *ndjsonEmitter) int {
	if err := fileio.ValidateExtension(req.Options.Ext); err != nil {
		emit.emit(workerEvent{Type: "error", Message: err.Error()})
		return 2
	}
	files, failed, ok := resolveWorkerInputs(req.Files, req.Options.Exclude, emit)
	if !ok {
		if failed > 0 {
			return 1
		}
		return 0
	}

	modes := make(map[string]celo.KeyMode, len(files))
	neededModes := make(map[celo.KeyMode]bool)
	var validFiles []string
	for _, f := range files {
		if ctx.Err() != nil {
			emit.emit(workerEvent{Type: "done", Failed: failed, Canceled: true})
			return exitInterrupted
		}
		hdr, err := celo.PeekEncryptHeader(f)
		if err != nil {
			failed++
			emit.emit(workerEvent{Type: "file_done", Input: f, Error: err.Error()})
			continue
		}
		modes[f] = hdr.KeyMode
		neededModes[hdr.KeyMode] = true
		validFiles = append(validFiles, f)
	}

	creds, credErrs := resolveWorkerBatchCreds(ctx, []celo.KeyMode{celo.KeyModeKeyFile, celo.KeyModePhrase}, neededModes, req.Credential, env)
	defer wipeCredMap(creds)

	opts := celo.FileOptions{
		Extension:    req.Options.Ext,
		HasCustomExt: req.Options.HasCustomExt,
		Overwrite:    req.Options.Overwrite,
		RemoveSource: req.Options.RemoveSource,
	}
	return runWorkerReverseBatch(ctx, validFiles, modes, creds, credErrs, failed, emit, func(f string, c celo.Credential, progress celo.ProgressFunc) (string, error) {
		fileOpts := opts
		fileOpts.OnProgress = progress
		return celo.DecryptFile(ctx, f, c, fileOpts)
	})
}

// workerUnobfuscate pre-scans each file's CLOB v2 footer to determine its
// KeyMode, resolves required credentials once per mode, and reverses obfuscation.
func workerUnobfuscate(ctx context.Context, req workerRequest, env func(string) string, emit *ndjsonEmitter) int {
	if err := fileio.ValidateExtension(req.Options.Ext); err != nil {
		emit.emit(workerEvent{Type: "error", Message: err.Error()})
		return 2
	}
	files, failed, ok := resolveWorkerInputs(req.Files, req.Options.Exclude, emit)
	if !ok {
		if failed > 0 {
			return 1
		}
		return 0
	}

	modes := make(map[string]celo.KeyMode, len(files))
	neededModes := make(map[celo.KeyMode]bool)
	var validFiles []string
	for _, f := range files {
		if ctx.Err() != nil {
			emit.emit(workerEvent{Type: "done", Failed: failed, Canceled: true})
			return exitInterrupted
		}
		ftr, err := celo.PeekObfuscateFooter(f)
		if err != nil {
			failed++
			emit.emit(workerEvent{Type: "file_done", Input: f, Error: err.Error()})
			continue
		}
		modes[f] = ftr.KeyMode
		neededModes[ftr.KeyMode] = true
		validFiles = append(validFiles, f)
	}

	creds, credErrs := resolveWorkerBatchCreds(ctx, []celo.KeyMode{celo.KeyModeKeyless, celo.KeyModeKeyFile, celo.KeyModePhrase}, neededModes, req.Credential, env)
	defer wipeCredMap(creds)

	opts := celo.ObfuscateOptions{
		Extension:    req.Options.Ext,
		HasCustomExt: req.Options.HasCustomExt,
		Overwrite:    req.Options.Overwrite,
	}
	return runWorkerReverseBatch(ctx, validFiles, modes, creds, credErrs, failed, emit, func(f string, c celo.Credential, progress celo.ProgressFunc) (string, error) {
		fileOpts := opts
		fileOpts.OnProgress = progress
		return celo.UnobfuscateFile(ctx, f, c, fileOpts)
	})
}

// resolveWorkerInputs expands paths/globs with fileio.ResolveInputs, emits
// per-input errors, and reports whether any runnable files remain.
func resolveWorkerInputs(rawFiles []string, exclude string, emit *ndjsonEmitter) ([]string, int, bool) {
	if len(rawFiles) == 0 {
		emit.emit(workerEvent{Type: "error", Message: "at least one file or glob pattern is required"})
		return nil, 1, false
	}
	files, inputErrs := fileio.ResolveInputs(rawFiles, exclude)
	failed := len(inputErrs)
	for _, err := range inputErrs {
		emit.emit(workerEvent{Type: "file_done", Error: err.Error()})
	}
	if len(files) == 0 {
		if failed > 0 {
			emit.emit(workerEvent{Type: "done", Failed: failed, Message: "no valid input files resolved"})
			return nil, failed, false
		}
		emit.emit(workerEvent{Type: "done", Message: "0 file(s) matched."})
		return nil, 0, false
	}
	return files, failed, true
}

// resolveWorkerForwardCredential builds a Credential for encrypt or obfuscate.
// When mode is empty/"auto", explicit KeyPath or Phrase always take precedence;
// otherwise encrypt falls back to CELO_KEY_FILE -> phrase, while obfuscate
// intentionally defaults to keyless (ignoring CELO_KEY_FILE unless requested).
func resolveWorkerForwardCredential(wc workerCredential, defaultMode string, env func(string) string) (celo.Credential, error) {
	if wc.KeyPath != "" && wc.Phrase != "" {
		return celo.Credential{}, errors.New("credential phrase and key_path are mutually exclusive")
	}

	mode := strings.ToLower(strings.TrimSpace(wc.Mode))
	if mode == "" || mode == "auto" {
		if wc.KeyPath != "" {
			mode = "keyfile"
		} else if wc.Phrase != "" {
			mode = "phrase"
		} else if defaultMode == "phrase" && env("CELO_KEY_FILE") != "" {
			mode = "keyfile"
		} else {
			mode = defaultMode
		}
	}

	switch mode {
	case "keyless":
		if defaultMode == "phrase" {
			return celo.Credential{}, fmt.Errorf("%w: encryption requires passphrase or keyfile", celo.ErrKeyModeMismatch)
		}
		return celo.Keyless(), nil
	case "phrase":
		if wc.Phrase == "" {
			return celo.Credential{}, fmt.Errorf("%w: passphrase is required", celo.ErrMissingCredential)
		}
		raw := []byte(wc.Phrase)
		defer clear(raw)
		return celo.FromPhrase(raw)
	case "keyfile":
		kp := cmp.Or(wc.KeyPath, env("CELO_KEY_FILE"))
		if kp == "" {
			return celo.Credential{}, fmt.Errorf("%w: keyfile path is required", celo.ErrMissingCredential)
		}
		return celo.FromKeyFile(kp)
	default:
		return celo.Credential{}, fmt.Errorf("unsupported credential mode %q", wc.Mode)
	}
}

// resolveWorkerBatchCreds resolves and caches one Credential per needed KeyMode
// in a batch, recording per-mode errors so unaffected files can still proceed.
func resolveWorkerBatchCreds(
	ctx context.Context,
	order []celo.KeyMode,
	needed map[celo.KeyMode]bool,
	wc workerCredential,
	env func(string) string,
) (map[celo.KeyMode]celo.Credential, map[celo.KeyMode]error) {
	creds := make(map[celo.KeyMode]celo.Credential, len(needed))
	credErrs := make(map[celo.KeyMode]error)
	for _, m := range order {
		if !needed[m] || ctx.Err() != nil {
			continue
		}
		c, err := resolveWorkerModeCredential(m, wc, env)
		if err != nil {
			credErrs[m] = err
			continue
		}
		creds[m] = c
	}
	return creds, credErrs
}

// resolveWorkerModeCredential constructs a Credential for a detected file KeyMode,
// rejecting mismatched explicit modes (e.g. passphrase mode on a keyfile-encrypted file).
func resolveWorkerModeCredential(mode celo.KeyMode, wc workerCredential, env func(string) string) (celo.Credential, error) {
	reqMode := strings.ToLower(strings.TrimSpace(wc.Mode))
	switch mode {
	case celo.KeyModeKeyless:
		return celo.Keyless(), nil
	case celo.KeyModePhrase:
		if reqMode == "keyfile" {
			return celo.Credential{}, fmt.Errorf("%w: file requires passphrase, but keyfile mode was selected", celo.ErrKeyModeMismatch)
		}
		if wc.Phrase == "" {
			return celo.Credential{}, fmt.Errorf("%w: passphrase is required", celo.ErrMissingCredential)
		}
		raw := []byte(wc.Phrase)
		defer clear(raw)
		return celo.FromPhrase(raw)
	case celo.KeyModeKeyFile:
		if reqMode == "phrase" {
			return celo.Credential{}, fmt.Errorf("%w: file requires keyfile, but passphrase mode was selected", celo.ErrKeyModeMismatch)
		}
		kp := cmp.Or(wc.KeyPath, env("CELO_KEY_FILE"))
		if kp == "" {
			return celo.Credential{}, fmt.Errorf("%w: keyfile required", celo.ErrMissingCredential)
		}
		return celo.FromKeyFile(kp)
	default:
		return celo.Credential{}, fmt.Errorf("%w: unsupported key mode %s", celo.ErrCorruptHeader, mode)
	}
}

// wipeCredMap zeroes and clears every Credential held for a reverse batch.
func wipeCredMap(creds map[celo.KeyMode]celo.Credential) {
	for k, c := range creds {
		c.Wipe()
		delete(creds, k)
	}
}

// totalRegularFileBytes sums regular file sizes upfront for batch progress totals.
func totalRegularFileBytes(files []string) (int64, []int64) {
	sizes := make([]int64, len(files))
	var total int64
	for i, p := range files {
		if fi, err := os.Lstat(p); err == nil && fi.Mode().IsRegular() {
			sizes[i] = fi.Size()
			total += fi.Size()
		}
	}
	return total, sizes
}

// makeWorkerProgressFunc returns a throttled ProgressFunc that emits at most
// once per workerProgressThrottle while always emitting the final completion
// update and scaling sparse byte totals proportionally onto fileSize.
func makeWorkerProgressFunc(
	emit *ndjsonEmitter,
	file string,
	fileIndex int,
	totalFiles int,
	priorBytes int64,
	fileSize int64,
	overallTotal int64,
) celo.ProgressFunc {
	var lastEmit time.Time
	return func(processed, total int64) {
		if total <= 0 {
			total = fileSize
		}
		if processed < total && !lastEmit.IsZero() && time.Since(lastEmit) < workerProgressThrottle {
			return
		}
		lastEmit = time.Now()

		fileContribution := processed
		if total > 0 && fileSize > 0 && total != fileSize {
			if processed >= total {
				fileContribution = fileSize
			} else {
				fileContribution = min(fileSize, int64((float64(processed)/float64(total))*float64(fileSize)))
			}
		}

		emit.emit(workerEvent{
			Type:         "progress",
			File:         file,
			FileIndex:    fileIndex,
			TotalFiles:   totalFiles,
			FileBytes:    processed,
			FileTotal:    total,
			OverallBytes: priorBytes + fileContribution,
			OverallTotal: overallTotal,
		})
	}
}

// runWorkerFileBatch executes a forward operation (encrypt/obfuscate) across
// files, streaming "start", "progress", "file_done", and "done" events.
func runWorkerFileBatch(
	ctx context.Context,
	files []string,
	failed int,
	emit *ndjsonEmitter,
	op func(file string, progress celo.ProgressFunc) (string, error),
) int {
	overallTotal, sizes := totalRegularFileBytes(files)
	emit.emit(workerEvent{
		Type:         "start",
		TotalFiles:   len(files),
		OverallTotal: overallTotal,
	})

	var (
		succeeded  []string
		priorBytes int64
	)
	for i, f := range files {
		if ctx.Err() != nil {
			emit.emit(workerEvent{Type: "done", Succeeded: succeeded, Failed: failed, Canceled: true})
			return exitInterrupted
		}
		progress := makeWorkerProgressFunc(emit, f, i+1, len(files), priorBytes, sizes[i], overallTotal)
		outPath, err := op(f, progress)
		priorBytes += sizes[i]
		if err != nil {
			if errors.Is(err, context.Canceled) {
				emit.emit(workerEvent{Type: "done", Succeeded: succeeded, Failed: failed, Canceled: true})
				return exitInterrupted
			}
			failed++
			emit.emit(workerEvent{Type: "file_done", Input: f, Error: err.Error()})
			continue
		}
		succeeded = append(succeeded, outPath)
		emit.emit(workerEvent{Type: "file_done", Input: f, Output: outPath})
	}

	emit.emit(workerEvent{Type: "done", Succeeded: succeeded, Failed: failed})
	if failed > 0 {
		return 1
	}
	return 0
}

// runWorkerReverseBatch executes a reverse operation (decrypt/unobfuscate)
// using the per-file KeyMode credential resolved during header/footer pre-scan.
func runWorkerReverseBatch(
	ctx context.Context,
	files []string,
	modes map[string]celo.KeyMode,
	creds map[celo.KeyMode]celo.Credential,
	credErrs map[celo.KeyMode]error,
	failed int,
	emit *ndjsonEmitter,
	op func(file string, cred celo.Credential, progress celo.ProgressFunc) (string, error),
) int {
	overallTotal, sizes := totalRegularFileBytes(files)
	emit.emit(workerEvent{
		Type:         "start",
		TotalFiles:   len(files),
		OverallTotal: overallTotal,
	})

	var (
		succeeded  []string
		priorBytes int64
	)
	for i, f := range files {
		if ctx.Err() != nil {
			emit.emit(workerEvent{Type: "done", Succeeded: succeeded, Failed: failed, Canceled: true})
			return exitInterrupted
		}
		m := modes[f]
		if credErrs[m] != nil {
			failed++
			priorBytes += sizes[i]
			emit.emit(workerEvent{Type: "file_done", Input: f, Error: credErrs[m].Error()})
			continue
		}
		progress := makeWorkerProgressFunc(emit, f, i+1, len(files), priorBytes, sizes[i], overallTotal)
		outPath, err := op(f, creds[m], progress)
		priorBytes += sizes[i]
		if err != nil {
			if errors.Is(err, context.Canceled) {
				emit.emit(workerEvent{Type: "done", Succeeded: succeeded, Failed: failed, Canceled: true})
				return exitInterrupted
			}
			failed++
			emit.emit(workerEvent{Type: "file_done", Input: f, Error: err.Error()})
			continue
		}
		succeeded = append(succeeded, outPath)
		emit.emit(workerEvent{Type: "file_done", Input: f, Output: outPath})
	}

	emit.emit(workerEvent{Type: "done", Succeeded: succeeded, Failed: failed})
	if failed > 0 {
		return 1
	}
	return 0
}
