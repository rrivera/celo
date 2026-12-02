package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/rrivera/celo"
	"github.com/rrivera/celo/desktop/dialog"
)

type mockProgress struct {
	mu           sync.Mutex
	maxPct       int
	percentCalls int
	closed       bool
	cancelAtPct  int
	cancelFn     context.CancelFunc
}

func (m *mockProgress) SetPercent(pct int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.percentCalls++
	if pct > m.maxPct {
		m.maxPct = pct
	}
	if m.cancelAtPct > 0 && pct >= m.cancelAtPct && m.cancelFn != nil {
		m.cancelFn()
	}
	return nil
}

func (m *mockProgress) SetText(string) error { return nil }
func (m *mockProgress) Close() error {
	m.mu.Lock()
	m.closed = true
	m.mu.Unlock()
	return nil
}

type mockPrompter struct {
	method        dialog.Method
	password      []byte
	passwordErr   error
	keyFile       string
	keyFileErr    error
	overwriteResp bool
	overwriteErr  error
	cancelAtPct   int

	mu             sync.Mutex
	chooseCalls    int
	passwordCalls  int
	overwriteCalls int
	infoMessages   []string
	errorMessages  []string
	lastProgress   *mockProgress
}

func (m *mockPrompter) Password(title, prompt string) ([]byte, error) {
	m.mu.Lock()
	m.passwordCalls++
	m.mu.Unlock()
	if m.passwordErr != nil {
		return nil, m.passwordErr
	}
	return bytes.Clone(m.password), nil
}

func (m *mockPrompter) ConfirmPassword(title, prompt string) ([]byte, error) {
	return m.Password(title, prompt)
}

func (m *mockPrompter) SelectKeyFile(title string) (string, error) {
	if m.keyFileErr != nil {
		return "", m.keyFileErr
	}
	return m.keyFile, nil
}

func (m *mockPrompter) ChooseCredentialMethod(title string) (dialog.Method, error) {
	m.mu.Lock()
	m.chooseCalls++
	m.mu.Unlock()
	if m.method == 0 {
		return dialog.MethodPassphrase, nil
	}
	return m.method, nil
}

func (m *mockPrompter) ConfirmOverwrite(path string) (bool, error) {
	m.mu.Lock()
	m.overwriteCalls++
	m.mu.Unlock()
	if m.overwriteErr != nil {
		return false, m.overwriteErr
	}
	return m.overwriteResp, nil
}

func (m *mockPrompter) StartProgress(parent context.Context, title, text string) (context.Context, dialog.ProgressHandle, context.CancelFunc, error) {
	ctx, cancel := context.WithCancel(parent)
	mp := &mockProgress{
		cancelAtPct: m.cancelAtPct,
		cancelFn:    cancel,
	}
	m.mu.Lock()
	m.lastProgress = mp
	m.mu.Unlock()
	return ctx, mp, cancel, nil
}

func (m *mockPrompter) NotifyInfo(title, message string) error {
	m.mu.Lock()
	m.infoMessages = append(m.infoMessages, message)
	m.mu.Unlock()
	return nil
}

func (m *mockPrompter) NotifyError(title, message string) error {
	m.mu.Lock()
	m.errorMessages = append(m.errorMessages, message)
	m.mu.Unlock()
	return nil
}

func TestRunMenuActionWorkflowsAndCancel(t *testing.T) {
	dir := t.TempDir()

	// 1. Encrypt (keep source) + Decrypt (delete source) with passphrase.
	f1 := filepath.Join(dir, "note.txt")
	orig := []byte("menu-encrypted-payload")
	_ = os.WriteFile(f1, orig, 0o644)

	ui := &mockPrompter{method: dialog.MethodPassphrase, password: []byte("menu-secret"), overwriteResp: true}
	if err := RunMenuAction(t.Context(), []string{"encrypt", f1}, ui); err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if _, err := os.Stat(f1); err != nil {
		t.Fatalf("encrypt without -rm-source deleted source: %v", err)
	}
	if ui.lastProgress == nil || ui.lastProgress.maxPct != 100 || !ui.lastProgress.closed {
		t.Fatalf("progress not completed/closed: %+v", ui.lastProgress)
	}

	// Decrypt with -rm-source: auto-detects KeyModePhrase (no ChooseCredentialMethod call!), prompts overwrite since note.txt exists.
	uiDec := &mockPrompter{password: []byte("menu-secret"), overwriteResp: true}
	if err := RunMenuAction(t.Context(), []string{"decrypt", "-rm-source", f1 + ".celo"}, uiDec); err != nil {
		t.Fatalf("decrypt -rm-source: %v", err)
	}
	if uiDec.chooseCalls != 0 {
		t.Fatalf("decrypt should auto-detect mode without ChooseCredentialMethod, got %d calls", uiDec.chooseCalls)
	}
	if uiDec.overwriteCalls != 1 {
		t.Fatalf("expected 1 overwrite prompt, got %d", uiDec.overwriteCalls)
	}
	if _, err := os.Stat(f1 + ".celo"); !os.IsNotExist(err) {
		t.Fatalf("decrypt -rm-source did not delete .celo source")
	}
	got, _ := os.ReadFile(f1)
	if !bytes.Equal(got, orig) {
		t.Fatalf("decrypted content mismatch")
	}

	// 2. Encrypt -rm-source with keyfile + overwrite decline skips file.
	kf := filepath.Join(dir, "menu.key")
	if err := celo.GenerateKeyFile(kf, false); err != nil {
		t.Fatal(err)
	}
	f2 := filepath.Join(dir, "photo.jpg")
	_ = os.WriteFile(f2, []byte("JPGDATA"), 0o644)
	_ = os.WriteFile(f2+".celo", []byte("keep-existing"), 0o644)

	uiSkip := &mockPrompter{method: dialog.MethodKeyFile, keyFile: kf, overwriteResp: false}
	if err := RunMenuAction(t.Context(), []string{"encrypt", "-rm-source", f2}, uiSkip); err != nil {
		t.Fatalf("encrypt skip: %v", err)
	}
	existing, _ := os.ReadFile(f2 + ".celo")
	if string(existing) != "keep-existing" {
		t.Fatalf("declined overwrite clobbered existing file")
	}

	// 3. Keyless Obfuscate & Unobfuscate run with zero prompts.
	f3 := filepath.Join(dir, "video.mkv")
	_ = os.WriteFile(f3, []byte("MKV-CONTENT-123456"), 0o644)
	uiObf := &mockPrompter{}
	if err := RunMenuAction(t.Context(), []string{"obfuscate", f3}, uiObf); err != nil {
		t.Fatalf("obfuscate: %v", err)
	}
	if uiObf.chooseCalls != 0 || uiObf.passwordCalls != 0 {
		t.Fatalf("keyless obfuscate should not prompt")
	}
	if err := RunMenuAction(t.Context(), []string{"unobfuscate", f3 + ".celob"}, uiObf); err != nil {
		t.Fatalf("unobfuscate: %v", err)
	}
	if uiObf.passwordCalls != 0 {
		t.Fatalf("keyless unobfuscate should not prompt")
	}

	// 4. Dialog cancellation does NOT call NotifyError and leaves no temp files.
	uiCancelPw := &mockPrompter{method: dialog.MethodPassphrase, passwordErr: dialog.ErrCanceled}
	if err := RunMenuAction(t.Context(), []string{"encrypt", f1}, uiCancelPw); err != nil {
		t.Fatalf("password cancel should return nil cleanly, got %v", err)
	}
	if len(uiCancelPw.errorMessages) != 0 {
		t.Fatalf("password cancel must not call NotifyError, got %v", uiCancelPw.errorMessages)
	}

	// Mid-stream progress dialog cancel cleans up .celo-tmp-* without calling NotifyError.
	big := filepath.Join(dir, "large.bin")
	bigData := make([]byte, 512<<10)
	_, _ = rand.Read(bigData)
	_ = os.WriteFile(big, bigData, 0o644)
	uiCancelProg := &mockPrompter{method: dialog.MethodKeyFile, keyFile: kf, cancelAtPct: 10, overwriteResp: true}
	if err := RunMenuAction(t.Context(), []string{"encrypt", big}, uiCancelProg); err != nil {
		t.Fatalf("mid-stream cancel should return nil cleanly, got %v", err)
	}
	if len(uiCancelProg.errorMessages) != 0 {
		t.Fatalf("mid-stream cancel must not call NotifyError, got %v", uiCancelProg.errorMessages)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".celo-tmp-") {
			t.Fatalf("leftover temp file after progress cancel: %s", e.Name())
		}
	}

	// 5. Progress throttling: encrypting a 10 MiB file (160 chunks) invokes SetPercent <= 102 times.
	multiChunk := filepath.Join(dir, "ten_mb.bin")
	_ = os.WriteFile(multiChunk, make([]byte, 10<<20), 0o644)
	uiThrottle := &mockPrompter{method: dialog.MethodKeyFile, keyFile: kf, overwriteResp: true}
	if err := RunMenuAction(t.Context(), []string{"encrypt", multiChunk}, uiThrottle); err != nil {
		t.Fatalf("encrypt 10MiB: %v", err)
	}
	if uiThrottle.lastProgress.percentCalls > 102 {
		t.Fatalf("SetPercent called %d times on 10 MiB file, expected throttled <= 102", uiThrottle.lastProgress.percentCalls)
	}

	// 6. Batch errors display NotifyError once and return errAlreadyNotified so main exits 1.
	bad := filepath.Join(dir, "plain.txt")
	_ = os.WriteFile(bad, []byte("not encrypted"), 0o644)
	uiErr := &mockPrompter{}
	if err := RunMenuAction(t.Context(), []string{"decrypt", bad}, uiErr); !errors.Is(err, errAlreadyNotified) {
		t.Fatalf("batch decrypt error = %v, want errAlreadyNotified", err)
	}
	if len(uiErr.errorMessages) != 1 {
		t.Fatalf("expected 1 NotifyError popup, got %d", len(uiErr.errorMessages))
	}

	// 7. Canceled context in menuObfuscate / menuUnobfuscate exits cleanly without NotifyError.
	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	uiObfCancel := &mockPrompter{}
	if err := RunMenuAction(canceledCtx, []string{"obfuscate", f3}, uiObfCancel); err != nil {
		t.Fatalf("canceled obfuscate = %v, want nil", err)
	}
	if len(uiObfCancel.errorMessages) != 0 {
		t.Fatalf("canceled obfuscate should not call NotifyError, got %v", uiObfCancel.errorMessages)
	}
}
