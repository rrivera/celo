package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rrivera/celo"
)

// runWorkerHelper executes runWorker synchronously with a single JSON request
// line and returns its exit code along with all parsed NDJSON stdout events.
func runWorkerHelper(t *testing.T, req workerRequest, envMap map[string]string) (int, []workerEvent) {
	t.Helper()
	b, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	b = append(b, '\n')
	var stdout, stderr bytes.Buffer
	env := func(k string) string {
		if envMap == nil {
			return ""
		}
		return envMap[k]
	}
	code := runWorker(t.Context(), nil, env, bytes.NewReader(b), &stdout, &stderr)
	events := parseWorkerEvents(t, stdout.Bytes())
	return code, events
}

// parseWorkerEvents decodes newline-delimited JSON events emitted on stdout.
func parseWorkerEvents(t *testing.T, raw []byte) []workerEvent {
	t.Helper()
	var events []workerEvent
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var ev workerEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("unmarshal worker event %q: %v", line, err)
		}
		events = append(events, ev)
	}
	return events
}

// TestWorkerInspectAllModes verifies that "inspect" accurately classifies plain,
// .celo (phrase/keyfile), and .celob (keyless/phrase) files.
func TestWorkerInspectAllModes(t *testing.T) {
	dir := t.TempDir()
	plainPath := filepath.Join(dir, "plain.txt")
	if err := os.WriteFile(plainPath, []byte("hello world"), 0o600); err != nil {
		t.Fatal(err)
	}

	keyPath := filepath.Join(dir, "test.key")
	code, _ := runWorkerHelper(t, workerRequest{
		Action:  "keygen",
		Options: workerOptions{OutputPath: keyPath},
	}, nil)
	if code != 0 {
		t.Fatalf("keygen code = %d, want 0", code)
	}

	// Encrypt one with phrase and one with keyfile
	phrasePlain := filepath.Join(dir, "p.bin")
	keyPlain := filepath.Join(dir, "k.bin")
	obfKeylessPlain := filepath.Join(dir, "okl.bin")
	obfPhrasePlain := filepath.Join(dir, "op.bin")
	for _, p := range []string{phrasePlain, keyPlain, obfKeylessPlain, obfPhrasePlain} {
		if err := os.WriteFile(p, bytes.Repeat([]byte("A"), 4096), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if code, _ := runWorkerHelper(t, workerRequest{
		Action:     "encrypt",
		Files:      []string{phrasePlain},
		Credential: workerCredential{Mode: "phrase", Phrase: "pw1"},
	}, nil); code != 0 {
		t.Fatalf("encrypt phrase failed: %d", code)
	}
	if code, _ := runWorkerHelper(t, workerRequest{
		Action:     "encrypt",
		Files:      []string{keyPlain},
		Credential: workerCredential{Mode: "keyfile", KeyPath: keyPath},
	}, nil); code != 0 {
		t.Fatalf("encrypt keyfile failed: %d", code)
	}
	if code, _ := runWorkerHelper(t, workerRequest{
		Action: "obfuscate",
		Files:  []string{obfKeylessPlain},
	}, nil); code != 0 {
		t.Fatalf("obfuscate keyless failed: %d", code)
	}
	if code, _ := runWorkerHelper(t, workerRequest{
		Action:     "obfuscate",
		Files:      []string{obfPhrasePlain},
		Credential: workerCredential{Mode: "phrase", Phrase: "pw2"},
	}, nil); code != 0 {
		t.Fatalf("obfuscate phrase failed: %d", code)
	}

	code, events := runWorkerHelper(t, workerRequest{
		Action: "inspect",
		Files: []string{
			plainPath,
			phrasePlain + ".celo",
			keyPlain + ".celo",
			obfKeylessPlain + ".celob",
			obfPhrasePlain + ".celob",
		},
	}, nil)
	if code != 0 {
		t.Fatalf("inspect code = %d, want 0", code)
	}
	if len(events) != 2 || events[0].Type != "inspect" || events[1].Type != "done" {
		t.Fatalf("unexpected events: %+v", events)
	}
	got := events[0].Files
	if len(got) != 5 {
		t.Fatalf("got %d inspect items, want 5", len(got))
	}
	if got[0].Kind != "plain" || got[0].KeyMode != "" {
		t.Errorf("plain item = %+v", got[0])
	}
	if got[1].Kind != "encrypted" || got[1].KeyMode != "phrase" {
		t.Errorf("encrypted phrase item = %+v", got[1])
	}
	if got[2].Kind != "encrypted" || got[2].KeyMode != "keyfile" {
		t.Errorf("encrypted keyfile item = %+v", got[2])
	}
	if got[3].Kind != "obfuscated" || got[3].KeyMode != "keyless" {
		t.Errorf("obfuscated keyless item = %+v", got[3])
	}
	if got[4].Kind != "obfuscated" || got[4].KeyMode != "phrase" {
		t.Errorf("obfuscated phrase item = %+v", got[4])
	}
}

// TestWorkerEncryptDecryptRoundTripAndOptions verifies progress streaming,
// custom extensions (-ext), glob exclusions (-exclude), and -rm-source.
func TestWorkerEncryptDecryptRoundTripAndOptions(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "data.txt")
	ignored := filepath.Join(dir, "skip.log")
	payload := bytes.Repeat([]byte("celo-worker-test-"), 8192)
	if err := os.WriteFile(src, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ignored, []byte("ignored"), 0o600); err != nil {
		t.Fatal(err)
	}

	code, events := runWorkerHelper(t, workerRequest{
		Action:     "encrypt",
		Files:      []string{filepath.Join(dir, "*")},
		Credential: workerCredential{Mode: "phrase", Phrase: "secret-pass"},
		Options: workerOptions{
			Ext:          "enc",
			HasCustomExt: true,
			Exclude:      "*.log",
			RemoveSource: true,
		},
	}, nil)
	if code != 0 {
		t.Fatalf("encrypt code = %d, events=%+v", code, events)
	}

	var sawStart, sawProgress, sawDone bool
	for _, ev := range events {
		switch ev.Type {
		case "start":
			sawStart = true
		case "progress":
			sawProgress = true
		case "done":
			sawDone = true
			if len(ev.Succeeded) != 1 || ev.Succeeded[0] != src+".enc" {
				t.Fatalf("unexpected succeeded: %+v", ev.Succeeded)
			}
		}
	}
	if !sawStart || !sawProgress || !sawDone {
		t.Fatalf("missing expected events: start=%v progress=%v done=%v", sawStart, sawProgress, sawDone)
	}
	if _, err := os.Stat(src); !os.IsNotExist(err) {
		t.Fatalf("source file should have been removed")
	}

	// Decrypt back
	code, events = runWorkerHelper(t, workerRequest{
		Action:     "decrypt",
		Files:      []string{src + ".enc"},
		Credential: workerCredential{Mode: "phrase", Phrase: "secret-pass"},
		Options: workerOptions{
			Ext:          "enc",
			HasCustomExt: true,
			RemoveSource: true,
		},
	}, nil)
	if code != 0 {
		t.Fatalf("decrypt code = %d, events=%+v", code, events)
	}
	got, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("decrypted payload mismatch")
	}
}

// TestWorkerObfuscateUnobfuscateKeyless verifies that obfuscation stays keyless
// by default even when CELO_KEY_FILE is set in the environment.
func TestWorkerObfuscateUnobfuscateKeyless(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "media.bin")
	orig := bytes.Repeat([]byte("M"), 16384)
	if err := os.WriteFile(src, orig, 0o600); err != nil {
		t.Fatal(err)
	}

	// Even with CELO_KEY_FILE set, obfuscate defaults to keyless.
	code, _ := runWorkerHelper(t, workerRequest{
		Action: "obfuscate",
		Files:  []string{src},
	}, map[string]string{"CELO_KEY_FILE": "/nonexistent/key"})
	if code != 0 {
		t.Fatalf("obfuscate failed: %d", code)
	}

	obfPath := src + ".celob"
	code, _ = runWorkerHelper(t, workerRequest{
		Action: "unobfuscate",
		Files:  []string{obfPath},
	}, nil)
	if code != 0 {
		t.Fatalf("unobfuscate failed: %d", code)
	}
	got, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, orig) {
		t.Fatalf("unobfuscated payload mismatch")
	}
}

// TestWorkerCancelMidStream verifies that sending {"action":"cancel"} on stdin
// aborts an in-flight multi-file encryption cleanly with exitInterrupted,
// emits Canceled=true, and removes any temporary files.
func TestWorkerCancelMidStream(t *testing.T) {
	dir := t.TempDir()
	src1 := filepath.Join(dir, "large1.bin")
	src2 := filepath.Join(dir, "large2.bin")
	payload := bytes.Repeat([]byte("Z"), 32<<20)
	for _, p := range []string{src1, src2} {
		if err := os.WriteFile(p, payload, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()

	reqBytes, err := json.Marshal(workerRequest{
		Action:     "encrypt",
		Files:      []string{src1, src2},
		Credential: workerCredential{Mode: "phrase", Phrase: "cancel-pw"},
	})
	if err != nil {
		t.Fatal(err)
	}
	reqBytes = append(reqBytes, '\n')

	var stderr bytes.Buffer
	codeCh := make(chan int, 1)
	go func() {
		defer outW.Close()
		codeCh <- runWorker(t.Context(), nil, nil, inR, outW, &stderr)
	}()

	var (
		events   []workerEvent
		eventsMu sync.Mutex
		started  = make(chan struct{})
		once     sync.Once
		readDone = make(chan struct{})
	)
	go func() {
		defer close(readDone)
		sc := bufio.NewScanner(outR)
		for sc.Scan() {
			var ev workerEvent
			if json.Unmarshal(sc.Bytes(), &ev) == nil {
				eventsMu.Lock()
				events = append(events, ev)
				eventsMu.Unlock()
				if ev.Type == "start" {
					once.Do(func() { close(started) })
				}
			}
		}
	}()

	if _, err := inW.Write(reqBytes); err != nil {
		t.Fatal(err)
	}

	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for worker start event")
	}

	_, _ = inW.Write([]byte(`{"action":"cancel"}` + "\n"))
	_ = inW.Close()

	select {
	case code := <-codeCh:
		<-readDone
		if code != exitInterrupted {
			t.Fatalf("cancel exit code = %d, want %d (events=%+v)", code, exitInterrupted, events)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("worker did not exit after cancel")
	}

	eventsMu.Lock()
	defer eventsMu.Unlock()
	if len(events) == 0 || events[len(events)-1].Type != "done" || !events[len(events)-1].Canceled {
		t.Fatalf("expected terminal done event with Canceled=true, got %+v", events)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".celo-tmp-") {
			t.Fatalf("leftover temporary file after cancel: %s", e.Name())
		}
	}
}

// TestWorkerObfuscateAutoCredentialHonorsPhraseAndKeyfile prevents a silent
// downgrade to keyless mode when Credential.Mode is omitted or "auto" while a
// passphrase or keyfile path is provided, and rejects conflicting credentials.
func TestWorkerObfuscateAutoCredentialHonorsPhraseAndKeyfile(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "auto.key")
	if code, _ := runWorkerHelper(t, workerRequest{
		Action:  "keygen",
		Options: workerOptions{OutputPath: keyPath},
	}, nil); code != 0 {
		t.Fatal("keygen failed")
	}

	phraseFile := filepath.Join(dir, "secret_phrase.bin")
	keyFile := filepath.Join(dir, "secret_key.bin")
	orig := bytes.Repeat([]byte("S"), 8192)
	for _, p := range []string{phraseFile, keyFile} {
		if err := os.WriteFile(p, orig, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Empty mode + Phrase must NOT downgrade to keyless.
	if code, events := runWorkerHelper(t, workerRequest{
		Action:     "obfuscate",
		Files:      []string{phraseFile},
		Credential: workerCredential{Phrase: "auto-phrase"},
	}, nil); code != 0 {
		t.Fatalf("obfuscate auto phrase failed: code=%d events=%+v", code, events)
	}
	ftr1, err := celo.PeekObfuscateFooter(phraseFile + ".celob")
	if err != nil {
		t.Fatal(err)
	}
	if ftr1.KeyMode != celo.KeyModePhrase {
		t.Fatalf("obfuscate with Phrase produced KeyMode=%s, want phrase", ftr1.KeyMode)
	}

	// Explicit "auto" mode + KeyPath must use keyfile mode.
	if code, events := runWorkerHelper(t, workerRequest{
		Action:     "obfuscate",
		Files:      []string{keyFile},
		Credential: workerCredential{Mode: "auto", KeyPath: keyPath},
	}, nil); code != 0 {
		t.Fatalf("obfuscate auto keyfile failed: code=%d events=%+v", code, events)
	}
	ftr2, err := celo.PeekObfuscateFooter(keyFile + ".celob")
	if err != nil {
		t.Fatal(err)
	}
	if ftr2.KeyMode != celo.KeyModeKeyFile {
		t.Fatalf("obfuscate with KeyPath produced KeyMode=%s, want keyfile", ftr2.KeyMode)
	}

	// Conflicting Phrase + KeyPath must fail rather than silently choosing one.
	conflictFile := filepath.Join(dir, "conflict.bin")
	if err := os.WriteFile(conflictFile, orig, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _ := runWorkerHelper(t, workerRequest{
		Action:     "encrypt",
		Files:      []string{conflictFile},
		Credential: workerCredential{Phrase: "pw", KeyPath: keyPath},
	}, nil); code == 0 {
		t.Fatal("expected conflicting Phrase + KeyPath to fail")
	}
}

type failAfterFirstWrite struct {
	mu    sync.Mutex
	calls int
}

func (w *failAfterFirstWrite) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.calls++
	if w.calls > 1 {
		return 0, io.ErrClosedPipe
	}
	return len(p), nil
}

// TestWorkerBrokenStdoutCancelsBatchCleanly verifies that a broken stdout pipe
// cancels the batch context so in-place obfuscation finishes sealing the active
// file without corruption and skips remaining files in the batch.
func TestWorkerBrokenStdoutCancelsBatchCleanly(t *testing.T) {
	dir := t.TempDir()
	f1 := filepath.Join(dir, "first.bin")
	f2 := filepath.Join(dir, "second.bin")
	orig := bytes.Repeat([]byte("B"), 256<<10)
	for _, p := range []string{f1, f2} {
		if err := os.WriteFile(p, orig, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	reqBytes, err := json.Marshal(workerRequest{
		Action: "obfuscate",
		Files:  []string{f1, f2},
	})
	if err != nil {
		t.Fatal(err)
	}
	reqBytes = append(reqBytes, '\n')

	brokenOut := &failAfterFirstWrite{}
	var stderr bytes.Buffer
	code := runWorker(t.Context(), nil, nil, bytes.NewReader(reqBytes), brokenOut, &stderr)
	if code != exitInterrupted {
		t.Fatalf("broken stdout obfuscate code = %d, want %d", code, exitInterrupted)
	}

	// f1 was in progress when progress wrote to broken stdout: it must have
	// finished sealing cleanly so unobfuscating restores exact original bytes.
	if _, err := os.Stat(f1 + ".celob"); err != nil {
		t.Fatalf("expected first file to seal cleanly: %v", err)
	}
	if _, err := celo.UnobfuscateFile(t.Context(), f1+".celob", celo.Keyless(), celo.ObfuscateOptions{}); err != nil {
		t.Fatalf("unobfuscate first file after broken pipe failed: %v", err)
	}
	restored, err := os.ReadFile(f1)
	if err != nil || !bytes.Equal(restored, orig) {
		t.Fatalf("first file corrupted on broken stdout (err=%v)", err)
	}

	// f2 must NOT have been touched because reqCtx canceled after f1.
	if _, err := os.Stat(f2); err != nil {
		t.Fatalf("second file should remain untouched after broken stdout: %v", err)
	}
	if _, err := os.Stat(f2 + ".celob"); !os.IsNotExist(err) {
		t.Fatalf("second file should not have been obfuscated")
	}
}

// TestWorkerKeygenReturnsAbsolutePathAndSparseProgressScales verifies that
// keygen resolves relative output paths to absolute paths and that sparse
// obfuscation scales OverallBytes to match OverallTotal.
func TestWorkerKeygenReturnsAbsolutePathAndSparseProgressScales(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	code, events := runWorkerHelper(t, workerRequest{
		Action:  "keygen",
		Options: workerOptions{OutputPath: "rel.key"},
	}, nil)
	if code != 0 || len(events) != 1 || len(events[0].Succeeded) != 1 {
		t.Fatalf("keygen failed: code=%d events=%+v", code, events)
	}
	if !filepath.IsAbs(events[0].Succeeded[0]) {
		t.Fatalf("keygen Succeeded[0] = %q, want absolute path", events[0].Succeeded[0])
	}

	// 8 MiB file exceeds head+tail (2 MiB), so sparse transformed bytes < 8 MiB.
	big := filepath.Join(dir, "sparse.bin")
	const fullSize = 8 << 20
	if err := os.WriteFile(big, make([]byte, fullSize), 0o600); err != nil {
		t.Fatal(err)
	}
	code, events = runWorkerHelper(t, workerRequest{
		Action: "obfuscate",
		Files:  []string{big},
	}, nil)
	if code != 0 {
		t.Fatalf("sparse obfuscate failed: %d", code)
	}
	var lastProgress workerEvent
	for _, ev := range events {
		if ev.Type == "progress" {
			lastProgress = ev
		}
	}
	if lastProgress.OverallTotal != fullSize || lastProgress.OverallBytes != fullSize {
		t.Fatalf("final sparse progress = %d / %d, want %d / %d", lastProgress.OverallBytes, lastProgress.OverallTotal, fullSize, fullSize)
	}
}

// TestWorkerValidationErrors ensures malformed JSON and invalid extensions
// fail with exit code 2 and emit a structured error event.
func TestWorkerValidationErrors(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := runWorker(t.Context(), nil, nil, strings.NewReader("{bad json\n"), &stdout, &stderr)
	if code != 2 {
		t.Fatalf("invalid json code = %d, want 2", code)
	}
	events := parseWorkerEvents(t, stdout.Bytes())
	if len(events) != 1 || events[0].Type != "error" {
		t.Fatalf("expected single error event, got %+v", events)
	}

	code, events = runWorkerHelper(t, workerRequest{
		Action:     "encrypt",
		Files:      []string{"foo.txt"},
		Credential: workerCredential{Mode: "phrase", Phrase: "pw"},
		Options:    workerOptions{Ext: "../bad", HasCustomExt: true},
	}, nil)
	if code != 2 || len(events) == 0 || events[0].Type != "error" {
		t.Fatalf("invalid ext = (code=%d, events=%+v), want code=2 error", code, events)
	}
}
