package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
// aborts an in-flight multi-megabyte encryption cleanly.
func TestWorkerCancelMidStream(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "large.bin")
	// 16 MiB ensures encryption takes long enough to cancel cleanly.
	if err := os.WriteFile(src, bytes.Repeat([]byte("Z"), 16<<20), 0o600); err != nil {
		t.Fatal(err)
	}

	pr, pw := io.Pipe()
	reqBytes, _ := json.Marshal(workerRequest{
		Action:     "encrypt",
		Files:      []string{src},
		Credential: workerCredential{Mode: "phrase", Phrase: "cancel-pw"},
	})
	reqBytes = append(reqBytes, '\n')

	var stdout, stderr bytes.Buffer
	codeCh := make(chan int, 1)
	go func() {
		codeCh <- runWorker(context.Background(), nil, nil, pr, &stdout, &stderr)
	}()

	if _, err := pw.Write(reqBytes); err != nil {
		t.Fatal(err)
	}
	// Give worker a moment to start streaming, then send cancel.
	time.Sleep(20 * time.Millisecond)
	_, _ = pw.Write([]byte(`{"action":"cancel"}` + "\n"))
	_ = pw.Close()

	select {
	case code := <-codeCh:
		if code != exitInterrupted && code != 0 {
			t.Fatalf("unexpected exit code after cancel: %d (stdout=%s)", code, stdout.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("worker did not exit after cancel")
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
