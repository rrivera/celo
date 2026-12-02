package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func makeEnv(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestCLIEndToEndCommandsAndFlags(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "test.key")
	// Filename containing "%" to verify no fmt verb corruption.
	samplePath := filepath.Join(dir, "100%raw.txt")
	orig := []byte("hello celo v2 cli")
	if err := os.WriteFile(samplePath, orig, 0o644); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	// 1. keygen
	if code := Run(t.Context(), []string{"keygen", "-o", keyPath}, makeEnv(nil), &stdout, &stderr, nil); code != 0 {
		t.Fatalf("keygen code=%d stderr=%s", code, stderr.String())
	}

	// 2. encrypt with flags BEFORE file
	stdout.Reset()
	stderr.Reset()
	if code := Run(t.Context(), []string{"e", "-key", keyPath, samplePath}, makeEnv(nil), &stdout, &stderr, nil); code != 0 {
		t.Fatalf("encrypt code=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "100%raw.txt.celo") || strings.Contains(stdout.String(), "%!") {
		t.Fatalf("unexpected encrypt stdout (fmt corruption?): %q", stdout.String())
	}

	// 3. decrypt with flags AFTER file and -ow
	stdout.Reset()
	stderr.Reset()
	encPath := samplePath + ".celo"
	if code := Run(t.Context(), []string{"d", encPath, "-key", keyPath, "-ow"}, makeEnv(nil), &stdout, &stderr, nil); code != 0 {
		t.Fatalf("decrypt code=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "decrypted") {
		t.Fatalf("decrypt stdout should say decrypted, got %q", stdout.String())
	}
	got, _ := os.ReadFile(samplePath)
	if !bytes.Equal(got, orig) {
		t.Fatalf("decrypted mismatch: %q", string(got))
	}

	// 4. CELO_KEY_FILE env precedence + -phrase override + obfuscate still keyless by default.
	envWithKey := makeEnv(map[string]string{"CELO_KEY_FILE": keyPath})

	phraseFile := filepath.Join(dir, "phrase.txt")
	_ = os.WriteFile(phraseFile, []byte("phrase-secret"), 0o644)
	promptCalls := 0
	passReader := func() ([]byte, error) {
		promptCalls++
		return []byte("my-pass"), nil
	}

	stdout.Reset()
	stderr.Reset()
	// encrypt -phrase overrides CELO_KEY_FILE; prompt writes to stderr, not stdout.
	if code := Run(t.Context(), []string{"encrypt", "-phrase", "-nc", phraseFile}, envWithKey, &stdout, &stderr, passReader); code != 0 {
		t.Fatalf("encrypt -phrase code=%d stderr=%s", code, stderr.String())
	}
	if promptCalls != 1 {
		t.Fatalf("expected 1 prompt call, got %d", promptCalls)
	}
	if strings.Contains(stdout.String(), "Enter Phrase:") || !strings.Contains(stderr.String(), "Enter Phrase:") {
		t.Fatalf("prompt should go to stderr, not stdout: stdout=%q stderr=%q", stdout.String(), stderr.String())
	}

	// Mixed-mode decrypt batch: encPath (keyfile) + phraseFile.celo (phrase) with CELO_KEY_FILE set.
	// Should inspect headers, use CELO_KEY_FILE for encPath, and prompt ONCE for phraseFile.celo!
	promptCalls = 0
	stdout.Reset()
	stderr.Reset()
	if code := Run(t.Context(), []string{"decrypt", "-ow", encPath, phraseFile + ".celo"}, envWithKey, &stdout, &stderr, passReader); code != 0 {
		t.Fatalf("mixed decrypt code=%d stderr=%s", code, stderr.String())
	}
	if promptCalls != 1 {
		t.Fatalf("mixed decrypt expected 1 phrase prompt, got %d", promptCalls)
	}

	// Mixed-mode decrypt with missing keyfile still decrypts the passphrase file and exits 1.
	stdout.Reset()
	stderr.Reset()
	if code := Run(t.Context(), []string{"decrypt", "-ow", encPath, phraseFile + ".celo"}, makeEnv(nil), &stdout, &stderr, passReader); code != 1 {
		t.Fatalf("mixed partial failure code=%d, want 1", code)
	}
	if !strings.Contains(stdout.String(), "1 file(s) decrypted. (1 failed)") {
		t.Fatalf("expected partial decrypt summary, got stdout=%q stderr=%q", stdout.String(), stderr.String())
	}

	// Obfuscate with CELO_KEY_FILE set STILL defaults to keyless!
	obfSrc := filepath.Join(dir, "clip.mp4")
	_ = os.WriteFile(obfSrc, []byte("MP4-CONTENT-123456"), 0o644)
	stdout.Reset()
	stderr.Reset()
	if code := Run(t.Context(), []string{"o", obfSrc}, envWithKey, &stdout, &stderr, nil); code != 0 {
		t.Fatalf("obfuscate code=%d stderr=%s", code, stderr.String())
	}
	// Unobfuscate with NO env and NO prompt succeeds because it was keyless!
	stdout.Reset()
	stderr.Reset()
	if code := Run(t.Context(), []string{"u", obfSrc + ".celob"}, makeEnv(nil), &stdout, &stderr, nil); code != 0 {
		t.Fatalf("unobfuscate keyless code=%d stderr=%s", code, stderr.String())
	}

	// 5. Partial batch failure exits 1 and prints per-file errors to stderr.
	badFile := filepath.Join(dir, "not_celo.txt")
	_ = os.WriteFile(badFile, []byte("plain"), 0o644)
	stdout.Reset()
	stderr.Reset()
	if code := Run(t.Context(), []string{"decrypt", "-ow", encPath, badFile}, envWithKey, &stdout, &stderr, nil); code != 1 {
		t.Fatalf("partial batch failure code=%d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "not_celo.txt") {
		t.Fatalf("expected stderr to mention failing file, got %q", stderr.String())
	}

	// 6. Unknown subcommand fails with exit code 2 (no implicit encrypt).
	stdout.Reset()
	stderr.Reset()
	if code := Run(t.Context(), []string{"bogus", samplePath}, makeEnv(nil), &stdout, &stderr, nil); code != 2 {
		t.Fatalf("unknown subcommand code=%d, want 2", code)
	}
}

func TestCLIHardeningEdgeCases(t *testing.T) {
	dir := t.TempDir()
	var stdout, stderr bytes.Buffer

	// 1. keygen rejects unexpected positional arguments with exit code 2.
	if code := Run(t.Context(), []string{"keygen", filepath.Join(dir, "oops.key")}, makeEnv(nil), &stdout, &stderr, nil); code != 2 {
		t.Fatalf("keygen extra arg code=%d, want 2 (stderr=%q)", code, stderr.String())
	}

	// 2. -phrase and -phrase-env together are mutually exclusive (exit code 2).
	stdout.Reset()
	stderr.Reset()
	if code := Run(t.Context(), []string{"e", "-phrase", "-phrase-env", "P", "any.txt"}, makeEnv(map[string]string{"P": "pw"}), &stdout, &stderr, nil); code != 2 {
		t.Fatalf("-phrase + -phrase-env code=%d, want 2", code)
	}

	// 3. Invalid -ext values (bare "." or path traversal) fail with exit code 2.
	for _, badExt := range []string{".", "../bad"} {
		stdout.Reset()
		stderr.Reset()
		if code := Run(t.Context(), []string{"e", "-ext", badExt, "any.txt"}, makeEnv(nil), &stdout, &stderr, nil); code != 2 {
			t.Fatalf("-ext %q code=%d, want 2", badExt, code)
		}
	}

	// 4. Missing literal file exits 1 instead of silently printing 0 files matched with exit 0.
	stdout.Reset()
	stderr.Reset()
	if code := Run(t.Context(), []string{"e", "-phrase-env", "P", filepath.Join(dir, "missing.txt")}, makeEnv(map[string]string{"P": "pw"}), &stdout, &stderr, nil); code != 1 {
		t.Fatalf("missing literal file code=%d, want 1 (stdout=%q stderr=%q)", code, stdout.String(), stderr.String())
	}

	// 5. Literal bracketed filename ("Movie [1080p].mp4") round-trips cleanly.
	movie := filepath.Join(dir, "Movie [1080p].mp4")
	_ = os.WriteFile(movie, []byte("VIDEO-DATA-123456"), 0o644)
	stdout.Reset()
	stderr.Reset()
	if code := Run(t.Context(), []string{"o", movie}, makeEnv(nil), &stdout, &stderr, nil); code != 0 {
		t.Fatalf("obfuscate bracketed code=%d stderr=%s", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := Run(t.Context(), []string{"u", movie + ".celob"}, makeEnv(nil), &stdout, &stderr, nil); code != 0 {
		t.Fatalf("unobfuscate bracketed code=%d stderr=%s", code, stderr.String())
	}

	// 6. "--" after a positional file does not leak "--" as a filename and handles leading '-'.
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(origWD) }()

	_ = os.WriteFile("first.txt", []byte("one"), 0o644)
	_ = os.WriteFile("-second.txt", []byte("two"), 0o644)
	envPass := makeEnv(map[string]string{"CELO_PW": "secret-pass"})
	stdout.Reset()
	stderr.Reset()
	if code := Run(t.Context(), []string{"e", "-phrase-env", "CELO_PW", "first.txt", "--", "-second.txt"}, envPass, &stdout, &stderr, nil); code != 0 {
		t.Fatalf("encrypt with -- code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "2 file(s) encrypted. (0 failed)") {
		t.Fatalf("unexpected stdout with --: %q", stdout.String())
	}

	// 7. Context cancellation exits cleanly with code 130.
	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	stdout.Reset()
	stderr.Reset()
	if code := Run(canceledCtx, []string{"e", "-phrase-env", "CELO_PW", "-ow", "first.txt"}, envPass, &stdout, &stderr, nil); code != exitInterrupted {
		t.Fatalf("canceled batch code=%d, want %d", code, exitInterrupted)
	}
}
