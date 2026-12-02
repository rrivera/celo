package main

import (
	"bytes"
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
	// encrypt -phrase overrides CELO_KEY_FILE
	if code := Run(t.Context(), []string{"encrypt", "-phrase", "-nc", phraseFile}, envWithKey, &stdout, &stderr, passReader); code != 0 {
		t.Fatalf("encrypt -phrase code=%d stderr=%s", code, stderr.String())
	}
	if promptCalls != 1 {
		t.Fatalf("expected 1 prompt call, got %d", promptCalls)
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
