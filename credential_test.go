package celo

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestGenerateAndLoadKeyFile(t *testing.T) {
	dir := t.TempDir()
	kf := filepath.Join(dir, "my.key")

	if err := GenerateKeyFile(kf, false); err != nil {
		t.Fatalf("GenerateKeyFile: %v", err)
	}

	if runtime.GOOS != "windows" {
		fi, err := os.Stat(kf)
		if err != nil {
			t.Fatalf("os.Stat: %v", err)
		}
		if got := fi.Mode().Perm(); got != 0o600 {
			t.Fatalf("perm = %o, want 0600", got)
		}
	}

	if err := GenerateKeyFile(kf, false); !errors.Is(err, ErrDestinationExists) {
		t.Fatalf("expected ErrDestinationExists, got %v", err)
	}

	if err := GenerateKeyFile(kf, true); err != nil {
		t.Fatalf("GenerateKeyFile(overwrite=true): %v", err)
	}

	cred, err := FromKeyFile(kf)
	if err != nil {
		t.Fatalf("FromKeyFile: %v", err)
	}
	if cred.Mode() != KeyModeKeyFile {
		t.Fatalf("mode = %v, want %v", cred.Mode(), KeyModeKeyFile)
	}
	cred.Wipe()
}

func TestParseKeyFileValidation(t *testing.T) {
	validKey := bytes.Repeat([]byte{0x42}, KeySize)
	validB64 := base64.StdEncoding.EncodeToString(validKey)

	got, err := ParseKeyFile([]byte(KeyFilePrefix + validB64 + "\r\n"))
	if err != nil {
		t.Fatalf("ParseKeyFile valid CRLF: %v", err)
	}
	if !bytes.Equal(got, validKey) {
		t.Fatalf("decoded key mismatch")
	}

	cases := []struct {
		name string
		in   string
	}{
		{"bad prefix", "WRONG:" + validB64 + "\n"},
		{"invalid base64", KeyFilePrefix + "!!!not-base64!!!\n"},
		{"too short 31B", KeyFilePrefix + base64.StdEncoding.EncodeToString(make([]byte, 31)) + "\n"},
		{"too long 33B", KeyFilePrefix + base64.StdEncoding.EncodeToString(make([]byte, 33)) + "\n"},
		{"empty", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseKeyFile([]byte(tc.in)); !errors.Is(err, ErrInvalidKeyFile) {
				t.Fatalf("expected ErrInvalidKeyFile, got %v", err)
			}
		})
	}
}

func TestCredentialConstructorsAndKDFValidation(t *testing.T) {
	if _, err := FromPhrase(nil); !errors.Is(err, ErrMissingCredential) {
		t.Fatalf("empty phrase: got %v, want ErrMissingCredential", err)
	}
	if _, err := FromKeyBytes(make([]byte, 16)); !errors.Is(err, ErrInvalidKeyFile) {
		t.Fatalf("short key bytes: got %v, want ErrInvalidKeyFile", err)
	}
	if _, err := FromEmbeddedKey(make([]byte, 16)); !errors.Is(err, ErrInvalidKeyFile) {
		t.Fatalf("short embedded key: got %v, want ErrInvalidKeyFile", err)
	}

	badKDFs := []KDFParams{
		{Time: 0, MemoryKiB: 65536, Threads: 4},
		{Time: 33, MemoryKiB: 65536, Threads: 4},
		{Time: 1, MemoryKiB: 1024, Threads: 4},
		{Time: 1, MemoryKiB: 2 * 1024 * 1024, Threads: 4},
		{Time: 1, MemoryKiB: 65536, Threads: 0},
	}
	for _, p := range badKDFs {
		if err := p.Validate(); !errors.Is(err, ErrCorruptHeader) {
			t.Fatalf("KDF %+v: got %v, want ErrCorruptHeader", p, err)
		}
	}
	if err := DefaultKDFParams().Validate(); err != nil {
		t.Fatalf("DefaultKDFParams().Validate(): %v", err)
	}
}

func TestDeriveKeysAndFileError(t *testing.T) {
	salt := bytes.Repeat([]byte{0x11}, SaltSize)
	kdf := KDFParams{Time: 1, MemoryKiB: 8 * 1024, Threads: 1}

	phraseCred, err := FromPhrase([]byte("correct horse battery staple"))
	if err != nil {
		t.Fatalf("FromPhrase: %v", err)
	}
	defer phraseCred.Wipe()

	k1, err := DeriveEncryptKey(phraseCred, salt, kdf)
	if err != nil {
		t.Fatalf("DeriveEncryptKey(phrase): %v", err)
	}
	k2, err := DeriveEncryptKey(phraseCred, salt, kdf)
	if err != nil {
		t.Fatalf("DeriveEncryptKey(phrase) #2: %v", err)
	}
	if len(k1) != KeySize || !bytes.Equal(k1, k2) {
		t.Fatalf("phrase derived keys not deterministic or wrong length")
	}

	rawKey := bytes.Repeat([]byte{0x22}, KeySize)
	keyCred, err := FromKeyBytes(rawKey)
	if err != nil {
		t.Fatalf("FromKeyBytes: %v", err)
	}
	defer keyCred.Wipe()

	kf1, err := DeriveEncryptKey(keyCred, salt, KDFParams{})
	if err != nil {
		t.Fatalf("DeriveEncryptKey(keyfile): %v", err)
	}
	if len(kf1) != KeySize || bytes.Equal(kf1, k1) {
		t.Fatalf("keyfile derived key unexpected")
	}

	if _, err := DeriveEncryptKey(Keyless(), salt, kdf); !errors.Is(err, ErrKeyModeMismatch) {
		t.Fatalf("Keyless DeriveEncryptKey: got %v, want ErrKeyModeMismatch", err)
	}

	ctr1, mac1, emb, err := DeriveObfuscateKeys(Keyless(), salt, KDFParams{})
	if err != nil {
		t.Fatalf("DeriveObfuscateKeys(keyless): %v", err)
	}
	if len(ctr1) != KeySize || len(mac1) != KeySize || len(emb) != KeySize {
		t.Fatalf("unexpected key lengths: ctr=%d mac=%d emb=%d", len(ctr1), len(mac1), len(emb))
	}
	if bytes.Equal(ctr1, mac1) {
		t.Fatalf("ctrKey and macKey must be domain-separated")
	}

	embCred, err := FromEmbeddedKey(emb)
	if err != nil {
		t.Fatalf("FromEmbeddedKey: %v", err)
	}
	ctr2, mac2, _, err := DeriveObfuscateKeys(embCred, salt, KDFParams{})
	if err != nil {
		t.Fatalf("DeriveObfuscateKeys(embedded): %v", err)
	}
	if !bytes.Equal(ctr1, ctr2) || !bytes.Equal(mac1, mac2) {
		t.Fatalf("re-derived embedded keys do not match")
	}

	wrapped := &FileError{Op: "encrypt", Path: "secret.txt", Err: ErrDestinationExists}
	if fe, ok := errors.AsType[*FileError](wrapped); !ok || fe.Path != "secret.txt" {
		t.Fatalf("errors.AsType[*FileError] failed: %v %v", fe, ok)
	}
	if !errors.Is(wrapped, ErrDestinationExists) {
		t.Fatalf("errors.Is failed to unwrap FileError")
	}
}
