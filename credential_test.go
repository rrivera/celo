package celo

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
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

	// Overwriting a pre-existing world-readable file must tighten mode to 0600.
	if runtime.GOOS != "windows" {
		if err := os.Chmod(kf, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := GenerateKeyFile(kf, true); err != nil {
		t.Fatalf("GenerateKeyFile(overwrite=true): %v", err)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(kf)
		if err != nil {
			t.Fatalf("os.Stat after overwrite: %v", err)
		}
		if got := fi.Mode().Perm(); got != 0o600 {
			t.Fatalf("perm after overwrite = %o, want 0600", got)
		}
	}

	cred, err := FromKeyFile(kf)
	if err != nil {
		t.Fatalf("FromKeyFile: %v", err)
	}
	if cred.Mode() != KeyModeKeyFile {
		t.Fatalf("mode = %v, want %v", cred.Mode(), KeyModeKeyFile)
	}
	cred.Wipe()

	// Oversized keyfile must be rejected without unbounded reads.
	huge := filepath.Join(dir, "huge.key")
	if err := os.WriteFile(huge, bytes.Repeat([]byte("A"), maxKeyFileBytes+128), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := FromKeyFile(huge); !errors.Is(err, ErrInvalidKeyFile) {
		t.Fatalf("oversized keyfile: got %v, want ErrInvalidKeyFile", err)
	}

	// Symlink targets must be rejected on both GenerateKeyFile and FromKeyFile.
	if runtime.GOOS != "windows" {
		target := filepath.Join(dir, "target.txt")
		link := filepath.Join(dir, "link.key")
		_ = os.WriteFile(target, []byte("keep"), 0o600)
		if err := os.Symlink(target, link); err == nil {
			if err := GenerateKeyFile(link, true); !errors.Is(err, ErrIrregularFile) {
				t.Fatalf("GenerateKeyFile symlink: got %v, want ErrIrregularFile", err)
			}
			if _, err := FromKeyFile(link); !errors.Is(err, ErrIrregularFile) {
				t.Fatalf("FromKeyFile symlink: got %v, want ErrIrregularFile", err)
			}
			if got, _ := os.ReadFile(target); string(got) != "keep" {
				t.Fatalf("symlink target was modified: %q", string(got))
			}
		}
	}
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
		{"all-zero key", KeyFilePrefix + base64.StdEncoding.EncodeToString(make([]byte, KeySize)) + "\n"},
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
	if _, err := FromPhrase(make([]byte, maxPhraseBytes+1)); !errors.Is(err, ErrInvalidOptions) {
		t.Fatalf("oversized phrase: got %v, want ErrInvalidOptions", err)
	}
	if _, err := FromKeyBytes(make([]byte, 16)); !errors.Is(err, ErrInvalidKeyFile) {
		t.Fatalf("short key bytes: got %v, want ErrInvalidKeyFile", err)
	}
	if _, err := FromKeyBytes(make([]byte, KeySize)); !errors.Is(err, ErrInvalidKeyFile) {
		t.Fatalf("all-zero key bytes: got %v, want ErrInvalidKeyFile", err)
	}
	if _, err := FromEmbeddedKey(make([]byte, 16)); !errors.Is(err, ErrInvalidKeyFile) {
		t.Fatalf("short embedded key: got %v, want ErrInvalidKeyFile", err)
	}
	if _, err := FromEmbeddedKey(make([]byte, KeySize)); !errors.Is(err, ErrInvalidKeyFile) {
		t.Fatalf("all-zero embedded key: got %v, want ErrInvalidKeyFile", err)
	}

	badKDFs := []KDFParams{
		{Time: 0, MemoryKiB: 65536, Threads: 4},
		{Time: 33, MemoryKiB: 65536, Threads: 4},
		{Time: 1, MemoryKiB: 1024, Threads: 4},
		{Time: 1, MemoryKiB: 2 * 1024 * 1024, Threads: 4},
		{Time: 1, MemoryKiB: 65536, Threads: 0},
		{Time: 1, MemoryKiB: 65536, Threads: 65},
	}
	for _, p := range badKDFs {
		if err := p.Validate(); !errors.Is(err, ErrInvalidOptions) {
			t.Fatalf("KDF %+v: got %v, want ErrInvalidOptions", p, err)
		}
	}
	def := DefaultKDFParams()
	if def.Time != 3 || def.MemoryKiB != 64*1024 || def.Threads != 4 {
		t.Fatalf("DefaultKDFParams() = %+v, want {Time:3 MemoryKiB:65536 Threads:4}", def)
	}
	if err := def.Validate(); err != nil {
		t.Fatalf("DefaultKDFParams().Validate(): %v", err)
	}
}

func TestCredentialValueCopyWipeAndRace(t *testing.T) {
	salt := bytes.Repeat([]byte{0x11}, SaltSize)
	orig, err := FromKeyBytes(bytes.Repeat([]byte{0x55}, KeySize))
	if err != nil {
		t.Fatal(err)
	}
	copied := orig
	orig.Wipe()

	// Value copy must be rejected rather than silently deriving under an all-zero key.
	if _, _, err := DeriveEncryptKeys(copied, salt, KDFParams{}); !errors.Is(err, ErrMissingCredential) {
		t.Fatalf("wiped value copy DeriveEncryptKeys: got %v, want ErrMissingCredential", err)
	}
	if _, _, _, err := DeriveObfuscateKeys(copied, salt, KDFParams{}); !errors.Is(err, ErrMissingCredential) {
		t.Fatalf("wiped value copy DeriveObfuscateKeys: got %v, want ErrMissingCredential", err)
	}

	// Concurrent Wipe + DeriveEncryptKeys must be race-free under -race.
	conc, err := FromKeyBytes(bytes.Repeat([]byte{0x77}, KeySize))
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 8 {
		c := conc
		wg.Go(func() {
			for range 20 {
				ek, mk, err := DeriveEncryptKeys(c, salt, KDFParams{})
				clear(ek)
				clear(mk)
				if err != nil && !errors.Is(err, ErrMissingCredential) {
					t.Errorf("unexpected error during concurrent wipe: %v", err)
				}
			}
		})
	}
	wg.Go(func() {
		conc.Wipe()
	})
	wg.Wait()
}

func TestDeriveKeysAndFileError(t *testing.T) {
	salt := bytes.Repeat([]byte{0x11}, SaltSize)
	kdf := KDFParams{Time: 1, MemoryKiB: 8 * 1024, Threads: 1}

	phraseCred, err := FromPhrase([]byte("correct horse battery staple"))
	if err != nil {
		t.Fatalf("FromPhrase: %v", err)
	}
	defer phraseCred.Wipe()

	k1, m1, err := DeriveEncryptKeys(phraseCred, salt, kdf)
	if err != nil {
		t.Fatalf("DeriveEncryptKeys(phrase): %v", err)
	}
	k2, m2, err := DeriveEncryptKeys(phraseCred, salt, kdf)
	if err != nil {
		t.Fatalf("DeriveEncryptKeys(phrase) #2: %v", err)
	}
	if len(k1) != KeySize || len(m1) != KeySize || !bytes.Equal(k1, k2) || !bytes.Equal(m1, m2) {
		t.Fatalf("phrase derived keys not deterministic or wrong length")
	}
	if bytes.Equal(k1, m1) {
		t.Fatalf("encKey and hdrMACKey must be domain-separated")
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
