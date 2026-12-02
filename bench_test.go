package celo

import (
	"bytes"
	"crypto/rand"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func BenchmarkEncryptStream(b *testing.B) {
	cred, err := FromKeyBytes(bytes.Repeat([]byte{0x5a}, KeySize))
	if err != nil {
		b.Fatal(err)
	}
	defer cred.Wipe()

	plain := make([]byte, 4<<20)
	_, _ = rand.Read(plain)
	b.SetBytes(int64(len(plain)))
	b.ReportAllocs()

	for b.Loop() {
		if err := EncryptStream(b.Context(), io.Discard, bytes.NewReader(plain), cred, StreamOptions{}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDecryptStream(b *testing.B) {
	cred, err := FromKeyBytes(bytes.Repeat([]byte{0x5a}, KeySize))
	if err != nil {
		b.Fatal(err)
	}
	defer cred.Wipe()

	plain := make([]byte, 4<<20)
	_, _ = rand.Read(plain)
	var enc bytes.Buffer
	if err := EncryptStream(b.Context(), &enc, bytes.NewReader(plain), cred, StreamOptions{}); err != nil {
		b.Fatal(err)
	}
	ct := enc.Bytes()
	b.SetBytes(int64(len(plain)))
	b.ReportAllocs()

	for b.Loop() {
		if err := DecryptStream(b.Context(), io.Discard, bytes.NewReader(ct), cred, StreamOptions{}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkObfuscate20MiB(b *testing.B) {
	dir := b.TempDir()
	path := filepath.Join(dir, "movie.mp4")
	const size20M = 20 << 20
	f, err := os.Create(path)
	if err != nil {
		b.Fatal(err)
	}
	if err := f.Truncate(size20M); err != nil {
		_ = f.Close()
		b.Fatal(err)
	}
	if err := f.Close(); err != nil {
		b.Fatal(err)
	}

	b.SetBytes(size20M)
	b.ReportAllocs()

	for b.Loop() {
		obfPath, err := ObfuscateFile(b.Context(), path, Keyless(), ObfuscateOptions{})
		if err != nil {
			b.Fatal(err)
		}
		restored, err := UnobfuscateFile(b.Context(), obfPath, Keyless(), ObfuscateOptions{})
		if err != nil {
			b.Fatal(err)
		}
		path = restored
	}
}

func BenchmarkDefaultKDF(b *testing.B) {
	cred, err := FromPhrase([]byte("benchmark-passphrase"))
	if err != nil {
		b.Fatal(err)
	}
	defer cred.Wipe()
	salt := bytes.Repeat([]byte{0x11}, SaltSize)
	params := DefaultKDFParams()

	for b.Loop() {
		ek, mk, err := DeriveEncryptKeys(cred, salt, params)
		if err != nil {
			b.Fatal(err)
		}
		clear(ek)
		clear(mk)
	}
}
