package celo

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func testFastKDF() KDFParams {
	return KDFParams{Time: 1, MemoryKiB: 8 * 1024, Threads: 1}
}

func TestEncryptDecryptStreamSizesAndModes(t *testing.T) {
	sizes := []int{0, 1, 4095, 4096, 4097, 8192, 65535, 65536, 65537, 131072, 200_000}
	phraseCred, err := FromPhrase([]byte("test-passphrase-123"))
	if err != nil {
		t.Fatal(err)
	}
	defer phraseCred.Wipe()

	keyCred, err := FromKeyBytes(bytes.Repeat([]byte{0x5a}, KeySize))
	if err != nil {
		t.Fatal(err)
	}
	defer keyCred.Wipe()

	creds := []struct {
		name      string
		cred      Credential
		chunkSize uint32
	}{
		{"phrase-64KiB", phraseCred, DefaultChunkSize},
		{"keyfile-4KiB", keyCred, MinChunkSize},
	}

	for _, c := range creds {
		for _, sz := range sizes {
			t.Run(fmt.Sprintf("%s/%dB", c.name, sz), func(t *testing.T) {
				plain := make([]byte, sz)
				if _, err := rand.Read(plain); err != nil {
					t.Fatal(err)
				}

				var encBuf bytes.Buffer
				var lastProg int64
				err := EncryptStream(t.Context(), &encBuf, bytes.NewReader(plain), c.cred, StreamOptions{
					ChunkSize:  c.chunkSize,
					KDF:        testFastKDF(),
					TotalBytes: int64(sz),
					OnProgress: func(p, total int64) { lastProg = p },
				})
				if err != nil {
					t.Fatalf("EncryptStream: %v", err)
				}
				if lastProg != int64(sz) {
					t.Fatalf("progress = %d, want %d", lastProg, sz)
				}
				if sz == 0 && encBuf.Len() != EncryptHeaderSize+16 {
					t.Fatalf("0-byte stream len = %d, want %d", encBuf.Len(), EncryptHeaderSize+16)
				}

				var decBuf bytes.Buffer
				var decProg int64
				err = DecryptStream(t.Context(), &decBuf, bytes.NewReader(encBuf.Bytes()), c.cred, StreamOptions{
					TotalBytes: int64(encBuf.Len()),
					OnProgress: func(p, _ int64) { decProg = p },
				})
				if err != nil {
					t.Fatalf("DecryptStream: %v", err)
				}
				if decProg != int64(encBuf.Len()) {
					t.Fatalf("decrypt progress = %d, want %d", decProg, encBuf.Len())
				}
				if !bytes.Equal(decBuf.Bytes(), plain) {
					t.Fatalf("decrypted plaintext mismatch for %d bytes", sz)
				}
			})
		}
	}
}

func TestDecryptStreamTamperDetection(t *testing.T) {
	keyCred, err := FromKeyBytes(bytes.Repeat([]byte{0x33}, KeySize))
	if err != nil {
		t.Fatal(err)
	}
	phraseCred, err := FromPhrase([]byte("secret"))
	if err != nil {
		t.Fatal(err)
	}

	plain := make([]byte, MinChunkSize*2+100) // 3 chunks
	_, _ = rand.Read(plain)

	var encBuf bytes.Buffer
	if err := EncryptStream(t.Context(), &encBuf, bytes.NewReader(plain), keyCred, StreamOptions{
		ChunkSize: MinChunkSize,
	}); err != nil {
		t.Fatal(err)
	}
	ct := encBuf.Bytes()

	t.Run("header flags bit flip", func(t *testing.T) {
		bad := bytes.Clone(ct)
		bad[10] ^= 0x01
		if err := DecryptStream(t.Context(), &bytes.Buffer{}, bytes.NewReader(bad), keyCred, StreamOptions{}); !errors.Is(err, ErrCorruptHeader) {
			t.Fatalf("got %v, want ErrCorruptHeader", err)
		}
	})
	t.Run("header salt bit flip", func(t *testing.T) {
		bad := bytes.Clone(ct)
		bad[40] ^= 0x01
		if err := DecryptStream(t.Context(), &bytes.Buffer{}, bytes.NewReader(bad), keyCred, StreamOptions{}); !errors.Is(err, ErrAuthFailed) {
			t.Fatalf("got %v, want ErrAuthFailed", err)
		}
	})
	t.Run("header MAC bit flip", func(t *testing.T) {
		bad := bytes.Clone(ct)
		bad[EncryptHeaderSize-1] ^= 0x01
		if err := DecryptStream(t.Context(), &bytes.Buffer{}, bytes.NewReader(bad), keyCred, StreamOptions{}); !errors.Is(err, ErrAuthFailed) {
			t.Fatalf("got %v, want ErrAuthFailed", err)
		}
	})
	t.Run("chunk 0 ciphertext bit flip", func(t *testing.T) {
		bad := bytes.Clone(ct)
		bad[EncryptHeaderSize+10] ^= 0x80
		if err := DecryptStream(t.Context(), &bytes.Buffer{}, bytes.NewReader(bad), keyCred, StreamOptions{}); !errors.Is(err, ErrAuthFailed) {
			t.Fatalf("got %v, want ErrAuthFailed", err)
		}
	})
	t.Run("swap chunk 0 and chunk 1", func(t *testing.T) {
		bad := bytes.Clone(ct)
		chunkLen := int(MinChunkSize) + 16
		c0 := bytes.Clone(bad[EncryptHeaderSize : EncryptHeaderSize+chunkLen])
		c1 := bytes.Clone(bad[EncryptHeaderSize+chunkLen : EncryptHeaderSize+2*chunkLen])
		copy(bad[EncryptHeaderSize:EncryptHeaderSize+chunkLen], c1)
		copy(bad[EncryptHeaderSize+chunkLen:EncryptHeaderSize+2*chunkLen], c0)
		if err := DecryptStream(t.Context(), &bytes.Buffer{}, bytes.NewReader(bad), keyCred, StreamOptions{}); !errors.Is(err, ErrAuthFailed) {
			t.Fatalf("got %v, want ErrAuthFailed", err)
		}
	})
	t.Run("drop final chunk", func(t *testing.T) {
		chunkLen := int(MinChunkSize) + 16
		bad := bytes.Clone(ct[:EncryptHeaderSize+2*chunkLen])
		if err := DecryptStream(t.Context(), &bytes.Buffer{}, bytes.NewReader(bad), keyCred, StreamOptions{}); !errors.Is(err, ErrAuthFailed) {
			t.Fatalf("got %v, want ErrAuthFailed", err)
		}
	})
	t.Run("trailing garbage bytes", func(t *testing.T) {
		for _, extra := range [][]byte{{0x01}, bytes.Repeat([]byte{0xaa}, 16)} {
			bad := append(bytes.Clone(ct), extra...)
			if err := DecryptStream(t.Context(), &bytes.Buffer{}, bytes.NewReader(bad), keyCred, StreamOptions{}); !errors.Is(err, ErrAuthFailed) {
				t.Fatalf("trailing %dB: got %v, want ErrAuthFailed", len(extra), err)
			}
		}
	})
	t.Run("truncate right after header", func(t *testing.T) {
		bad := bytes.Clone(ct[:EncryptHeaderSize])
		if err := DecryptStream(t.Context(), &bytes.Buffer{}, bytes.NewReader(bad), keyCred, StreamOptions{}); !errors.Is(err, ErrAuthFailed) {
			t.Fatalf("got %v, want ErrAuthFailed", err)
		}
	})
	t.Run("wrong key rejected before chunk read", func(t *testing.T) {
		wrong, _ := FromKeyBytes(bytes.Repeat([]byte{0x44}, KeySize))
		// Supply only the header (no chunks) to prove HeaderMAC rejects wrong key immediately.
		if err := DecryptStream(t.Context(), &bytes.Buffer{}, bytes.NewReader(ct[:EncryptHeaderSize]), wrong, StreamOptions{}); !errors.Is(err, ErrAuthFailed) {
			t.Fatalf("got %v, want ErrAuthFailed", err)
		}
	})
	t.Run("key mode mismatch", func(t *testing.T) {
		if err := DecryptStream(t.Context(), &bytes.Buffer{}, bytes.NewReader(ct), phraseCred, StreamOptions{}); !errors.Is(err, ErrKeyModeMismatch) {
			t.Fatalf("got %v, want ErrKeyModeMismatch", err)
		}
	})
	t.Run("invalid caller chunk size", func(t *testing.T) {
		if err := EncryptStream(t.Context(), &bytes.Buffer{}, bytes.NewReader(plain), keyCred, StreamOptions{ChunkSize: 128}); !errors.Is(err, ErrInvalidOptions) {
			t.Fatalf("got %v, want ErrInvalidOptions", err)
		}
	})
}

func TestEncryptDecryptFileSafetyAndCancellation(t *testing.T) {
	dir := t.TempDir()
	keyCred, _ := FromKeyBytes(bytes.Repeat([]byte{0x77}, KeySize))

	// -rm-source + -ow + -ext "" must NOT delete the output file!
	src := filepath.Join(dir, "in_place.txt")
	origData := []byte("important secret data")
	if err := os.WriteFile(src, origData, 0o600); err != nil {
		t.Fatal(err)
	}

	outPath, err := EncryptFile(t.Context(), src, keyCred, FileOptions{
		HasCustomExt: true,
		Extension:    "",
		Overwrite:    true,
		RemoveSource: true,
	})
	if err != nil {
		t.Fatalf("EncryptFile in-place: %v", err)
	}
	if outPath != src {
		t.Fatalf("outPath = %q, want %q", outPath, src)
	}
	if _, err := os.Stat(src); err != nil {
		t.Fatalf("output file was deleted!: %v", err)
	}

	// Re-encrypting an already-encrypted file must be rejected.
	if _, err := EncryptFile(t.Context(), src, keyCred, FileOptions{Overwrite: true}); !errors.Is(err, ErrAlreadyEncrypted) {
		t.Fatalf("re-encrypt: got %v, want ErrAlreadyEncrypted", err)
	}

	// Decrypting a file lacking .celo without explicit -ext "" must NOT clobber source.
	if _, err := DecryptFile(t.Context(), src, keyCred, FileOptions{Overwrite: true}); !errors.Is(err, ErrMissingExtension) {
		t.Fatalf("decrypt without .celo suffix: got %v, want ErrMissingExtension", err)
	}

	// Decrypting back in-place with explicit HasCustomExt=true, Extension="" preserves the decrypted file.
	decPath, err := DecryptFile(t.Context(), src, keyCred, FileOptions{
		HasCustomExt: true,
		Extension:    "",
		Overwrite:    true,
		RemoveSource: true,
	})
	if err != nil {
		t.Fatalf("DecryptFile in-place: %v", err)
	}
	got, err := os.ReadFile(decPath)
	if err != nil || !bytes.Equal(got, origData) {
		t.Fatalf("decrypted mismatch: err=%v got=%q", err, string(got))
	}

	// Symlinks must be rejected with ErrIrregularFile without touching the target.
	if runtime.GOOS != "windows" {
		realFile := filepath.Join(dir, "real.txt")
		linkFile := filepath.Join(dir, "link.txt")
		_ = os.WriteFile(realFile, origData, 0o644)
		if err := os.Symlink(realFile, linkFile); err == nil {
			if _, err := EncryptFile(t.Context(), linkFile, keyCred, FileOptions{Overwrite: true}); !errors.Is(err, ErrIrregularFile) {
				t.Fatalf("symlink EncryptFile: got %v, want ErrIrregularFile", err)
			}
			if _, err := DecryptFile(t.Context(), linkFile, keyCred, FileOptions{HasCustomExt: true, Extension: "", Overwrite: true}); !errors.Is(err, ErrIrregularFile) {
				t.Fatalf("symlink DecryptFile: got %v, want ErrIrregularFile", err)
			}
			if still, _ := os.ReadFile(realFile); !bytes.Equal(still, origData) {
				t.Fatalf("symlink target was mutated")
			}
		}
	}

	// Mid-stream cancellation cleans up temp file and preserves existing dst.
	bigSrc := filepath.Join(dir, "big.bin")
	bigData := make([]byte, MinChunkSize*4)
	_, _ = rand.Read(bigData)
	_ = os.WriteFile(bigSrc, bigData, 0o644)
	existingDst := bigSrc + ".celo"
	_ = os.WriteFile(existingDst, []byte("keep-me"), 0o644)

	ctx, cancel := context.WithCancel(t.Context())
	_, err = EncryptFile(ctx, bigSrc, keyCred, FileOptions{
		Overwrite: true,
		ChunkSize: MinChunkSize,
		OnProgress: func(processed, total int64) {
			if processed >= int64(MinChunkSize) {
				cancel()
			}
		},
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled EncryptFile: got %v, want context.Canceled", err)
	}
	gotKeep, _ := os.ReadFile(existingDst)
	if string(gotKeep) != "keep-me" {
		t.Fatalf("existing dst clobbered on cancel: %q", string(gotKeep))
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".celo-tmp-") {
			t.Fatalf("leftover temp file after cancel: %s", e.Name())
		}
	}
}
