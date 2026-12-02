package celo

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
	"os"
	"path/filepath"
	"testing"
)

func TestEncryptHeaderRoundTripAndBounds(t *testing.T) {
	macKey := bytes.Repeat([]byte{0x7a}, KeySize)
	hdr := EncryptHeader{
		Version:     FormatVersion,
		KeyMode:     KeyModePhrase,
		Flags:       0,
		ChunkSize:   DefaultChunkSize,
		KDF:         DefaultKDFParams(),
		Salt:        [32]byte{1, 2, 3, 4},
		NoncePrefix: [8]byte{9, 8, 7, 6, 5, 4, 3, 2},
	}

	raw, err := hdr.Seal(macKey)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if len(raw) != EncryptHeaderSize {
		t.Fatalf("len = %d, want %d", len(raw), EncryptHeaderSize)
	}
	if !bytes.Equal(raw[0:8], EncryptMagic[:]) {
		t.Fatalf("magic mismatch: %x", raw[0:8])
	}
	if raw[8] != FormatVersion || KeyMode(raw[9]) != KeyModePhrase {
		t.Fatalf("version/mode mismatch: %x %x", raw[8], raw[9])
	}
	if got := binary.LittleEndian.Uint32(raw[12:16]); got != DefaultChunkSize {
		t.Fatalf("chunkSize = %d, want %d", got, DefaultChunkSize)
	}

	parsed, err := UnmarshalEncryptHeader(raw[:])
	if err != nil {
		t.Fatalf("UnmarshalEncryptHeader: %v", err)
	}
	if parsed != hdr {
		t.Fatalf("round-trip mismatch:\ngot  %+v\nwant %+v", parsed, hdr)
	}
	if err := parsed.VerifyMAC(macKey); err != nil {
		t.Fatalf("VerifyMAC valid: %v", err)
	}
	if err := parsed.VerifyMAC(bytes.Repeat([]byte{0x11}, KeySize)); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("VerifyMAC wrong key: got %v, want ErrAuthFailed", err)
	}

	// Hostile / invalid header cases.
	t.Run("bad magic", func(t *testing.T) {
		b := raw
		b[2] = 'X'
		if _, err := UnmarshalEncryptHeader(b[:]); !errors.Is(err, ErrInvalidMagic) {
			t.Fatalf("got %v, want ErrInvalidMagic", err)
		}
	})
	t.Run("short non-CELO buffer", func(t *testing.T) {
		if _, err := UnmarshalEncryptHeader([]byte("plain text file")); !errors.Is(err, ErrInvalidMagic) {
			t.Fatalf("got %v, want ErrInvalidMagic", err)
		}
	})
	t.Run("truncated CELO header", func(t *testing.T) {
		if _, err := UnmarshalEncryptHeader(raw[:40]); !errors.Is(err, ErrCorruptHeader) {
			t.Fatalf("got %v, want ErrCorruptHeader", err)
		}
	})
	t.Run("unsupported version", func(t *testing.T) {
		b := raw
		b[8] = 1
		if _, err := UnmarshalEncryptHeader(b[:]); !errors.Is(err, ErrUnsupportedVersion) {
			t.Fatalf("got %v, want ErrUnsupportedVersion", err)
		}
	})
	t.Run("hostile KDFMemoryKiB", func(t *testing.T) {
		b := raw
		binary.LittleEndian.PutUint32(b[20:24], 4_000_000_000)
		if _, err := UnmarshalEncryptHeader(b[:]); !errors.Is(err, ErrCorruptHeader) {
			t.Fatalf("got %v, want ErrCorruptHeader", err)
		}
	})
	t.Run("hostile KDFThreads=0", func(t *testing.T) {
		b := raw
		b[24] = 0
		if _, err := UnmarshalEncryptHeader(b[:]); !errors.Is(err, ErrCorruptHeader) {
			t.Fatalf("got %v, want ErrCorruptHeader", err)
		}
	})
	t.Run("hostile KDFThreads=255", func(t *testing.T) {
		b := raw
		b[24] = 255
		if _, err := UnmarshalEncryptHeader(b[:]); !errors.Is(err, ErrCorruptHeader) {
			t.Fatalf("got %v, want ErrCorruptHeader", err)
		}
	})
	t.Run("chunkSize too small", func(t *testing.T) {
		b := raw
		binary.LittleEndian.PutUint32(b[12:16], 100)
		if _, err := UnmarshalEncryptHeader(b[:]); !errors.Is(err, ErrCorruptHeader) {
			t.Fatalf("got %v, want ErrCorruptHeader", err)
		}
	})
	t.Run("non-zero flags", func(t *testing.T) {
		b := raw
		binary.LittleEndian.PutUint16(b[10:12], 1)
		if _, err := UnmarshalEncryptHeader(b[:]); !errors.Is(err, ErrCorruptHeader) {
			t.Fatalf("got %v, want ErrCorruptHeader", err)
		}
	})
	t.Run("non-zero reserved", func(t *testing.T) {
		b := raw
		b[31] = 0xff
		if _, err := UnmarshalEncryptHeader(b[:]); !errors.Is(err, ErrCorruptHeader) {
			t.Fatalf("got %v, want ErrCorruptHeader", err)
		}
	})
}

func TestObfuscateFooterSealVerifyAndBounds(t *testing.T) {
	macKey := bytes.Repeat([]byte{0xab}, KeySize)
	cipherHash := sha256.Sum256([]byte("ciphertext-ranges"))
	ftr := ObfuscateFooter{
		Version:      FormatVersion,
		KeyMode:      KeyModeKeyless,
		Flags:        0,
		OriginalSize: 123456789,
		Sparse:       DefaultSparseConfig(),
		Salt:         [32]byte{5, 6, 7},
		BaseNonce:    [16]byte{1, 2, 3, 4},
		EmbeddedKey:  [32]byte{9, 9, 9},
	}

	raw, err := ftr.Seal(macKey, cipherHash)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if len(raw) != ObfuscateFooterSize {
		t.Fatalf("len = %d, want %d", len(raw), ObfuscateFooterSize)
	}
	if !bytes.Equal(raw[152:160], ObfuscateMagic[:]) {
		t.Fatalf("footer magic mismatch: %x", raw[152:160])
	}

	parsed, err := UnmarshalObfuscateFooter(raw[:])
	if err != nil {
		t.Fatalf("UnmarshalObfuscateFooter: %v", err)
	}
	if err := parsed.VerifyMAC(macKey, cipherHash); err != nil {
		t.Fatalf("VerifyMAC valid: %v", err)
	}
	wrongKey := bytes.Repeat([]byte{0xcd}, KeySize)
	if err := parsed.VerifyMAC(wrongKey, cipherHash); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("VerifyMAC wrong key: got %v, want ErrAuthFailed", err)
	}
	wrongHash := sha256.Sum256([]byte("tampered-ranges"))
	if err := parsed.VerifyMAC(macKey, wrongHash); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("VerifyMAC tampered cipherHash: got %v, want ErrAuthFailed", err)
	}

	// Hostile footer bounds.
	t.Run("zero stride interval", func(t *testing.T) {
		b := raw
		binary.LittleEndian.PutUint32(b[20:24], 0)
		if _, err := UnmarshalObfuscateFooter(b[:]); !errors.Is(err, ErrCorruptFooter) {
			t.Fatalf("got %v, want ErrCorruptFooter", err)
		}
	})
	t.Run("hostile stride interval=1", func(t *testing.T) {
		b := raw
		binary.LittleEndian.PutUint32(b[20:24], 1)
		binary.LittleEndian.PutUint32(b[24:28], 1)
		if _, err := UnmarshalObfuscateFooter(b[:]); !errors.Is(err, ErrCorruptFooter) {
			t.Fatalf("got %v, want ErrCorruptFooter", err)
		}
	})
	t.Run("zero stride block size", func(t *testing.T) {
		b := raw
		binary.LittleEndian.PutUint32(b[24:28], 0)
		if _, err := UnmarshalObfuscateFooter(b[:]); !errors.Is(err, ErrCorruptFooter) {
			t.Fatalf("got %v, want ErrCorruptFooter", err)
		}
	})
	t.Run("original size overflow", func(t *testing.T) {
		b := raw
		binary.LittleEndian.PutUint64(b[4:12], math.MaxUint64)
		if _, err := UnmarshalObfuscateFooter(b[:]); !errors.Is(err, ErrCorruptFooter) {
			t.Fatalf("got %v, want ErrCorruptFooter", err)
		}
	})
	t.Run("non-zero embedded key on phrase mode", func(t *testing.T) {
		b := raw
		b[1] = byte(KeyModePhrase)
		binary.LittleEndian.PutUint32(b[28:32], 1)
		binary.LittleEndian.PutUint32(b[32:36], 65536)
		b[36] = 4
		if _, err := UnmarshalObfuscateFooter(b[:]); !errors.Is(err, ErrCorruptFooter) {
			t.Fatalf("got %v, want ErrCorruptFooter", err)
		}
	})
}

func TestPeekAndDetectFileKind(t *testing.T) {
	dir := t.TempDir()

	// PeekEncryptHeader on a directory must report ErrIsDirectory.
	if _, err := PeekEncryptHeader(dir); !errors.Is(err, ErrIsDirectory) {
		t.Fatalf("PeekEncryptHeader(dir): got %v, want ErrIsDirectory", err)
	}

	plainPath := filepath.Join(dir, "plain.txt")
	if err := os.WriteFile(plainPath, []byte("hello world"), 0o644); err != nil {
		t.Fatal(err)
	}
	kind, err := DetectFileKind(plainPath)
	if err != nil || kind != FileKindPlain {
		t.Fatalf("plain kind=%v err=%v", kind, err)
	}
	if _, err := PeekEncryptHeader(plainPath); !errors.Is(err, ErrInvalidMagic) {
		t.Fatalf("PeekEncryptHeader(short plain): got %v, want ErrInvalidMagic", err)
	}

	encPath := filepath.Join(dir, "enc.celo")
	hdr := EncryptHeader{
		Version:   FormatVersion,
		KeyMode:   KeyModeKeyFile,
		ChunkSize: DefaultChunkSize,
	}
	rawHdr, err := hdr.Seal(bytes.Repeat([]byte{0x66}, KeySize))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(encPath, rawHdr[:], 0o644); err != nil {
		t.Fatal(err)
	}
	kind, err = DetectFileKind(encPath)
	if err != nil || kind != FileKindEncrypted {
		t.Fatalf("enc kind=%v err=%v", kind, err)
	}
	peekHdr, err := PeekEncryptHeader(encPath)
	if err != nil || peekHdr.KeyMode != KeyModeKeyFile {
		t.Fatalf("PeekEncryptHeader: %+v %v", peekHdr, err)
	}

	obfPath := filepath.Join(dir, "obf.celob")
	ftr := ObfuscateFooter{
		Version:      FormatVersion,
		KeyMode:      KeyModeKeyless,
		OriginalSize: 5,
		Sparse:       DefaultSparseConfig(),
		EmbeddedKey:  [32]byte{1},
	}
	rawFtr, err := ftr.Seal(bytes.Repeat([]byte{0x55}, KeySize), sha256.Sum256([]byte("12345")))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(obfPath, append([]byte("12345"), rawFtr[:]...), 0o644); err != nil {
		t.Fatal(err)
	}
	kind, err = DetectFileKind(obfPath)
	if err != nil || kind != FileKindObfuscated {
		t.Fatalf("obf kind=%v err=%v", kind, err)
	}
	peekFtr, err := PeekObfuscateFooter(obfPath)
	if err != nil || peekFtr.OriginalSize != 5 {
		t.Fatalf("PeekObfuscateFooter: %+v %v", peekFtr, err)
	}
}
