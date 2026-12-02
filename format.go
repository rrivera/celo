package celo

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"

	"github.com/rrivera/celo/internal/fileio"
)

const (
	// FormatVersion is the Celo v2 binary format version byte.
	FormatVersion uint8 = 0x02

	// EncryptHeaderSize is the fixed size in bytes of the CELO v2 header
	// (72-byte metadata body plus 32-byte key-committing HeaderMAC).
	EncryptHeaderSize = 104
	// ObfuscateFooterSize is the fixed size in bytes of the CLOB v2 footer.
	ObfuscateFooterSize = 160

	// DefaultChunkSize is the default AES-256-GCM chunk plaintext size (64 KiB).
	DefaultChunkSize uint32 = 65536
	// MinChunkSize is the minimum valid chunk size (4 KiB).
	MinChunkSize uint32 = 4096
	// MaxChunkSize is the maximum valid chunk size (4 MiB).
	MaxChunkSize uint32 = 4 * 1024 * 1024

	// MinStrideBlockSize is the minimum valid interior stride block size (4 KiB).
	MinStrideBlockSize uint32 = 4 << 10
	// MinStrideInterval is the minimum valid spacing between interior stride blocks (64 KiB).
	MinStrideInterval uint32 = 64 << 10
	// MaxSparseHeadSize is the maximum valid leading sparse obfuscation region (64 MiB).
	MaxSparseHeadSize uint32 = 64 << 20
	// MaxSparseTailSize is the maximum valid trailing sparse obfuscation region (64 MiB).
	MaxSparseTailSize uint32 = 64 << 20
	// MaxSparseRanges caps total ByteRange entries to bound memory and I/O on untrusted footers.
	MaxSparseRanges = 100_000

	// DefaultEncryptExt is the default extension appended to encrypted files.
	DefaultEncryptExt = "celo"
	// DefaultObfuscateExt is the default extension appended to obfuscated files.
	DefaultObfuscateExt = "celob"
)

var (
	// EncryptMagic identifies the start of a CELO v2 encrypted stream.
	EncryptMagic = [8]byte{0x0a, 0x1a, 'C', 'E', 'L', 'O', 0x0a, 0x1a}
	// ObfuscateMagic identifies the end of a CLOB v2 obfuscated file footer.
	ObfuscateMagic = [8]byte{0x0a, 0x1a, 'C', 'L', 'O', 'B', 0x0a, 0x1a}
)

// FileKind classifies a file on disk by its Celo v2 magic markers.
type FileKind uint8

const (
	// FileKindPlain indicates neither a CELO header nor a CLOB footer was
	// detected.
	FileKindPlain FileKind = iota
	// FileKindEncrypted indicates the file begins with EncryptMagic.
	FileKindEncrypted
	// FileKindObfuscated indicates the file ends with ObfuscateMagic.
	FileKindObfuscated
)

// EncryptHeader is the 104-byte authenticated, key-committed header at the
// start of a CELO v2 stream:
//
//	[0..8)    Magic ("\x0a\x1aCELO\x0a\x1a")
//	[8..10)   Version, KeyMode
//	[10..16)  Flags (uint16 LE), ChunkSize (uint32 LE)
//	[16..25)  KDFTime (uint32 LE), KDFMemoryKiB (uint32 LE), KDFThreads (uint8)
//	[25..32)  Reserved (zero bytes)
//	[32..64)  Salt (32 random bytes)
//	[64..72)  NoncePrefix (8 random bytes)
//	[72..104) HeaderMAC (HMAC-SHA256 over [0..72))
type EncryptHeader struct {
	// Version is the format version byte (must equal FormatVersion).
	Version uint8
	// KeyMode is the key derivation mode (KeyModePhrase or KeyModeKeyFile).
	KeyMode KeyMode
	// Flags holds reserved bitflags (must be 0 in v2).
	Flags uint16
	// ChunkSize is the plaintext chunk size in bytes ([MinChunkSize,
	// MaxChunkSize]).
	ChunkSize uint32
	// KDF holds Argon2id parameters (zero for KeyModeKeyFile).
	KDF KDFParams
	// Salt is the per-file random salt for KDF/HKDF.
	Salt [32]byte
	// NoncePrefix is the per-file random 8-byte prefix for chunk GCM nonces.
	NoncePrefix [8]byte
	// HeaderMAC is the HMAC-SHA256 tag committing the encryption key and header metadata.
	HeaderMAC [32]byte
}

// Validate checks all EncryptHeader fields against v2 format bounds.
func (h EncryptHeader) Validate() error {
	if h.Version != FormatVersion {
		return fmt.Errorf("%w: got version %d, want %d", ErrUnsupportedVersion, h.Version, FormatVersion)
	}
	if h.Flags != 0 {
		return fmt.Errorf("%w: non-zero flags 0x%04x", ErrCorruptHeader, h.Flags)
	}
	if h.ChunkSize < MinChunkSize || h.ChunkSize > MaxChunkSize {
		return fmt.Errorf("%w: chunk size %d out of range [%d,%d]", ErrCorruptHeader, h.ChunkSize, MinChunkSize, MaxChunkSize)
	}
	switch h.KeyMode {
	case KeyModePhrase:
		if err := h.KDF.validate(); err != nil {
			return fmt.Errorf("%w: %v", ErrCorruptHeader, err)
		}
	case KeyModeKeyFile:
		if h.KDF.Time != 0 || h.KDF.MemoryKiB != 0 || h.KDF.Threads != 0 {
			return fmt.Errorf("%w: non-zero KDF params for keyfile mode", ErrCorruptHeader)
		}
	default:
		return fmt.Errorf("%w: invalid encrypt key mode %s", ErrCorruptHeader, h.KeyMode)
	}
	return nil
}

// marshalWithoutMAC serializes all header fields into bytes [0:72], leaving
// the HeaderMAC slot [72:104] zeroed for MAC computation.
func (h EncryptHeader) marshalWithoutMAC() [EncryptHeaderSize]byte {
	var out [EncryptHeaderSize]byte
	copy(out[0:8], EncryptMagic[:])
	out[8] = h.Version
	out[9] = byte(h.KeyMode)
	binary.LittleEndian.PutUint16(out[10:12], h.Flags)
	binary.LittleEndian.PutUint32(out[12:16], h.ChunkSize)
	binary.LittleEndian.PutUint32(out[16:20], h.KDF.Time)
	binary.LittleEndian.PutUint32(out[20:24], h.KDF.MemoryKiB)
	out[24] = h.KDF.Threads
	// out[25:32] reserved zeros
	copy(out[32:64], h.Salt[:])
	copy(out[64:72], h.NoncePrefix[:])
	return out
}

// computeHeaderMAC calculates HMAC-SHA256 over the header body [0:72].
func computeHeaderMAC(macKey []byte, raw *[EncryptHeaderSize]byte) []byte {
	mac := hmac.New(sha256.New, macKey)
	mac.Write(raw[0:72])
	return mac.Sum(nil)
}

// Seal validates the header, computes HMAC-SHA256 over header[0:72], stores
// HeaderMAC, and returns the serialized 104-byte wire header.
func (h *EncryptHeader) Seal(macKey []byte) ([EncryptHeaderSize]byte, error) {
	var out [EncryptHeaderSize]byte
	if len(macKey) != KeySize {
		return out, fmt.Errorf("%w: header mac key length %d, want %d", ErrCorruptHeader, len(macKey), KeySize)
	}
	if err := h.Validate(); err != nil {
		return out, err
	}
	out = h.marshalWithoutMAC()
	sum := computeHeaderMAC(macKey, &out)
	copy(h.HeaderMAC[:], sum)
	copy(out[72:104], sum)
	return out, nil
}

// VerifyMAC checks the header's HMAC-SHA256 commitment tag against macKey in
// constant time.
func (h EncryptHeader) VerifyMAC(macKey []byte) error {
	if len(macKey) != KeySize {
		return ErrAuthFailed
	}
	raw := h.marshalWithoutMAC()
	expected := computeHeaderMAC(macKey, &raw)
	if !hmac.Equal(expected, h.HeaderMAC[:]) {
		return ErrAuthFailed
	}
	return nil
}

// UnmarshalEncryptHeader decodes and validates a 104-byte CELO v2 header.
func UnmarshalEncryptHeader(buf []byte) (EncryptHeader, error) {
	if len(buf) < len(EncryptMagic) {
		return EncryptHeader{}, ErrInvalidMagic
	}
	if !bytes.Equal(buf[0:8], EncryptMagic[:]) {
		return EncryptHeader{}, ErrInvalidMagic
	}
	if len(buf) < EncryptHeaderSize {
		return EncryptHeader{}, fmt.Errorf("%w: header truncated (%d bytes)", ErrCorruptHeader, len(buf))
	}
	if !isAllZero(buf[25:32]) {
		return EncryptHeader{}, fmt.Errorf("%w: non-zero reserved header bytes", ErrCorruptHeader)
	}
	h := EncryptHeader{
		Version:   buf[8],
		KeyMode:   KeyMode(buf[9]),
		Flags:     binary.LittleEndian.Uint16(buf[10:12]),
		ChunkSize: binary.LittleEndian.Uint32(buf[12:16]),
		KDF: KDFParams{
			Time:      binary.LittleEndian.Uint32(buf[16:20]),
			MemoryKiB: binary.LittleEndian.Uint32(buf[20:24]),
			Threads:   buf[24],
		},
	}
	copy(h.Salt[:], buf[32:64])
	copy(h.NoncePrefix[:], buf[64:72])
	copy(h.HeaderMAC[:], buf[72:104])

	if err := h.Validate(); err != nil {
		return EncryptHeader{}, err
	}
	return h, nil
}

// SparseConfig defines the deterministic byte ranges transformed by in-place
// obfuscation.
type SparseConfig struct {
	// HeadSize is the leading byte range transformed from offset 0.
	HeadSize uint32
	// TailSize is the trailing byte range transformed before EOF.
	TailSize uint32
	// StrideInterval is the spacing in bytes between interior strided blocks.
	StrideInterval uint32
	// StrideBlockSize is the length in bytes of each interior strided block.
	StrideBlockSize uint32
}

// DefaultSparseConfig returns the default sparse obfuscation geometry:
// 1 MiB head, 64 KiB tail, 4 KiB strided blocks every 16 MiB.
func DefaultSparseConfig() SparseConfig {
	return SparseConfig{
		HeadSize:        1 << 20,
		TailSize:        64 << 10,
		StrideInterval:  16 << 20,
		StrideBlockSize: 4 << 10,
	}
}

// validate checks SparseConfig bounds without attaching a caller-specific sentinel.
func (s SparseConfig) validate() error {
	if s.HeadSize == 0 && s.TailSize == 0 {
		return errors.New("head and tail sizes cannot both be zero")
	}
	if s.HeadSize > MaxSparseHeadSize {
		return fmt.Errorf("head size %d exceeds maximum %d", s.HeadSize, MaxSparseHeadSize)
	}
	if s.TailSize > MaxSparseTailSize {
		return fmt.Errorf("tail size %d exceeds maximum %d", s.TailSize, MaxSparseTailSize)
	}
	if s.StrideInterval < MinStrideInterval {
		return fmt.Errorf("stride interval %d must be >= %d", s.StrideInterval, MinStrideInterval)
	}
	if s.StrideBlockSize < MinStrideBlockSize || s.StrideBlockSize > s.StrideInterval {
		return fmt.Errorf("stride block size %d invalid for interval %d (min %d)", s.StrideBlockSize, s.StrideInterval, MinStrideBlockSize)
	}
	return nil
}

// Validate checks that SparseConfig parameters are non-degenerate and bounded.
func (s SparseConfig) Validate() error {
	if err := s.validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidOptions, err)
	}
	return nil
}

// ObfuscateFooter is the 160-byte authenticated footer appended to CLOB v2
// files. In KeyModeKeyless, FooterMAC guards against accidental corruption or
// misuse; in keyed modes it authenticates both metadata and all transformed
// ciphertext ranges:
//
//	[0..4)     Version, KeyMode, Flags (uint16 LE)
//	[4..12)    OriginalSize (uint64 LE)
//	[12..28)   HeadSize, TailSize, StrideInterval, StrideBlockSize (uint32 LE each)
//	[28..37)   KDFTime, KDFMemoryKiB (uint32 LE each), KDFThreads (uint8)
//	[37..40)   Reserved (zero bytes)
//	[40..72)   Salt (32 random bytes)
//	[72..88)   BaseNonce (16 random bytes)
//	[88..120)  EmbeddedKey (32 random bytes for KeyModeKeyless, zero otherwise)
//	[120..152) FooterMAC (HMAC-SHA256 over [0..120) || [152..160) || SHA256(ranges))
//	[152..160) Magic ("\x0a\x1aCLOB\x0a\x1a")
type ObfuscateFooter struct {
	// Version is the format version byte (must equal FormatVersion).
	Version uint8
	// KeyMode identifies keyless, passphrase, or keyfile mode.
	KeyMode KeyMode
	// Flags holds reserved bitflags (must be 0 in v2).
	Flags uint16
	// OriginalSize is the file size in bytes before the 160-byte footer was
	// appended.
	OriginalSize uint64
	// Sparse holds the sparse range geometry recorded at obfuscation time.
	Sparse SparseConfig
	// KDF holds Argon2id parameters (zero unless KeyModePhrase).
	KDF KDFParams
	// Salt is the per-file random salt for key derivation.
	Salt [32]byte
	// BaseNonce is the per-file random nonce used to derive per-range CTR IVs.
	BaseNonce [16]byte
	// EmbeddedKey is the embedded 32-byte key in KeyModeKeyless; all zeros
	// otherwise.
	EmbeddedKey [32]byte
	// FooterMAC is the HMAC-SHA256 authenticating footer metadata, magic, and
	// transformed ciphertext ranges.
	FooterMAC [32]byte
}

func isAllZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

// Validate checks all ObfuscateFooter fields against v2 format bounds.
func (f ObfuscateFooter) Validate() error {
	if f.Version != FormatVersion {
		return fmt.Errorf("%w: got version %d, want %d", ErrUnsupportedVersion, f.Version, FormatVersion)
	}
	if f.Flags != 0 {
		return fmt.Errorf("%w: non-zero footer flags 0x%04x", ErrCorruptFooter, f.Flags)
	}
	if f.OriginalSize > uint64(math.MaxInt64-ObfuscateFooterSize) {
		return fmt.Errorf("%w: original size %d exceeds int64 bounds", ErrCorruptFooter, f.OriginalSize)
	}
	if err := f.Sparse.validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrCorruptFooter, err)
	}
	switch f.KeyMode {
	case KeyModeKeyless:
		if f.KDF.Time != 0 || f.KDF.MemoryKiB != 0 || f.KDF.Threads != 0 {
			return fmt.Errorf("%w: non-zero KDF params for keyless mode", ErrCorruptFooter)
		}
		if isAllZero(f.EmbeddedKey[:]) {
			return fmt.Errorf("%w: empty embedded key in keyless mode", ErrCorruptFooter)
		}
	case KeyModePhrase:
		if err := f.KDF.validate(); err != nil {
			return fmt.Errorf("%w: %v", ErrCorruptFooter, err)
		}
		if !isAllZero(f.EmbeddedKey[:]) {
			return fmt.Errorf("%w: non-zero embedded key in passphrase mode", ErrCorruptFooter)
		}
	case KeyModeKeyFile:
		if f.KDF.Time != 0 || f.KDF.MemoryKiB != 0 || f.KDF.Threads != 0 {
			return fmt.Errorf("%w: non-zero KDF params for keyfile mode", ErrCorruptFooter)
		}
		if !isAllZero(f.EmbeddedKey[:]) {
			return fmt.Errorf("%w: non-zero embedded key in keyfile mode", ErrCorruptFooter)
		}
	default:
		return fmt.Errorf("%w: invalid obfuscate key mode %s", ErrCorruptFooter, f.KeyMode)
	}
	return nil
}

// marshalWithoutMAC serializes all footer fields and trailing magic while
// leaving the FooterMAC slot [120:152] zeroed for MAC computation.
func (f ObfuscateFooter) marshalWithoutMAC() [ObfuscateFooterSize]byte {
	var out [ObfuscateFooterSize]byte
	out[0] = f.Version
	out[1] = byte(f.KeyMode)
	binary.LittleEndian.PutUint16(out[2:4], f.Flags)
	binary.LittleEndian.PutUint64(out[4:12], f.OriginalSize)
	binary.LittleEndian.PutUint32(out[12:16], f.Sparse.HeadSize)
	binary.LittleEndian.PutUint32(out[16:20], f.Sparse.TailSize)
	binary.LittleEndian.PutUint32(out[20:24], f.Sparse.StrideInterval)
	binary.LittleEndian.PutUint32(out[24:28], f.Sparse.StrideBlockSize)
	binary.LittleEndian.PutUint32(out[28:32], f.KDF.Time)
	binary.LittleEndian.PutUint32(out[32:36], f.KDF.MemoryKiB)
	out[36] = f.KDF.Threads
	// out[37:40] reserved zeros
	copy(out[40:72], f.Salt[:])
	copy(out[72:88], f.BaseNonce[:])
	copy(out[88:120], f.EmbeddedKey[:])
	// out[120:152] FooterMAC filled by Seal
	copy(out[152:160], ObfuscateMagic[:])
	return out
}

// computeFooterMAC calculates HMAC-SHA256 over footer[0:120], trailing magic
// [152:160], and the SHA-256 digest of all transformed ciphertext ranges.
func computeFooterMAC(macKey []byte, raw *[ObfuscateFooterSize]byte, cipherHash [32]byte) []byte {
	mac := hmac.New(sha256.New, macKey)
	mac.Write(raw[0:120])
	mac.Write(raw[152:160])
	mac.Write(cipherHash[:])
	return mac.Sum(nil)
}

// Seal validates the footer, computes HMAC-SHA256 over footer[0:120] ||
// footer[152:160] || cipherHash, stores FooterMAC, and returns the serialized
// 160-byte footer.
func (f *ObfuscateFooter) Seal(macKey []byte, cipherHash [32]byte) ([ObfuscateFooterSize]byte, error) {
	var out [ObfuscateFooterSize]byte
	if len(macKey) != KeySize {
		return out, fmt.Errorf("%w: mac key length %d, want %d", ErrCorruptFooter, len(macKey), KeySize)
	}
	if err := f.Validate(); err != nil {
		return out, err
	}
	out = f.marshalWithoutMAC()
	sum := computeFooterMAC(macKey, &out, cipherHash)
	copy(f.FooterMAC[:], sum)
	copy(out[120:152], sum)
	return out, nil
}

// UnmarshalObfuscateFooter decodes and validates a 160-byte CLOB v2 footer.
func UnmarshalObfuscateFooter(buf []byte) (ObfuscateFooter, error) {
	if len(buf) < ObfuscateFooterSize {
		return ObfuscateFooter{}, fmt.Errorf("%w: footer truncated (%d bytes)", ErrCorruptFooter, len(buf))
	}
	if !bytes.Equal(buf[152:160], ObfuscateMagic[:]) {
		return ObfuscateFooter{}, ErrInvalidMagic
	}
	if !isAllZero(buf[37:40]) {
		return ObfuscateFooter{}, fmt.Errorf("%w: non-zero reserved footer bytes", ErrCorruptFooter)
	}
	f := ObfuscateFooter{
		Version:      buf[0],
		KeyMode:      KeyMode(buf[1]),
		Flags:        binary.LittleEndian.Uint16(buf[2:4]),
		OriginalSize: binary.LittleEndian.Uint64(buf[4:12]),
		Sparse: SparseConfig{
			HeadSize:        binary.LittleEndian.Uint32(buf[12:16]),
			TailSize:        binary.LittleEndian.Uint32(buf[16:20]),
			StrideInterval:  binary.LittleEndian.Uint32(buf[20:24]),
			StrideBlockSize: binary.LittleEndian.Uint32(buf[24:28]),
		},
		KDF: KDFParams{
			Time:      binary.LittleEndian.Uint32(buf[28:32]),
			MemoryKiB: binary.LittleEndian.Uint32(buf[32:36]),
			Threads:   buf[36],
		},
	}
	copy(f.Salt[:], buf[40:72])
	copy(f.BaseNonce[:], buf[72:88])
	copy(f.EmbeddedKey[:], buf[88:120])
	copy(f.FooterMAC[:], buf[120:152])

	if err := f.Validate(); err != nil {
		return ObfuscateFooter{}, err
	}
	return f, nil
}

// VerifyMAC checks the footer's HMAC-SHA256 tag against macKey and cipherHash
// in constant time.
func (f ObfuscateFooter) VerifyMAC(macKey []byte, cipherHash [32]byte) error {
	if len(macKey) != KeySize {
		return ErrAuthFailed
	}
	raw := f.marshalWithoutMAC()
	expected := computeFooterMAC(macKey, &raw, cipherHash)
	if !hmac.Equal(expected, f.FooterMAC[:]) {
		return ErrAuthFailed
	}
	return nil
}

// PeekEncryptHeader reads and validates the 104-byte CELO v2 header from path
// without following symlinks.
func PeekEncryptHeader(path string) (EncryptHeader, error) {
	if _, err := fileio.LstatRegular(path); err != nil {
		return EncryptHeader{}, mapFileIOErr("stat", path, err)
	}

	f, err := os.Open(path)
	if err != nil {
		return EncryptHeader{}, &FileError{Op: "open", Path: path, Err: err}
	}

	var buf [EncryptHeaderSize]byte
	n, readErr := io.ReadFull(f, buf[:])
	closeErr := f.Close()
	if readErr != nil {
		if errors.Is(readErr, io.EOF) || errors.Is(readErr, io.ErrUnexpectedEOF) {
			_, parseErr := UnmarshalEncryptHeader(buf[:n])
			return EncryptHeader{}, &FileError{Op: "parse header", Path: path, Err: parseErr}
		}
		return EncryptHeader{}, &FileError{Op: "read header", Path: path, Err: readErr}
	}
	if closeErr != nil {
		return EncryptHeader{}, &FileError{Op: "close", Path: path, Err: closeErr}
	}

	hdr, err := UnmarshalEncryptHeader(buf[:])
	if err != nil {
		return EncryptHeader{}, &FileError{Op: "parse header", Path: path, Err: err}
	}
	return hdr, nil
}

// PeekObfuscateFooter reads and validates the 160-byte CLOB v2 footer from path
// without following symlinks.
func PeekObfuscateFooter(path string) (ObfuscateFooter, error) {
	fi, err := fileio.LstatRegular(path)
	if err != nil {
		return ObfuscateFooter{}, mapFileIOErr("stat", path, err)
	}
	if fi.Size() < ObfuscateFooterSize {
		return ObfuscateFooter{}, &FileError{Op: "read footer", Path: path, Err: ErrInvalidMagic}
	}

	f, err := os.Open(path)
	if err != nil {
		return ObfuscateFooter{}, &FileError{Op: "open", Path: path, Err: err}
	}

	var buf [ObfuscateFooterSize]byte
	_, readErr := f.ReadAt(buf[:], fi.Size()-ObfuscateFooterSize)
	closeErr := f.Close()
	if readErr != nil {
		return ObfuscateFooter{}, &FileError{Op: "read footer", Path: path, Err: readErr}
	}
	if closeErr != nil {
		return ObfuscateFooter{}, &FileError{Op: "close", Path: path, Err: closeErr}
	}

	ftr, err := UnmarshalObfuscateFooter(buf[:])
	if err != nil {
		return ObfuscateFooter{}, &FileError{Op: "parse footer", Path: path, Err: err}
	}
	if uint64(fi.Size()) != ftr.OriginalSize+ObfuscateFooterSize {
		return ObfuscateFooter{}, &FileError{Op: "verify footer size", Path: path, Err: ErrCorruptFooter}
	}
	return ftr, nil
}

// DetectFileKind inspects path's leading and trailing magic bytes without
// reading the entire file or following symlinks.
func DetectFileKind(path string) (FileKind, error) {
	fi, err := fileio.LstatRegular(path)
	if err != nil {
		return FileKindPlain, mapFileIOErr("stat", path, err)
	}

	f, err := os.Open(path)
	if err != nil {
		return FileKindPlain, &FileError{Op: "open", Path: path, Err: err}
	}

	kind := FileKindPlain
	size := fi.Size()
	if size >= EncryptHeaderSize {
		var head [8]byte
		if _, err := f.ReadAt(head[:], 0); err != nil {
			_ = f.Close()
			return FileKindPlain, &FileError{Op: "read magic", Path: path, Err: err}
		}
		if bytes.Equal(head[:], EncryptMagic[:]) {
			kind = FileKindEncrypted
		}
	}
	if kind == FileKindPlain && size >= ObfuscateFooterSize {
		var tail [8]byte
		if _, err := f.ReadAt(tail[:], size-8); err != nil {
			_ = f.Close()
			return FileKindPlain, &FileError{Op: "read magic", Path: path, Err: err}
		}
		if bytes.Equal(tail[:], ObfuscateMagic[:]) {
			kind = FileKindObfuscated
		}
	}

	if err := f.Close(); err != nil {
		return FileKindPlain, &FileError{Op: "close", Path: path, Err: err}
	}
	return kind, nil
}
