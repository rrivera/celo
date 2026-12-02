package celo

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/rrivera/celo/internal/fileio"
)

// ByteRange represents a half-open byte interval [Offset, Offset+Length).
type ByteRange struct {
	// Offset is the starting byte offset in the file.
	Offset int64
	// Length is the number of bytes to transform starting at Offset.
	Length int64
}

// ObfuscateOptions configures ObfuscateFile and UnobfuscateFile.
type ObfuscateOptions struct {
	// Extension is the custom extension used when HasCustomExt is true.
	Extension string
	// HasCustomExt causes Extension to override DefaultObfuscateExt (empty
	// disables renaming).
	HasCustomExt bool
	// Overwrite allows replacing an existing destination file.
	Overwrite bool
	// Sparse holds the sparse range geometry; zero defaults to
	// DefaultSparseConfig().
	Sparse SparseConfig
	// KDF holds Argon2id parameters for KeyModePhrase; zero defaults to
	// DefaultKDFParams().
	KDF KDFParams
	// OnProgress is an optional callback invoked after each transformed buffer.
	OnProgress ProgressFunc
}

// ComputeSparseRanges computes the sorted, non-overlapping byte ranges to
// transform in-place for a file of origSize bytes.
func ComputeSparseRanges(origSize int64, cfg SparseConfig) ([]ByteRange, error) {
	if origSize < 0 {
		return nil, fmt.Errorf("%w: negative file size %d", ErrCorruptFooter, origSize)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if origSize == 0 {
		return nil, nil
	}

	head := int64(cfg.HeadSize)
	tail := int64(cfg.TailSize)
	if origSize <= head+tail {
		return []ByteRange{{Offset: 0, Length: origSize}}, nil
	}

	tailStart := origSize - tail
	interval := int64(cfg.StrideInterval)
	block := int64(cfg.StrideBlockSize)

	var ranges []ByteRange
	if head > 0 {
		ranges = append(ranges, ByteRange{Offset: 0, Length: head})
	}
	pos := interval
	for pos < head {
		pos += interval
	}
	for pos < tailStart {
		end := min(pos+block, tailStart)
		if end > pos {
			ranges = append(ranges, ByteRange{Offset: pos, Length: end - pos})
		}
		pos += interval
	}
	if tail > 0 {
		ranges = append(ranges, ByteRange{Offset: tailStart, Length: tail})
	}
	return ranges, nil
}

// resolveObfuscateExt returns the effective obfuscated file extension from opts.
func resolveObfuscateExt(opts ObfuscateOptions) string {
	if opts.HasCustomExt {
		return opts.Extension
	}
	return DefaultObfuscateExt
}

// checkDestinationAvailable verifies dstPath can be written to before any
// in-place mutation begins on srcPath.
func checkDestinationAvailable(srcPath, dstPath string, overwrite bool) error {
	if fileio.SamePathOrFile(srcPath, dstPath) {
		return nil
	}
	fi, err := os.Lstat(dstPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if fi.IsDir() {
		return ErrIsDirectory
	}
	if !overwrite {
		return ErrDestinationExists
	}
	return nil
}

// makeRangeIV derives a unique 16-byte AES-CTR IV for a range starting at
// offset using a 96-bit SHA-256(baseNonce || offset) prefix and a zero 32-bit
// block counter, supporting up to 64 GiB per range without counter overlap.
func makeRangeIV(baseNonce [16]byte, offset int64) [16]byte {
	var in [24]byte
	copy(in[0:16], baseNonce[:])
	binary.BigEndian.PutUint64(in[16:24], uint64(offset))
	sum := sha256.Sum256(in[:])
	var iv [16]byte
	copy(iv[0:12], sum[0:12])
	return iv
}

// transformRangesInPlace XORs each range in f with its per-range AES-256-CTR
// keystream using 64 KiB ReadAt/WriteAt buffers. Because CTR mode is its own
// inverse, the same routine performs both obfuscation and unobfuscation.
func transformRangesInPlace(ctx context.Context, f *os.File, ctrKey []byte, baseNonce [16]byte, ranges []ByteRange, onProgress ProgressFunc) error {
	block, err := aes.NewCipher(ctrKey)
	if err != nil {
		return fmt.Errorf("celo: create aes cipher: %w", err)
	}

	var totalBytes int64
	for _, r := range ranges {
		totalBytes += r.Length
	}

	const bufSize = 64 << 10
	buf := make([]byte, bufSize)
	defer clear(buf)

	var processed int64
	for _, r := range ranges {
		iv := makeRangeIV(baseNonce, r.Offset)
		stream := cipher.NewCTR(block, iv[:])

		remaining := r.Length
		off := r.Offset
		for remaining > 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
			chunk := int(min(remaining, bufSize))
			if _, err := f.ReadAt(buf[:chunk], off); err != nil {
				return err
			}
			stream.XORKeyStream(buf[:chunk], buf[:chunk])
			if _, err := f.WriteAt(buf[:chunk], off); err != nil {
				return err
			}
			off += int64(chunk)
			remaining -= int64(chunk)
			processed += int64(chunk)
			if onProgress != nil {
				onProgress(processed, totalBytes)
			}
		}
	}
	return nil
}

// ObfuscateFile transforms path in-place using sparse AES-256-CTR, appends the
// authenticated 160-byte CLOB v2 footer, and renames to add the configured
// extension (default ".celob").
func ObfuscateFile(ctx context.Context, path string, cred Credential, opts ObfuscateOptions) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}

	kind, err := DetectFileKind(path)
	if err != nil {
		return "", err
	}
	switch kind {
	case FileKindEncrypted:
		return "", &FileError{Op: "obfuscate", Path: path, Err: ErrAlreadyEncrypted}
	case FileKindObfuscated:
		return "", &FileError{Op: "obfuscate", Path: path, Err: ErrAlreadyObfuscated}
	}

	ext := resolveObfuscateExt(opts)
	dstPath := fileio.OutputPathForAddExt(path, ext)
	// Pre-flight check BEFORE opening for write or mutating any byte.
	if err := checkDestinationAvailable(path, dstPath, opts.Overwrite); err != nil {
		return "", &FileError{Op: "obfuscate", Path: dstPath, Err: err}
	}

	sparse := opts.Sparse
	if sparse == (SparseConfig{}) {
		sparse = DefaultSparseConfig()
	}
	if err := sparse.Validate(); err != nil {
		return "", &FileError{Op: "obfuscate", Path: path, Err: err}
	}

	kdf := opts.KDF
	if cred.Mode() == KeyModePhrase && kdf == (KDFParams{}) {
		kdf = DefaultKDFParams()
	}
	if cred.Mode() != KeyModePhrase {
		kdf = KDFParams{}
	}

	var salt [SaltSize]byte
	if _, err := io.ReadFull(rand.Reader, salt[:]); err != nil {
		return "", fmt.Errorf("celo: generate salt: %w", err)
	}
	var baseNonce [16]byte
	if _, err := io.ReadFull(rand.Reader, baseNonce[:]); err != nil {
		return "", fmt.Errorf("celo: generate base nonce: %w", err)
	}

	ctrKey, macKey, embeddedKey, err := DeriveObfuscateKeys(cred, salt[:], kdf)
	if err != nil {
		return "", &FileError{Op: "obfuscate", Path: path, Err: err}
	}
	defer clear(ctrKey)
	defer clear(macKey)
	defer clear(embeddedKey)

	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return "", &FileError{Op: "open", Path: path, Err: err}
	}

	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return "", &FileError{Op: "stat", Path: path, Err: err}
	}
	if fi.IsDir() {
		_ = f.Close()
		return "", &FileError{Op: "obfuscate", Path: path, Err: ErrIsDirectory}
	}
	origSize := fi.Size()

	ranges, err := ComputeSparseRanges(origSize, sparse)
	if err != nil {
		_ = f.Close()
		return "", &FileError{Op: "obfuscate", Path: path, Err: err}
	}

	ftr := ObfuscateFooter{
		Version:      FormatVersion,
		KeyMode:      cred.Mode(),
		Flags:        0,
		OriginalSize: uint64(origSize),
		Sparse:       sparse,
		KDF:          kdf,
		Salt:         salt,
		BaseNonce:    baseNonce,
	}
	if cred.Mode() == KeyModeKeyless {
		copy(ftr.EmbeddedKey[:], embeddedKey)
	}
	rawFooter, err := ftr.Seal(macKey)
	if err != nil {
		_ = f.Close()
		return "", &FileError{Op: "obfuscate", Path: path, Err: err}
	}

	if err := transformRangesInPlace(ctx, f, ctrKey, baseNonce, ranges, opts.OnProgress); err != nil {
		_ = f.Close()
		return "", &FileError{Op: "obfuscate", Path: path, Err: err}
	}

	if _, err := f.WriteAt(rawFooter[:], origSize); err != nil {
		_ = f.Close()
		return "", &FileError{Op: "write footer", Path: path, Err: err}
	}

	syncErr := f.Sync()
	closeErr := f.Close()
	if err := errors.Join(syncErr, closeErr); err != nil {
		return "", &FileError{Op: "close", Path: path, Err: err}
	}

	if err := fileio.ReplaceFile(path, dstPath, opts.Overwrite); err != nil {
		return "", mapFileIOErr("obfuscate", dstPath, err)
	}
	return dstPath, nil
}

// UnobfuscateFile verifies the CLOB v2 footer MAC before mutating any byte,
// reverses the sparse AES-256-CTR transformation in-place, strips the 160-byte
// footer via Truncate, and strips the configured extension (default ".celob").
func UnobfuscateFile(ctx context.Context, path string, cred Credential, opts ObfuscateOptions) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}

	ftr, err := PeekObfuscateFooter(path)
	if err != nil {
		return "", err
	}

	ext := resolveObfuscateExt(opts)
	dstPath := fileio.OutputPathForStripExt(path, ext)
	// Pre-flight destination collision check BEFORE opening for write or mutating any byte.
	if err := checkDestinationAvailable(path, dstPath, opts.Overwrite); err != nil {
		return "", &FileError{Op: "unobfuscate", Path: dstPath, Err: err}
	}

	effectiveCred := cred
	if ftr.KeyMode == KeyModeKeyless {
		effectiveCred, err = FromEmbeddedKey(ftr.EmbeddedKey[:])
		if err != nil {
			return "", &FileError{Op: "unobfuscate", Path: path, Err: err}
		}
		defer effectiveCred.Wipe()
	} else if cred.Mode() != ftr.KeyMode {
		return "", &FileError{
			Op:   "unobfuscate",
			Path: path,
			Err:  fmt.Errorf("%w: file requires %s, got %s", ErrKeyModeMismatch, ftr.KeyMode, cred.Mode()),
		}
	}

	ctrKey, macKey, _, err := DeriveObfuscateKeys(effectiveCred, ftr.Salt[:], ftr.KDF)
	if err != nil {
		return "", &FileError{Op: "unobfuscate", Path: path, Err: err}
	}
	defer clear(ctrKey)
	defer clear(macKey)

	// Authenticate footer BEFORE mutating a single byte of the file.
	if err := ftr.VerifyMAC(macKey); err != nil {
		return "", &FileError{Op: "unobfuscate", Path: path, Err: err}
	}

	origSize := int64(ftr.OriginalSize)
	ranges, err := ComputeSparseRanges(origSize, ftr.Sparse)
	if err != nil {
		return "", &FileError{Op: "unobfuscate", Path: path, Err: err}
	}

	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return "", &FileError{Op: "open", Path: path, Err: err}
	}

	if err := transformRangesInPlace(ctx, f, ctrKey, ftr.BaseNonce, ranges, opts.OnProgress); err != nil {
		_ = f.Close()
		return "", &FileError{Op: "unobfuscate", Path: path, Err: err}
	}

	if err := f.Truncate(origSize); err != nil {
		_ = f.Close()
		return "", &FileError{Op: "truncate footer", Path: path, Err: err}
	}

	syncErr := f.Sync()
	closeErr := f.Close()
	if err := errors.Join(syncErr, closeErr); err != nil {
		return "", &FileError{Op: "close", Path: path, Err: err}
	}

	if err := fileio.ReplaceFile(path, dstPath, opts.Overwrite); err != nil {
		return "", mapFileIOErr("unobfuscate", dstPath, err)
	}
	return dstPath, nil
}
