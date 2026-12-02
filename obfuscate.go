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
	"path/filepath"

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
	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCorruptFooter, err)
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

	// Compute the first interior stride offset at or after head in O(1).
	pos := interval
	if head > 0 {
		pos = ((head + interval - 1) / interval) * interval
	}

	var strideCount int64
	if pos < tailStart {
		strideCount = (tailStart-pos-1)/interval + 1
	}
	totalRanges := strideCount
	if head > 0 {
		totalRanges++
	}
	if tail > 0 {
		totalRanges++
	}
	if totalRanges > MaxSparseRanges {
		return nil, fmt.Errorf("%w: sparse range count %d exceeds maximum %d", ErrCorruptFooter, totalRanges, MaxSparseRanges)
	}

	ranges := make([]ByteRange, 0, totalRanges)
	if head > 0 {
		ranges = append(ranges, ByteRange{Offset: 0, Length: head})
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

func resolveObfuscateExt(opts ObfuscateOptions) string {
	if opts.HasCustomExt {
		return opts.Extension
	}
	return DefaultObfuscateExt
}

// checkDestinationAvailable verifies dstPath can be written to before any
// in-place mutation begins on srcPath.
func checkDestinationAvailable(srcPath, dstPath string, overwrite bool) error {
	if filepath.Clean(srcPath) == filepath.Clean(dstPath) {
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
	if !fi.Mode().IsRegular() {
		return ErrIrregularFile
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

// hashFileRanges computes the SHA-256 digest over all sparse ranges in f
// without mutating the file, honoring ctx cancellation between reads.
func hashFileRanges(ctx context.Context, f *os.File, ranges []ByteRange) ([32]byte, error) {
	const bufSize = 64 << 10
	buf := make([]byte, bufSize)
	defer clear(buf)

	h := sha256.New()
	for _, r := range ranges {
		remaining := r.Length
		off := r.Offset
		for remaining > 0 {
			if err := ctx.Err(); err != nil {
				return [32]byte{}, err
			}
			chunk := int(min(remaining, bufSize))
			if _, err := f.ReadAt(buf[:chunk], off); err != nil {
				return [32]byte{}, err
			}
			h.Write(buf[:chunk])
			off += int64(chunk)
			remaining -= int64(chunk)
		}
	}

	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

// rollbackRanges reverses any already-written range prefixes using the exact
// per-range AES-CTR keystream so an OS I/O error leaves the file intact.
func rollbackRanges(f *os.File, block cipher.Block, baseNonce [16]byte, written []ByteRange) {
	const bufSize = 64 << 10
	buf := make([]byte, bufSize)
	defer clear(buf)

	for _, w := range written {
		if w.Length <= 0 {
			continue
		}
		iv := makeRangeIV(baseNonce, w.Offset)
		stream := cipher.NewCTR(block, iv[:])

		remaining := w.Length
		off := w.Offset
		for remaining > 0 {
			chunk := int(min(remaining, bufSize))
			if _, err := f.ReadAt(buf[:chunk], off); err != nil {
				return
			}
			stream.XORKeyStream(buf[:chunk], buf[:chunk])
			if _, err := f.WriteAt(buf[:chunk], off); err != nil {
				return
			}
			off += int64(chunk)
			remaining -= int64(chunk)
		}
	}
}

// transformRangesInPlace XORs each range in f with its per-range AES-256-CTR
// keystream using 64 KiB ReadAt/WriteAt buffers and returns the SHA-256 digest
// of the transformed output bytes. Once in-place mutation begins, cooperative
// context cancellation is intentionally deferred so the fast sparse pass cannot
// stop half-way; unexpected I/O errors trigger an automatic CTR rollback.
func transformRangesInPlace(f *os.File, ctrKey []byte, baseNonce [16]byte, ranges []ByteRange, onProgress ProgressFunc) ([32]byte, error) {
	block, err := aes.NewCipher(ctrKey)
	if err != nil {
		return [32]byte{}, fmt.Errorf("celo: create aes cipher: %w", err)
	}

	var totalBytes int64
	for _, r := range ranges {
		totalBytes += r.Length
	}

	const bufSize = 64 << 10
	buf := make([]byte, bufSize)
	defer clear(buf)

	h := sha256.New()
	written := make([]ByteRange, 0, len(ranges))
	var processed int64

	for _, r := range ranges {
		iv := makeRangeIV(baseNonce, r.Offset)
		stream := cipher.NewCTR(block, iv[:])

		remaining := r.Length
		off := r.Offset
		var rangeWritten int64
		for remaining > 0 {
			chunk := int(min(remaining, bufSize))
			if _, err := f.ReadAt(buf[:chunk], off); err != nil {
				if rangeWritten > 0 {
					written = append(written, ByteRange{Offset: r.Offset, Length: rangeWritten})
				}
				rollbackRanges(f, block, baseNonce, written)
				return [32]byte{}, err
			}
			stream.XORKeyStream(buf[:chunk], buf[:chunk])
			if _, err := f.WriteAt(buf[:chunk], off); err != nil {
				if rangeWritten > 0 {
					written = append(written, ByteRange{Offset: r.Offset, Length: rangeWritten})
				}
				rollbackRanges(f, block, baseNonce, written)
				return [32]byte{}, err
			}
			h.Write(buf[:chunk])
			off += int64(chunk)
			remaining -= int64(chunk)
			rangeWritten += int64(chunk)
			processed += int64(chunk)
			if onProgress != nil {
				onProgress(processed, totalBytes)
			}
		}
		written = append(written, ByteRange{Offset: r.Offset, Length: rangeWritten})
	}

	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

// ObfuscateFile transforms path in-place using sparse AES-256-CTR, appends the
// authenticated 160-byte CLOB v2 footer, and renames to add the configured
// extension (default ".celob").
func ObfuscateFile(ctx context.Context, path string, cred Credential, opts ObfuscateOptions) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}

	if _, err := fileio.LstatRegular(path); err != nil {
		return "", mapFileIOErr("stat", path, err)
	}

	ext := resolveObfuscateExt(opts)
	if err := fileio.ValidateExtension(ext); err != nil {
		return "", mapFileIOErr("obfuscate", path, err)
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
	if cred.Mode() == KeyModePhrase {
		if kdf == (KDFParams{}) {
			kdf = DefaultKDFParams()
		} else if err := kdf.Validate(); err != nil {
			return "", &FileError{Op: "obfuscate", Path: path, Err: err}
		}
	} else {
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

	// Final safe cancellation point before modifying any bytes on disk.
	if err := ctx.Err(); err != nil {
		return "", err
	}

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
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return "", &FileError{Op: "obfuscate", Path: path, Err: ErrIrregularFile}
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
	if err := ftr.Validate(); err != nil {
		_ = f.Close()
		return "", &FileError{Op: "obfuscate", Path: path, Err: err}
	}

	// Reserve and persist the 160-byte footer slot before mutating byte 0 so
	// ENOSPC or quota failures leave the original file completely untouched.
	provisional := ftr.marshalWithoutMAC()
	if _, err := f.WriteAt(provisional[:], origSize); err != nil {
		_ = f.Truncate(origSize)
		_ = f.Close()
		return "", &FileError{Op: "write footer", Path: path, Err: err}
	}
	if err := f.Sync(); err != nil {
		_ = f.Truncate(origSize)
		_ = f.Close()
		return "", &FileError{Op: "sync footer", Path: path, Err: err}
	}

	cipherHash, err := transformRangesInPlace(f, ctrKey, baseNonce, ranges, opts.OnProgress)
	if err != nil {
		_ = f.Truncate(origSize)
		_ = f.Sync()
		_ = f.Close()
		return "", &FileError{Op: "obfuscate", Path: path, Err: err}
	}

	rawFooter, err := ftr.Seal(macKey, cipherHash)
	if err != nil {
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

// UnobfuscateFile verifies the CLOB v2 footer and ciphertext-range MAC before
// mutating any byte, reverses the sparse AES-256-CTR transformation in-place,
// strips the 160-byte footer via Truncate, and strips the configured extension
// (default ".celob").
func UnobfuscateFile(ctx context.Context, path string, cred Credential, opts ObfuscateOptions) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}

	if _, err := fileio.LstatRegular(path); err != nil {
		return "", mapFileIOErr("stat", path, err)
	}

	ext := resolveObfuscateExt(opts)
	if err := fileio.ValidateExtension(ext); err != nil {
		return "", mapFileIOErr("unobfuscate", path, err)
	}

	dstPath := fileio.OutputPathForStripExt(path, ext)
	if (!opts.HasCustomExt || ext != "") && dstPath == path {
		return "", &FileError{Op: "unobfuscate", Path: path, Err: ErrMissingExtension}
	}

	ftr, err := PeekObfuscateFooter(path)
	if err != nil {
		return "", err
	}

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

	if err := ctx.Err(); err != nil {
		return "", err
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

	// Authenticate both footer metadata and transformed ciphertext ranges BEFORE
	// mutating a single byte of the file.
	cipherHash, err := hashFileRanges(ctx, f, ranges)
	if err != nil {
		_ = f.Close()
		return "", &FileError{Op: "unobfuscate", Path: path, Err: err}
	}
	if err := ftr.VerifyMAC(macKey, cipherHash); err != nil {
		_ = f.Close()
		return "", &FileError{Op: "unobfuscate", Path: path, Err: err}
	}

	if err := ctx.Err(); err != nil {
		_ = f.Close()
		return "", err
	}

	if _, err := transformRangesInPlace(f, ctrKey, ftr.BaseNonce, ranges, opts.OnProgress); err != nil {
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
