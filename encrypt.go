package celo

import (
	"bufio"
	"cmp"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"

	"github.com/rrivera/celo/internal/fileio"
)

const fileIOBufferSize = 256 << 10

// ProgressFunc receives cumulative processed bytes and total expected bytes
// (0 if unknown).
type ProgressFunc func(processedBytes, totalBytes int64)

// StreamOptions configures EncryptStream and DecryptStream.
type StreamOptions struct {
	// ChunkSize is the plaintext chunk size in bytes; 0 defaults to
	// DefaultChunkSize (64 KiB).
	ChunkSize uint32
	// KDF holds Argon2id parameters for KeyModePhrase; zero defaults to
	// DefaultKDFParams().
	KDF KDFParams
	// TotalBytes is the expected input size passed to OnProgress (0 if unknown).
	TotalBytes int64
	// OnProgress is an optional callback invoked after each chunk.
	OnProgress ProgressFunc
}

// FileOptions configures EncryptFile and DecryptFile.
type FileOptions struct {
	// Extension is the custom extension used when HasCustomExt is true.
	Extension string
	// HasCustomExt causes Extension to override DefaultEncryptExt (empty disables renaming).
	HasCustomExt bool
	// Overwrite allows replacing an existing destination file.
	Overwrite bool
	// RemoveSource deletes the source file after a successful write (ignored if src == dst).
	RemoveSource bool
	// ChunkSize is the plaintext chunk size in bytes; 0 defaults to DefaultChunkSize.
	ChunkSize uint32
	// KDF holds Argon2id parameters for KeyModePhrase; zero defaults to DefaultKDFParams().
	KDF KDFParams
	// OnProgress is an optional callback invoked after each chunk.
	OnProgress ProgressFunc
}

// makeChunkNonce builds the unique 12-byte GCM nonce for chunkIndex by
// concatenating the 8-byte header prefix with the 4-byte big-endian counter.
func makeChunkNonce(prefix [8]byte, chunkIndex uint32) [12]byte {
	var nonce [12]byte
	copy(nonce[0:8], prefix[:])
	binary.BigEndian.PutUint32(nonce[8:12], chunkIndex)
	return nonce
}

// makeChunkAAD builds the 37-byte GCM additional authenticated data binding
// the SHA-256 header hash, chunkIndex, and final-chunk flag to prevent header
// tampering, chunk reordering, or stream truncation.
func makeChunkAAD(headerHash [32]byte, chunkIndex uint32, isFinal bool) [37]byte {
	var aad [37]byte
	copy(aad[0:32], headerHash[:])
	binary.BigEndian.PutUint32(aad[32:36], chunkIndex)
	if isFinal {
		aad[36] = 1
	}
	return aad
}

// readAtMostFull fills buf from r, treating both io.EOF and io.ErrUnexpectedEOF
// as a clean end-of-stream signal so callers can identify the final STREAM chunk.
func readAtMostFull(r io.Reader, buf []byte) (int, bool, error) {
	n, err := io.ReadFull(r, buf)
	if err == nil {
		return n, false, nil
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return n, true, nil
	}
	return n, false, err
}

// writeAll writes all of p to w, returning io.ErrShortWrite if a custom writer
// accepts fewer bytes than requested without returning an error.
func writeAll(w io.Writer, p []byte) error {
	n, err := w.Write(p)
	if err != nil {
		return err
	}
	if n != len(p) {
		return io.ErrShortWrite
	}
	return nil
}

// EncryptStream encrypts src to dst using the CELO v2 chunked AES-256-GCM format.
func EncryptStream(ctx context.Context, dst io.Writer, src io.Reader, cred Credential, opts StreamOptions) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	chunkSize := cmp.Or(opts.ChunkSize, DefaultChunkSize)
	if chunkSize < MinChunkSize || chunkSize > MaxChunkSize {
		return fmt.Errorf("%w: chunk size %d out of range [%d,%d]", ErrInvalidOptions, chunkSize, MinChunkSize, MaxChunkSize)
	}

	hdr := EncryptHeader{
		Version:   FormatVersion,
		KeyMode:   cred.Mode(),
		Flags:     0,
		ChunkSize: chunkSize,
	}
	if cred.Mode() == KeyModePhrase {
		hdr.KDF = opts.KDF
		if hdr.KDF == (KDFParams{}) {
			hdr.KDF = DefaultKDFParams()
		} else if err := hdr.KDF.Validate(); err != nil {
			return err
		}
	}
	if _, err := io.ReadFull(rand.Reader, hdr.Salt[:]); err != nil {
		return fmt.Errorf("celo: generate salt: %w", err)
	}
	if _, err := io.ReadFull(rand.Reader, hdr.NoncePrefix[:]); err != nil {
		return fmt.Errorf("celo: generate nonce prefix: %w", err)
	}

	encKey, macKey, err := DeriveEncryptKeys(cred, hdr.Salt[:], hdr.KDF)
	if err != nil {
		return err
	}
	defer clear(encKey)
	defer clear(macKey)

	if err := ctx.Err(); err != nil {
		return err
	}

	rawHdr, err := hdr.Seal(macKey)
	if err != nil {
		return err
	}

	block, err := aes.NewCipher(encKey)
	if err != nil {
		return fmt.Errorf("celo: create aes cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return fmt.Errorf("celo: create gcm: %w", err)
	}

	if err := writeAll(dst, rawHdr[:]); err != nil {
		return err
	}

	hdrHash := sha256.Sum256(rawHdr[:])
	cSize := int(chunkSize)
	// Read one extra lookahead byte so we know whether more plaintext follows
	// before sealing the current chunk with isFinal=false or isFinal=true.
	readBuf := make([]byte, cSize+1)
	defer clear(readBuf)
	ctBuf := make([]byte, 0, cSize+aead.Overhead())

	var (
		chunkIndex uint32
		carry      int
		processed  int64
	)

	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		n, eof, err := readAtMostFull(src, readBuf[carry:])
		if err != nil {
			return err
		}
		total := carry + n

		var (
			chunkPlain []byte
			isFinal    bool
		)
		if !eof && total == cSize+1 {
			chunkPlain = readBuf[:cSize]
			isFinal = false
		} else {
			chunkPlain = readBuf[:total]
			isFinal = true
		}

		nonce := makeChunkNonce(hdr.NoncePrefix, chunkIndex)
		aad := makeChunkAAD(hdrHash, chunkIndex, isFinal)
		sealed := aead.Seal(ctBuf[:0], nonce[:], chunkPlain, aad[:])

		if err := writeAll(dst, sealed); err != nil {
			return err
		}

		processed += int64(len(chunkPlain))
		if opts.OnProgress != nil {
			opts.OnProgress(processed, opts.TotalBytes)
		}

		if isFinal {
			return nil
		}

		if chunkIndex == math.MaxUint32 {
			return ErrChunkOverflow
		}
		chunkIndex++
		readBuf[0] = readBuf[cSize]
		carry = 1
	}
}

// DecryptStream decrypts a CELO v2 chunked AES-256-GCM stream from src to dst.
//
// Each chunk is verified by GCM before being written to dst, but stream
// truncation is only detected when the final chunk is authenticated. Callers
// streaming directly to a side-effecting sink must not act irreversibly on data
// written to dst until DecryptStream returns nil. (DecryptFile avoids this by
// staging output in a temporary file via atomic rename.)
func DecryptStream(ctx context.Context, dst io.Writer, src io.Reader, cred Credential, opts StreamOptions) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	var rawHdr [EncryptHeaderSize]byte
	n, err := io.ReadFull(src, rawHdr[:])
	if err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			_, parseErr := UnmarshalEncryptHeader(rawHdr[:n])
			return parseErr
		}
		return fmt.Errorf("%w: %v", ErrCorruptHeader, err)
	}
	hdr, err := UnmarshalEncryptHeader(rawHdr[:])
	if err != nil {
		return err
	}
	if cred.Mode() != hdr.KeyMode {
		return fmt.Errorf("%w: file requires %s, got %s", ErrKeyModeMismatch, hdr.KeyMode, cred.Mode())
	}

	if err := ctx.Err(); err != nil {
		return err
	}
	encKey, macKey, err := DeriveEncryptKeys(cred, hdr.Salt[:], hdr.KDF)
	if err != nil {
		return err
	}
	defer clear(encKey)
	defer clear(macKey)

	if err := ctx.Err(); err != nil {
		return err
	}
	// Verify key commitment before allocating chunk buffers or reading payload.
	if err := hdr.VerifyMAC(macKey); err != nil {
		return err
	}

	block, err := aes.NewCipher(encKey)
	if err != nil {
		return fmt.Errorf("celo: create aes cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return fmt.Errorf("celo: create gcm: %w", err)
	}

	hdrHash := sha256.Sum256(rawHdr[:])
	cipherChunkLen := int(hdr.ChunkSize) + aead.Overhead()
	// Read one extra lookahead byte so we can authenticate the final chunk with
	// isFinal=1 without requiring length prefixes between chunks.
	readBuf := make([]byte, cipherChunkLen+1)
	plainBuf := make([]byte, 0, hdr.ChunkSize)
	defer clear(plainBuf)

	var (
		chunkIndex uint32
		carry      int
		processed  int64 = EncryptHeaderSize
	)

	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		n, eof, err := readAtMostFull(src, readBuf[carry:])
		if err != nil {
			return err
		}
		total := carry + n
		if total == 0 {
			// Stream ended with no final authenticated chunk (truncated right
			// after header or chunk boundary).
			return ErrAuthFailed
		}

		var (
			chunkCipher []byte
			isFinal     bool
		)
		if !eof && total == cipherChunkLen+1 {
			chunkCipher = readBuf[:cipherChunkLen]
			isFinal = false
		} else {
			chunkCipher = readBuf[:total]
			isFinal = true
		}

		if len(chunkCipher) < aead.Overhead() {
			return ErrAuthFailed
		}

		nonce := makeChunkNonce(hdr.NoncePrefix, chunkIndex)
		aad := makeChunkAAD(hdrHash, chunkIndex, isFinal)
		opened, err := aead.Open(plainBuf[:0], nonce[:], chunkCipher, aad[:])
		if err != nil {
			return ErrAuthFailed
		}

		if len(opened) > 0 {
			if err := writeAll(dst, opened); err != nil {
				return err
			}
		}

		processed += int64(len(chunkCipher))
		if opts.OnProgress != nil {
			opts.OnProgress(processed, opts.TotalBytes)
		}

		if isFinal {
			return nil
		}

		if chunkIndex == math.MaxUint32 {
			return ErrChunkOverflow
		}
		chunkIndex++
		readBuf[0] = readBuf[cipherChunkLen]
		carry = 1
	}
}

func resolveEncryptExt(opts FileOptions) string {
	if opts.HasCustomExt {
		return opts.Extension
	}
	return DefaultEncryptExt
}

// mapFileIOErr translates internal/fileio and os errors into package celo
// sentinel errors wrapped in a *FileError.
func mapFileIOErr(op, path string, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, os.ErrExist) {
		return &FileError{Op: op, Path: path, Err: ErrDestinationExists}
	}
	if errors.Is(err, fileio.ErrIsDir) {
		return &FileError{Op: op, Path: path, Err: ErrIsDirectory}
	}
	if errors.Is(err, fileio.ErrIrregular) {
		return &FileError{Op: op, Path: path, Err: ErrIrregularFile}
	}
	if errors.Is(err, fileio.ErrInvalidExt) {
		return &FileError{Op: op, Path: path, Err: ErrInvalidOptions}
	}
	if _, ok := errors.AsType[*FileError](err); ok {
		return err
	}
	return &FileError{Op: op, Path: path, Err: err}
}

// EncryptFile streams srcPath into an encrypted CELO v2 file atomically.
func EncryptFile(ctx context.Context, srcPath string, cred Credential, opts FileOptions) (string, error) {
	fi, err := fileio.LstatRegular(srcPath)
	if err != nil {
		return "", mapFileIOErr("stat", srcPath, err)
	}

	ext := resolveEncryptExt(opts)
	if err := fileio.ValidateExtension(ext); err != nil {
		return "", mapFileIOErr("encrypt", srcPath, err)
	}

	kind, err := DetectFileKind(srcPath)
	if err != nil {
		return "", err
	}
	switch kind {
	case FileKindEncrypted:
		return "", &FileError{Op: "encrypt", Path: srcPath, Err: ErrAlreadyEncrypted}
	case FileKindObfuscated:
		return "", &FileError{Op: "encrypt", Path: srcPath, Err: ErrAlreadyObfuscated}
	}

	dstPath := fileio.OutputPathForAddExt(srcPath, ext)

	err = fileio.AtomicWrite(ctx, dstPath, fi.Mode().Perm(), opts.Overwrite, func(w io.Writer) error {
		srcFile, err := os.Open(srcPath)
		if err != nil {
			return err
		}
		br := bufio.NewReaderSize(srcFile, fileIOBufferSize)
		bw := bufio.NewWriterSize(w, fileIOBufferSize)
		encErr := EncryptStream(ctx, bw, br, cred, StreamOptions{
			ChunkSize:  opts.ChunkSize,
			KDF:        opts.KDF,
			TotalBytes: fi.Size(),
			OnProgress: opts.OnProgress,
		})
		var flushErr error
		if encErr == nil {
			flushErr = bw.Flush()
		}
		// Explicitly close srcFile before AtomicWrite renames temp -> dstPath
		// (Windows safety).
		closeErr := srcFile.Close()
		return errors.Join(encErr, flushErr, closeErr)
	})
	if err != nil {
		return "", mapFileIOErr("encrypt", dstPath, err)
	}

	if opts.RemoveSource && !fileio.SamePathOrFile(srcPath, dstPath) {
		if err := os.Remove(srcPath); err != nil {
			return dstPath, &FileError{Op: "remove source", Path: srcPath, Err: err}
		}
	}
	return dstPath, nil
}

// DecryptFile streams srcPath into a decrypted output file atomically.
func DecryptFile(ctx context.Context, srcPath string, cred Credential, opts FileOptions) (string, error) {
	fi, err := fileio.LstatRegular(srcPath)
	if err != nil {
		return "", mapFileIOErr("stat", srcPath, err)
	}

	ext := resolveEncryptExt(opts)
	if err := fileio.ValidateExtension(ext); err != nil {
		return "", mapFileIOErr("decrypt", srcPath, err)
	}

	dstPath := fileio.OutputPathForStripExt(srcPath, ext)
	if (!opts.HasCustomExt || ext != "") && dstPath == srcPath {
		return "", &FileError{Op: "decrypt", Path: srcPath, Err: ErrMissingExtension}
	}

	err = fileio.AtomicWrite(ctx, dstPath, fi.Mode().Perm(), opts.Overwrite, func(w io.Writer) error {
		srcFile, err := os.Open(srcPath)
		if err != nil {
			return err
		}
		br := bufio.NewReaderSize(srcFile, fileIOBufferSize)
		bw := bufio.NewWriterSize(w, fileIOBufferSize)
		decErr := DecryptStream(ctx, bw, br, cred, StreamOptions{
			TotalBytes: fi.Size(),
			OnProgress: opts.OnProgress,
		})
		var flushErr error
		if decErr == nil {
			flushErr = bw.Flush()
		}
		closeErr := srcFile.Close()
		return errors.Join(decErr, flushErr, closeErr)
	})
	if err != nil {
		return "", mapFileIOErr("decrypt", dstPath, err)
	}

	if opts.RemoveSource && !fileio.SamePathOrFile(srcPath, dstPath) {
		if err := os.Remove(srcPath); err != nil {
			return dstPath, &FileError{Op: "remove source", Path: srcPath, Err: err}
		}
	}
	return dstPath, nil
}
