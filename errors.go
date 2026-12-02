package celo

import (
	"errors"
	"fmt"
)

// Sentinel errors returned by package celo. Callers should inspect them with
// errors.Is rather than direct equality comparisons.
var (
	// ErrInvalidMagic indicates the file does not start with CELO or end with
	// CLOB magic bytes.
	ErrInvalidMagic = errors.New("celo: invalid magic signature")
	// ErrUnsupportedVersion indicates the header or footer format version is
	// not supported.
	ErrUnsupportedVersion = errors.New("celo: unsupported format version")
	// ErrCorruptHeader indicates a truncated, malformed, or out-of-bounds CELO
	// header.
	ErrCorruptHeader = errors.New("celo: corrupt or out-of-bounds header")
	// ErrCorruptFooter indicates a truncated, malformed, or out-of-bounds CLOB
	// footer.
	ErrCorruptFooter = errors.New("celo: corrupt or out-of-bounds footer")
	// ErrAuthFailed indicates AEAD or HMAC authentication failed due to a wrong
	// key/phrase or tampering.
	ErrAuthFailed = errors.New("celo: authentication failed (wrong key/phrase or tampered data)")
	// ErrKeyModeMismatch indicates the supplied Credential mode does not match
	// the file's recorded KeyMode.
	ErrKeyModeMismatch = errors.New("celo: credential mode does not match file key mode")
	// ErrMissingCredential indicates a required passphrase or keyfile was empty
	// or omitted.
	ErrMissingCredential = errors.New("celo: credential required")
	// ErrAlreadyEncrypted indicates the input file already has a CELO v2 header.
	ErrAlreadyEncrypted = errors.New("celo: file is already encrypted")
	// ErrAlreadyObfuscated indicates the input file already has a CLOB v2
	// footer.
	ErrAlreadyObfuscated = errors.New("celo: file is already obfuscated")
	// ErrDestinationExists indicates the output path already exists and
	// overwrite was not enabled.
	ErrDestinationExists = errors.New("celo: destination file already exists")
	// ErrIsDirectory indicates the target path is a directory rather than a
	// regular file.
	ErrIsDirectory = errors.New("celo: path is a directory")
	// ErrInvalidKeyFile indicates a keyfile has a missing prefix, invalid
	// base64, or wrong byte length.
	ErrInvalidKeyFile = errors.New("celo: invalid keyfile format")
	// ErrChunkOverflow indicates an encrypted stream exceeded the uint32 chunk
	// counter limit (2^32 chunks).
	ErrChunkOverflow = errors.New("celo: stream exceeds maximum chunk count")
	// ErrIrregularFile indicates the target path is a symlink, FIFO, socket, or
	// device node rather than a regular file.
	ErrIrregularFile = errors.New("celo: path is not a regular file")
	// ErrInvalidOptions indicates caller-supplied encryption, obfuscation, or
	// KDF options are outside valid bounds.
	ErrInvalidOptions = errors.New("celo: invalid options")
	// ErrMissingExtension indicates the input file does not end with the
	// expected extension to strip.
	ErrMissingExtension = errors.New("celo: file does not have expected extension")
)

// FileError associates a file path and operation with an underlying error.
// Callers can extract it using errors.AsType[*FileError](err).
type FileError struct {
	// Op is the short operation name (e.g. "encrypt", "open", "read footer").
	Op string
	// Path is the target file path involved in the failure, if any.
	Path string
	// Err is the underlying sentinel or OS error.
	Err error
}

// Error formats the operation, optional path, and underlying error.
func (e *FileError) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.Path == "" {
		return fmt.Sprintf("%s: %v", e.Op, e.Err)
	}
	return fmt.Sprintf("%s %s: %v", e.Op, e.Path, e.Err)
}

// Unwrap returns the underlying error so errors.Is and errors.AsType work
// transparently.
func (e *FileError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}
