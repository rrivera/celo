package celo

import (
	"errors"
	"fmt"
)

// Sentinel errors returned by package celo.
var (
	ErrInvalidMagic       = errors.New("celo: invalid magic signature")
	ErrUnsupportedVersion = errors.New("celo: unsupported format version")
	ErrCorruptHeader      = errors.New("celo: corrupt or out-of-bounds header")
	ErrCorruptFooter      = errors.New("celo: corrupt or out-of-bounds footer")
	ErrAuthFailed         = errors.New("celo: authentication failed (wrong key/phrase or tampered data)")
	ErrKeyModeMismatch    = errors.New("celo: credential mode does not match file key mode")
	ErrMissingCredential  = errors.New("celo: credential required")
	ErrAlreadyEncrypted   = errors.New("celo: file is already encrypted")
	ErrAlreadyObfuscated  = errors.New("celo: file is already obfuscated")
	ErrDestinationExists  = errors.New("celo: destination file already exists")
	ErrIsDirectory        = errors.New("celo: path is a directory")
	ErrInvalidKeyFile     = errors.New("celo: invalid keyfile format")
	ErrChunkOverflow      = errors.New("celo: stream exceeds maximum chunk count")
)

// FileError associates a file path and operation with an underlying error.
type FileError struct {
	Op   string
	Path string
	Err  error
}

func (e *FileError) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.Path == "" {
		return fmt.Sprintf("%s: %v", e.Op, e.Err)
	}
	return fmt.Sprintf("%s %s: %v", e.Op, e.Path, e.Err)
}

func (e *FileError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}
