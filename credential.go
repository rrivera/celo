package celo

import (
	"bytes"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	// KeySize is the symmetric key size in bytes (AES-256).
	KeySize = 32
	// SaltSize is the per-file random salt length in bytes.
	SaltSize = 32
	// KeyFilePrefix identifies Celo v2 portable keyfiles.
	KeyFilePrefix = "CELO-KEY-V2:"

	minKDFTime      uint32 = 1
	maxKDFTime      uint32 = 32
	minKDFMemoryKiB uint32 = 8 * 1024
	maxKDFMemoryKiB uint32 = 1024 * 1024
	minKDFThreads   uint8  = 1

	hkdfInfoEncrypt      = "celo-v2-enc"
	hkdfInfoObfuscateCTR = "celo-v2-obf-ctr"
	hkdfInfoObfuscateMAC = "celo-v2-obf-mac"
)

// KeyMode identifies how a file's cryptographic keys are derived.
type KeyMode uint8

const (
	// KeyModeKeyless embeds a random 32-byte key in the obfuscation footer.
	KeyModeKeyless KeyMode = 0x00
	// KeyModePhrase derives key material from a user passphrase via Argon2id.
	KeyModePhrase KeyMode = 0x01
	// KeyModeKeyFile derives key material from a 32-byte keyfile via HKDF-SHA256.
	KeyModeKeyFile KeyMode = 0x02
)

// String returns a human-readable name for the KeyMode.
func (m KeyMode) String() string {
	switch m {
	case KeyModeKeyless:
		return "keyless"
	case KeyModePhrase:
		return "passphrase"
	case KeyModeKeyFile:
		return "keyfile"
	default:
		return fmt.Sprintf("unknown(0x%02x)", uint8(m))
	}
}

// KDFParams holds Argon2id parameters stored in file headers and footers.
type KDFParams struct {
	// Time is the number of Argon2id passes (iterations).
	Time uint32
	// MemoryKiB is the Argon2id memory cost in KiB.
	MemoryKiB uint32
	// Threads is the Argon2id parallelism degree.
	Threads uint8
}

// DefaultKDFParams returns the default Argon2id parameters (t=1, m=64 MiB, p=4).
func DefaultKDFParams() KDFParams {
	return KDFParams{
		Time:      1,
		MemoryKiB: 64 * 1024,
		Threads:   4,
	}
}

// Validate checks that KDF parameters fall within safe bounds to prevent
// resource exhaustion from untrusted headers or footers.
func (p KDFParams) Validate() error {
	if p.Time < minKDFTime || p.Time > maxKDFTime {
		return fmt.Errorf("%w: kdf time %d out of range [%d,%d]", ErrCorruptHeader, p.Time, minKDFTime, maxKDFTime)
	}
	if p.MemoryKiB < minKDFMemoryKiB || p.MemoryKiB > maxKDFMemoryKiB {
		return fmt.Errorf("%w: kdf memory %d KiB out of range [%d,%d]", ErrCorruptHeader, p.MemoryKiB, minKDFMemoryKiB, maxKDFMemoryKiB)
	}
	if p.Threads < minKDFThreads {
		return fmt.Errorf("%w: kdf threads %d must be >= %d", ErrCorruptHeader, p.Threads, minKDFThreads)
	}
	return nil
}

// Credential holds key material for encryption, decryption, or obfuscation.
type Credential struct {
	mode   KeyMode
	secret []byte
}

// Keyless returns a keyless credential for self-contained obfuscation.
func Keyless() Credential {
	return Credential{mode: KeyModeKeyless}
}

// FromEmbeddedKey constructs a keyless credential pre-populated with the
// 32-byte embedded key read from an obfuscated file's footer.
func FromEmbeddedKey(raw []byte) (Credential, error) {
	if len(raw) != KeySize {
		return Credential{}, fmt.Errorf("%w: embedded key must be %d bytes", ErrInvalidKeyFile, KeySize)
	}
	return Credential{
		mode:   KeyModeKeyless,
		secret: bytes.Clone(raw),
	}, nil
}

// FromPhrase constructs a passphrase credential. Empty phrases are rejected.
func FromPhrase(phrase []byte) (Credential, error) {
	if len(phrase) == 0 {
		return Credential{}, ErrMissingCredential
	}
	return Credential{
		mode:   KeyModePhrase,
		secret: bytes.Clone(phrase),
	}, nil
}

// FromKeyBytes constructs a keyfile credential from raw 32-byte key material.
func FromKeyBytes(key []byte) (Credential, error) {
	if len(key) != KeySize {
		return Credential{}, fmt.Errorf("%w: key must be %d bytes", ErrInvalidKeyFile, KeySize)
	}
	return Credential{
		mode:   KeyModeKeyFile,
		secret: bytes.Clone(key),
	}, nil
}

// FromKeyFile loads and validates a Celo v2 keyfile from disk.
func FromKeyFile(path string) (Credential, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Credential{}, &FileError{Op: "read keyfile", Path: path, Err: err}
	}
	defer clear(data)

	raw, err := ParseKeyFile(data)
	if err != nil {
		return Credential{}, &FileError{Op: "parse keyfile", Path: path, Err: err}
	}
	return Credential{
		mode:   KeyModeKeyFile,
		secret: raw,
	}, nil
}

// Mode returns the KeyMode of the credential.
func (c Credential) Mode() KeyMode {
	return c.mode
}

// Wipe zeroes any secret material retained by the credential.
func (c *Credential) Wipe() {
	if c == nil {
		return
	}
	clear(c.secret)
	c.secret = nil
}

// GenerateKeyFile creates a new random 32-byte keyfile at path in the
// "CELO-KEY-V2:<base64>\n" format with 0600 permissions on POSIX systems.
// When overwrite is false, creation uses O_EXCL and returns
// ErrDestinationExists if path already exists.
func GenerateKeyFile(path string, overwrite bool) error {
	raw := make([]byte, KeySize)
	defer clear(raw)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return fmt.Errorf("celo: generate random key: %w", err)
	}

	flags := os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	if !overwrite {
		flags = os.O_WRONLY | os.O_CREATE | os.O_EXCL
	}

	f, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return &FileError{Op: "generate keyfile", Path: path, Err: ErrDestinationExists}
		}
		return &FileError{Op: "generate keyfile", Path: path, Err: err}
	}

	line := KeyFilePrefix + base64.StdEncoding.EncodeToString(raw) + "\n"
	_, writeErr := io.WriteString(f, line)
	syncErr := f.Sync()
	closeErr := f.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return &FileError{Op: "write keyfile", Path: path, Err: err}
	}
	return nil
}

// ParseKeyFile validates and decodes a Celo v2 keyfile payload.
func ParseKeyFile(data []byte) ([]byte, error) {
	trimmed := strings.TrimSpace(string(data))
	encoded, ok := strings.CutPrefix(trimmed, KeyFilePrefix)
	if !ok || encoded == "" {
		return nil, ErrInvalidKeyFile
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKeyFile, err)
	}
	if len(raw) != KeySize {
		clear(raw)
		return nil, fmt.Errorf("%w: decoded length %d, want %d", ErrInvalidKeyFile, len(raw), KeySize)
	}
	return raw, nil
}

// DeriveEncryptKey derives the 32-byte AES-256-GCM key for encrypted files
// using Argon2id (for KeyModePhrase) followed by HKDF-SHA256 with the
// "celo-v2-enc" domain separation label. Callers should zero the returned
// slice with clear when finished.
func DeriveEncryptKey(cred Credential, salt []byte, kdf KDFParams) ([]byte, error) {
	if len(salt) != SaltSize {
		return nil, fmt.Errorf("%w: salt length %d, want %d", ErrCorruptHeader, len(salt), SaltSize)
	}

	var ikm []byte
	switch cred.mode {
	case KeyModePhrase:
		if len(cred.secret) == 0 {
			return nil, ErrMissingCredential
		}
		if err := kdf.Validate(); err != nil {
			return nil, err
		}
		ikm = argon2.IDKey(cred.secret, salt, kdf.Time, kdf.MemoryKiB, kdf.Threads, KeySize)
		defer clear(ikm)
	case KeyModeKeyFile:
		if len(cred.secret) != KeySize {
			return nil, ErrMissingCredential
		}
		ikm = cred.secret
	default:
		return nil, fmt.Errorf("%w: encryption requires passphrase or keyfile, got %s", ErrKeyModeMismatch, cred.mode)
	}

	key, err := hkdf.Key(sha256.New, ikm, salt, hkdfInfoEncrypt, KeySize)
	if err != nil {
		return nil, fmt.Errorf("celo: derive encryption key: %w", err)
	}
	return key, nil
}

// DeriveObfuscateKeys derives independent 32-byte AES-CTR and HMAC-SHA256 keys
// via HKDF-SHA256 ("celo-v2-obf-ctr" and "celo-v2-obf-mac"). For KeyModeKeyless,
// it also returns the 32-byte embeddedKey to be stored in the CLOB v2 footer.
// Callers should zero returned key slices with clear when finished.
func DeriveObfuscateKeys(cred Credential, salt []byte, kdf KDFParams) (ctrKey, macKey, embeddedKey []byte, err error) {
	if len(salt) != SaltSize {
		return nil, nil, nil, fmt.Errorf("%w: salt length %d, want %d", ErrCorruptFooter, len(salt), SaltSize)
	}

	var ikm []byte
	switch cred.mode {
	case KeyModeKeyless:
		if len(cred.secret) == KeySize {
			embeddedKey = bytes.Clone(cred.secret)
		} else {
			embeddedKey = make([]byte, KeySize)
			if _, err := io.ReadFull(rand.Reader, embeddedKey); err != nil {
				return nil, nil, nil, fmt.Errorf("celo: generate obfuscation key: %w", err)
			}
		}
		ikm = embeddedKey
	case KeyModePhrase:
		if len(cred.secret) == 0 {
			return nil, nil, nil, ErrMissingCredential
		}
		if err := kdf.Validate(); err != nil {
			return nil, nil, nil, fmt.Errorf("%w: %v", ErrCorruptFooter, err)
		}
		ikm = argon2.IDKey(cred.secret, salt, kdf.Time, kdf.MemoryKiB, kdf.Threads, KeySize)
		defer clear(ikm)
	case KeyModeKeyFile:
		if len(cred.secret) != KeySize {
			return nil, nil, nil, ErrMissingCredential
		}
		ikm = cred.secret
	default:
		return nil, nil, nil, fmt.Errorf("%w: unsupported key mode %s", ErrKeyModeMismatch, cred.mode)
	}

	ctrKey, err = hkdf.Key(sha256.New, ikm, salt, hkdfInfoObfuscateCTR, KeySize)
	if err != nil {
		clear(embeddedKey)
		return nil, nil, nil, fmt.Errorf("celo: derive obfuscate ctr key: %w", err)
	}
	macKey, err = hkdf.Key(sha256.New, ikm, salt, hkdfInfoObfuscateMAC, KeySize)
	if err != nil {
		clear(ctrKey)
		clear(embeddedKey)
		return nil, nil, nil, fmt.Errorf("celo: derive obfuscate mac key: %w", err)
	}
	return ctrKey, macKey, embeddedKey, nil
}
