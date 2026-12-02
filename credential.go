package celo

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"

	"github.com/rrivera/celo/internal/fileio"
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
	maxKDFThreads   uint8  = 64

	maxKeyFileBytes = 4096
	maxPhraseBytes  = 64 * 1024

	hkdfInfoEncryptGCM   = "celo-v2-enc-gcm"
	hkdfInfoEncryptMAC   = "celo-v2-enc-mac"
	hkdfInfoObfuscateCTR = "celo-v2-obf-ctr"
	hkdfInfoObfuscateMAC = "celo-v2-obf-mac"
)

func modeHKDFInfo(label string, mode KeyMode) string {
	return label + "\x00" + string([]byte{byte(mode)})
}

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

// DefaultKDFParams returns the default Argon2id parameters (t=3, m=64 MiB, p=4)
// matching RFC 9106 section 4's second recommended profile.
func DefaultKDFParams() KDFParams {
	return KDFParams{
		Time:      3,
		MemoryKiB: 64 * 1024,
		Threads:   4,
	}
}

// validate checks Argon2id parameter bounds without attaching a caller-specific
// sentinel error so headers, footers, and option validators can wrap it cleanly.
func (p KDFParams) validate() error {
	if p.Time < minKDFTime || p.Time > maxKDFTime {
		return fmt.Errorf("kdf time %d out of range [%d,%d]", p.Time, minKDFTime, maxKDFTime)
	}
	if p.MemoryKiB < minKDFMemoryKiB || p.MemoryKiB > maxKDFMemoryKiB {
		return fmt.Errorf("kdf memory %d KiB out of range [%d,%d]", p.MemoryKiB, minKDFMemoryKiB, maxKDFMemoryKiB)
	}
	if p.Threads < minKDFThreads || p.Threads > maxKDFThreads {
		return fmt.Errorf("kdf threads %d out of range [%d,%d]", p.Threads, minKDFThreads, maxKDFThreads)
	}
	if p.MemoryKiB < 8*uint32(p.Threads) {
		return fmt.Errorf("kdf memory %d KiB must be >= 8*threads (%d)", p.MemoryKiB, 8*uint32(p.Threads))
	}
	return nil
}

// Validate checks that KDF parameters fall within safe bounds to prevent
// resource exhaustion from untrusted headers, footers, or caller options.
func (p KDFParams) Validate() error {
	if err := p.validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidOptions, err)
	}
	return nil
}

// credentialState holds mutable secret material shared across value copies of a
// Credential so Wipe invalidates every copy atomically and without data races.
type credentialState struct {
	// mu protects secret and wiped against concurrent derivation and Wipe calls.
	mu sync.RWMutex
	// secret stores raw passphrase or 32-byte key material until wiped.
	secret []byte
	// wiped records whether Wipe has permanently invalidated this credential.
	wiped bool
}

// Credential holds key material for encryption, decryption, or obfuscation.
type Credential struct {
	// mode records whether the credential is keyless, passphrase, or keyfile based.
	mode KeyMode
	// state points to shared secret storage invalidated atomically by Wipe.
	state *credentialState
}

// Keyless returns a keyless credential for self-contained obfuscation.
func Keyless() Credential {
	return Credential{
		mode:  KeyModeKeyless,
		state: &credentialState{},
	}
}

// FromEmbeddedKey constructs a keyless credential pre-populated with the
// 32-byte embedded key read from an obfuscated file's footer.
func FromEmbeddedKey(raw []byte) (Credential, error) {
	if len(raw) != KeySize {
		return Credential{}, fmt.Errorf("%w: embedded key must be %d bytes", ErrInvalidKeyFile, KeySize)
	}
	if isAllZero(raw) {
		return Credential{}, fmt.Errorf("%w: all-zero embedded key is not allowed", ErrInvalidKeyFile)
	}
	return Credential{
		mode: KeyModeKeyless,
		state: &credentialState{
			secret: bytes.Clone(raw),
		},
	}, nil
}

// FromPhrase constructs a passphrase credential from raw bytes (UTF-8 NFC is
// recommended for cross-platform consistency). Empty or overly long phrases are
// rejected.
func FromPhrase(phrase []byte) (Credential, error) {
	if len(phrase) == 0 {
		return Credential{}, ErrMissingCredential
	}
	if len(phrase) > maxPhraseBytes {
		return Credential{}, fmt.Errorf("%w: passphrase exceeds %d bytes", ErrInvalidOptions, maxPhraseBytes)
	}
	return Credential{
		mode: KeyModePhrase,
		state: &credentialState{
			secret: bytes.Clone(phrase),
		},
	}, nil
}

// FromKeyBytes constructs a keyfile credential from raw 32-byte key material.
func FromKeyBytes(key []byte) (Credential, error) {
	if len(key) != KeySize {
		return Credential{}, fmt.Errorf("%w: key must be %d bytes", ErrInvalidKeyFile, KeySize)
	}
	if isAllZero(key) {
		return Credential{}, fmt.Errorf("%w: all-zero key is not allowed", ErrInvalidKeyFile)
	}
	return Credential{
		mode: KeyModeKeyFile,
		state: &credentialState{
			secret: bytes.Clone(key),
		},
	}, nil
}

// FromKeyFile loads and validates a Celo v2 keyfile from disk without following
// symlinks or reading unbounded files.
func FromKeyFile(path string) (Credential, error) {
	fi, err := fileio.LstatRegular(path)
	if err != nil {
		return Credential{}, mapFileIOErr("read keyfile", path, err)
	}
	if fi.Size() > maxKeyFileBytes {
		return Credential{}, &FileError{
			Op:   "read keyfile",
			Path: path,
			Err:  fmt.Errorf("%w: file exceeds %d bytes", ErrInvalidKeyFile, maxKeyFileBytes),
		}
	}

	f, err := os.Open(path)
	if err != nil {
		return Credential{}, &FileError{Op: "read keyfile", Path: path, Err: err}
	}
	data, readErr := io.ReadAll(io.LimitReader(f, maxKeyFileBytes+1))
	closeErr := f.Close()
	defer clear(data)
	if err := errors.Join(readErr, closeErr); err != nil {
		return Credential{}, &FileError{Op: "read keyfile", Path: path, Err: err}
	}
	if len(data) > maxKeyFileBytes {
		return Credential{}, &FileError{
			Op:   "read keyfile",
			Path: path,
			Err:  fmt.Errorf("%w: file exceeds %d bytes", ErrInvalidKeyFile, maxKeyFileBytes),
		}
	}

	raw, err := ParseKeyFile(data)
	if err != nil {
		return Credential{}, &FileError{Op: "parse keyfile", Path: path, Err: err}
	}
	return Credential{
		mode: KeyModeKeyFile,
		state: &credentialState{
			secret: raw,
		},
	}, nil
}

// Mode returns the KeyMode of the credential.
func (c Credential) Mode() KeyMode {
	return c.mode
}

// Wipe zeroes any secret material retained by the credential and invalidates
// all value copies sharing it.
func (c *Credential) Wipe() {
	if c == nil || c.state == nil {
		return
	}
	c.state.mu.Lock()
	clear(c.state.secret)
	c.state.secret = nil
	c.state.wiped = true
	c.state.mu.Unlock()
}

// cloneSecret returns a freshly cloned copy of the credential's secret bytes
// under a read lock, rejecting uninitialized or wiped credentials.
func (c Credential) cloneSecret() ([]byte, error) {
	if c.state == nil {
		return nil, ErrMissingCredential
	}
	c.state.mu.RLock()
	defer c.state.mu.RUnlock()
	if c.state.wiped {
		return nil, ErrMissingCredential
	}
	if len(c.state.secret) == 0 {
		return nil, nil
	}
	return bytes.Clone(c.state.secret), nil
}

// GenerateKeyFile atomically creates a new random 32-byte keyfile at path in
// the "CELO-KEY-V2:<base64>\n" format with 0600 permissions on POSIX systems.
// Symlinks and directories are rejected, and when overwrite is false an
// existing destination returns ErrDestinationExists.
func GenerateKeyFile(path string, overwrite bool) error {
	if fi, err := os.Lstat(path); err == nil {
		if fi.IsDir() {
			return &FileError{Op: "generate keyfile", Path: path, Err: ErrIsDirectory}
		}
		if !fi.Mode().IsRegular() {
			return &FileError{Op: "generate keyfile", Path: path, Err: ErrIrregularFile}
		}
		if !overwrite {
			return &FileError{Op: "generate keyfile", Path: path, Err: ErrDestinationExists}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return &FileError{Op: "generate keyfile", Path: path, Err: err}
	}

	raw := make([]byte, KeySize)
	defer clear(raw)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return fmt.Errorf("celo: generate random key: %w", err)
	}

	// Format directly into a zeroable byte buffer so the secret key is never
	// copied into an immutable Go string on the heap.
	var buf [64]byte
	defer clear(buf[:])
	n := copy(buf[:], KeyFilePrefix)
	base64.StdEncoding.Encode(buf[n:], raw)
	n += base64.StdEncoding.EncodedLen(KeySize)
	buf[n] = '\n'
	n++

	err := fileio.AtomicWrite(context.Background(), path, 0o600, overwrite, func(w io.Writer) error {
		return writeAll(w, buf[:n])
	})
	if err != nil {
		return mapFileIOErr("generate keyfile", path, err)
	}
	return nil
}

// ParseKeyFile validates and decodes a Celo v2 keyfile payload using byte
// slices only so secret material is not copied into immutable heap strings.
func ParseKeyFile(data []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(data)
	encoded, ok := bytes.CutPrefix(trimmed, []byte(KeyFilePrefix))
	if !ok || len(encoded) == 0 {
		return nil, ErrInvalidKeyFile
	}

	raw := make([]byte, base64.StdEncoding.DecodedLen(len(encoded)))
	n, err := base64.StdEncoding.Decode(raw, encoded)
	if err != nil {
		clear(raw)
		return nil, fmt.Errorf("%w: %v", ErrInvalidKeyFile, err)
	}
	raw = raw[:n]
	if len(raw) != KeySize {
		clear(raw)
		return nil, fmt.Errorf("%w: decoded length %d, want %d", ErrInvalidKeyFile, len(raw), KeySize)
	}
	if isAllZero(raw) {
		clear(raw)
		return nil, fmt.Errorf("%w: all-zero key is not allowed", ErrInvalidKeyFile)
	}
	return raw, nil
}

// DeriveEncryptKeys derives independent 32-byte AES-256-GCM encryption and
// header-commitment HMAC keys via Argon2id (for KeyModePhrase) followed by
// mode-bound HKDF-SHA256. Callers should zero both returned slices with clear.
func DeriveEncryptKeys(cred Credential, salt []byte, kdf KDFParams) (encKey, macKey []byte, err error) {
	if len(salt) != SaltSize {
		return nil, nil, fmt.Errorf("%w: salt length %d, want %d", ErrCorruptHeader, len(salt), SaltSize)
	}

	secret, err := cred.cloneSecret()
	if err != nil {
		return nil, nil, err
	}
	defer clear(secret)

	var ikm []byte
	switch cred.mode {
	case KeyModePhrase:
		if len(secret) == 0 {
			return nil, nil, ErrMissingCredential
		}
		if err := kdf.validate(); err != nil {
			return nil, nil, fmt.Errorf("%w: %v", ErrCorruptHeader, err)
		}
		ikm = argon2.IDKey(secret, salt, kdf.Time, kdf.MemoryKiB, kdf.Threads, KeySize)
		defer clear(ikm)
	case KeyModeKeyFile:
		if len(secret) != KeySize {
			return nil, nil, ErrMissingCredential
		}
		ikm = secret
	default:
		return nil, nil, fmt.Errorf("%w: encryption requires passphrase or keyfile, got %s", ErrKeyModeMismatch, cred.mode)
	}

	encKey, err = hkdf.Key(sha256.New, ikm, salt, modeHKDFInfo(hkdfInfoEncryptGCM, cred.mode), KeySize)
	if err != nil {
		return nil, nil, fmt.Errorf("celo: derive encryption key: %w", err)
	}
	macKey, err = hkdf.Key(sha256.New, ikm, salt, modeHKDFInfo(hkdfInfoEncryptMAC, cred.mode), KeySize)
	if err != nil {
		clear(encKey)
		return nil, nil, fmt.Errorf("celo: derive header mac key: %w", err)
	}
	return encKey, macKey, nil
}

// DeriveEncryptKey derives the 32-byte AES-256-GCM key for encrypted files.
// Callers should zero the returned slice with clear when finished.
func DeriveEncryptKey(cred Credential, salt []byte, kdf KDFParams) ([]byte, error) {
	encKey, macKey, err := DeriveEncryptKeys(cred, salt, kdf)
	clear(macKey)
	return encKey, err
}

// DeriveObfuscateKeys derives independent 32-byte AES-CTR and HMAC-SHA256 keys
// via mode-bound HKDF-SHA256. For KeyModeKeyless, it also returns the 32-byte
// embeddedKey to be stored in the CLOB v2 footer. Callers should zero returned
// key slices with clear when finished.
func DeriveObfuscateKeys(cred Credential, salt []byte, kdf KDFParams) (ctrKey, macKey, embeddedKey []byte, err error) {
	if len(salt) != SaltSize {
		return nil, nil, nil, fmt.Errorf("%w: salt length %d, want %d", ErrCorruptFooter, len(salt), SaltSize)
	}

	secret, err := cred.cloneSecret()
	if err != nil {
		return nil, nil, nil, err
	}
	defer clear(secret)

	var ikm []byte
	switch cred.mode {
	case KeyModeKeyless:
		if len(secret) == KeySize {
			embeddedKey = bytes.Clone(secret)
		} else {
			embeddedKey = make([]byte, KeySize)
			if _, err := io.ReadFull(rand.Reader, embeddedKey); err != nil {
				return nil, nil, nil, fmt.Errorf("celo: generate obfuscation key: %w", err)
			}
		}
		ikm = embeddedKey
	case KeyModePhrase:
		if len(secret) == 0 {
			return nil, nil, nil, ErrMissingCredential
		}
		if err := kdf.validate(); err != nil {
			return nil, nil, nil, fmt.Errorf("%w: %v", ErrCorruptFooter, err)
		}
		ikm = argon2.IDKey(secret, salt, kdf.Time, kdf.MemoryKiB, kdf.Threads, KeySize)
		defer clear(ikm)
	case KeyModeKeyFile:
		if len(secret) != KeySize {
			return nil, nil, nil, ErrMissingCredential
		}
		ikm = secret
	default:
		return nil, nil, nil, fmt.Errorf("%w: unsupported key mode %s", ErrKeyModeMismatch, cred.mode)
	}

	ctrKey, err = hkdf.Key(sha256.New, ikm, salt, modeHKDFInfo(hkdfInfoObfuscateCTR, cred.mode), KeySize)
	if err != nil {
		clear(embeddedKey)
		return nil, nil, nil, fmt.Errorf("celo: derive obfuscate ctr key: %w", err)
	}
	macKey, err = hkdf.Key(sha256.New, ikm, salt, modeHKDFInfo(hkdfInfoObfuscateMAC, cred.mode), KeySize)
	if err != nil {
		clear(ctrKey)
		clear(embeddedKey)
		return nil, nil, nil, fmt.Errorf("celo: derive obfuscate mac key: %w", err)
	}
	return ctrKey, macKey, embeddedKey, nil
}
