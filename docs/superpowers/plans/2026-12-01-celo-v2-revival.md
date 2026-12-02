# Celo v2 Revival Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Rebuild Celo on Go 1.27 with constant-memory streaming AES-256-GCM encryption, sub-second in-place sparse AES-256-CTR obfuscation (`.celob`), saved keyfile support, a fixed cross-platform CLI (`cmd/celo`), and a decoupled Linux/Windows right-click context menu + native dialog helper (`desktop/` + `cmd/celo-menu`).

**Architecture:** Single-module Go 1.27 monorepo (`github.com/rrivera/celo`) with strict package boundaries: the root `celo` package contains pure crypto, format codecs, keyfile management, streaming encryption, and in-place obfuscation using only Go stdlib, `golang.org/x/crypto/argon2`, and `internal/fileio`. Terminal prompts live in `internal/termutil`, while OS context-menu registration (`desktop/menu`) and zero-CGo native dialogs (`desktop/dialog`) power a separate GUI-subsystem binary (`cmd/celo-menu`) with Windows named-pipe multi-select coalescing.

**Tech Stack:** Go 1.27 (`crypto/aes`, `crypto/cipher`, `crypto/hkdf`, `crypto/hmac`, `crypto/sha256`, `clear()`, `errors.Join`, `errors.AsType`), `golang.org/x/crypto/argon2`, `golang.org/x/term`, `golang.org/x/sys`, `github.com/ncruces/zenity`, `github.com/Microsoft/go-winio`.

**Spec:** `docs/superpowers/specs/2026-12-01-celo-v2-revival-design.md`

## Global Constraints

- Go toolchain floor: `go 1.27` in `go.mod`; Go module path stays `module github.com/rrivera/celo` (format version byte is `0x02`).
- Pure Go builds only (`CGO_ENABLED=0` across `linux`, `windows`, and `darwin`).
- Root package `celo` MUST import only Go stdlib, `golang.org/x/crypto/argon2`, and `github.com/rrivera/celo/internal/fileio` (never `golang.org/x/term`, `desktop/...`, `zenity`, or `go-winio`).
- Modern Go 1.27 idioms required: zero secret byte slices with `clear(...)`, check typed errors with `errors.AsType[T](err)`, use `crypto/hkdf` from stdlib, use `strings.CutPrefix`/`strings.CutSuffix`, and run the `use-modern-go` CLI guidelines check when authoring Go files.
- Windows file-handle rule: always `Sync()` (on writes) and explicitly `Close()` every `*os.File` handle **before** calling `os.Rename` or `os.Remove`.
- Legacy 2018 v1 `.celo` compatibility is dropped; legacy subpackages `errors/`, `file/`, and `messages/` are deleted.
- Default extensions: `.celo` for encrypted files, `.celob` for obfuscated files (both overridable with `-ext`, including `-ext ""` to disable renaming).
- Keyfile wire format: `CELO-KEY-V2:<standard-base64-of-32-bytes>\n` written with `0600` permissions on POSIX.

## Review Focus

1. **Hostile or corrupted header/footer parameters (`KDFMemoryKiB = 4_000_000_000`, `KDFThreads = 0`, `ChunkSize = 0`, or `StrideInterval = 0`)**: Parsing an untrusted `.celo` header or `.celob` footer must reject out-of-bounds KDF, chunk, or stride values with `ErrCorruptHeader` / `ErrCorruptFooter` before allocating memory or looping infinitely (pinned in Task 2 & Task 4).
2. **Self-deletion when source and destination refer to the same file (`-rm-source` + `-ow` + `-ext ""`, `./file` vs `file`, or symlinks)**: `EncryptFile` and `DecryptFile` must check `fileio.SamePathOrFile` so `removeSource` never deletes the newly written output file (pinned in Task 3).
3. **Existing destination collision on in-place `ObfuscateFile` / `UnobfuscateFile` when `Overwrite == false`**: If `file.mp4.celob` (or restored `file.mp4`) already exists and `Overwrite` is false, Celo must fail with `ErrDestinationExists` **before** mutating a single byte or appending/truncating the footer on the input file (pinned in Task 4).
4. **Spaces in binary/file paths and pre-existing user actions in Thunar `uca.xml`**: `desktop/menu` must quote executable paths containing spaces on both Linux and Windows, and installing/uninstalling on XFCE must preserve unrelated `<action>` entries in `uca.xml` intact (pinned in Task 6).
5. **User clicks Cancel in a `celo-menu` password, keyfile, overwrite, or mid-stream progress dialog**: Dialog cancellation (`dialog.ErrCanceled` / `context.Canceled`) must clean up any `.celo-tmp-*` file and exit cleanly without popping a spurious error alert dialog (pinned in Task 7).

---

### Task 1: Module Reset, Core Errors, Credentials & Keyfiles

**Files:**
- Modify: `go.mod`, `doc.go`
- Delete: `celo.go`, `cipher.go`, `encrypter.go`, `decrypter.go`, `metadata.go`, `phrase.go`, `errors/errors.go`, `file/file.go`, `messages/messages.go`, `cmd/celo/encrypt.go`, `cmd/celo/decrypt.go`, `cmd/celo/format.go`
- Create: `errors.go`, `credential.go`, `credential_test.go`
- Modify: `cmd/celo/main.go` (temporary minimal `version` entrypoint so `go test ./...` passes from Task 1 onward; expanded in Task 5)

**Interfaces:**
- Consumes: Go 1.27 stdlib (`crypto/hkdf`, `crypto/rand`, `crypto/sha256`, `encoding/base64`, `errors`, `os`), `golang.org/x/crypto/argon2`
- Produces (in `package celo`):
  ```go
  const (
      KeySize       = 32
      SaltSize      = 32
      KeyFilePrefix = "CELO-KEY-V2:"
  )
  type KeyMode uint8
  const (
      KeyModeKeyless KeyMode = 0x00
      KeyModePhrase  KeyMode = 0x01
      KeyModeKeyFile KeyMode = 0x02
  )
  var (
      ErrInvalidMagic        = errors.New("celo: invalid magic signature")
      ErrUnsupportedVersion  = errors.New("celo: unsupported format version")
      ErrCorruptHeader       = errors.New("celo: corrupt or out-of-bounds header")
      ErrCorruptFooter       = errors.New("celo: corrupt or out-of-bounds footer")
      ErrAuthFailed          = errors.New("celo: authentication failed (wrong key/phrase or tampered data)")
      ErrKeyModeMismatch     = errors.New("celo: credential mode does not match file key mode")
      ErrMissingCredential   = errors.New("celo: credential required")
      ErrAlreadyEncrypted    = errors.New("celo: file is already encrypted")
      ErrAlreadyObfuscated   = errors.New("celo: file is already obfuscated")
      ErrDestinationExists   = errors.New("celo: destination file already exists")
      ErrIsDirectory         = errors.New("celo: path is a directory")
      ErrInvalidKeyFile      = errors.New("celo: invalid keyfile format")
      ErrChunkOverflow       = errors.New("celo: stream exceeds maximum chunk count")
  )
  type FileError struct { Op, Path string; Err error }
  type KDFParams struct { Time uint32; MemoryKiB uint32; Threads uint8 }
  func DefaultKDFParams() KDFParams // {Time: 1, MemoryKiB: 65536, Threads: 4}
  func (p KDFParams) Validate() error

  type Credential struct { /* unexported mode + cloned secret slice */ }
  func Keyless() Credential
  func FromEmbeddedKey(raw []byte) (Credential, error) // requires len == 32; used when unobfuscating keyless footer
  func FromPhrase(phrase []byte) (Credential, error)   // rejects empty phrase
  func FromKeyBytes(key []byte) (Credential, error)    // requires len == 32
  func FromKeyFile(path string) (Credential, error)
  func (c Credential) Mode() KeyMode
  func (c *Credential) Wipe() // uses clear()

  func GenerateKeyFile(path string, overwrite bool) error
  func ParseKeyFile(data []byte) ([]byte, error)
  func DeriveEncryptKey(cred Credential, salt []byte, kdf KDFParams) ([]byte, error)
  func DeriveObfuscateKeys(cred Credential, salt []byte, kdf KDFParams) (ctrKey, macKey, embeddedKey []byte, err error)
  ```

- [ ] **Step 1: Remove v1 files, upgrade `go.mod` to Go 1.27, and add minimal `cmd/celo/main.go` stub**

Commit the approved spec first if untracked (`docs/superpowers/specs/2026-12-01-celo-v2-revival-design.md`), delete the listed v1 files, set `go 1.27` in `go.mod`, upgrade `golang.org/x/crypto` + `golang.org/x/term` + `golang.org/x/sys` via `go get`, update `doc.go`, and put a minimal `main()` in `cmd/celo/main.go`.

- [ ] **Step 2: Write failing tests in `credential_test.go`**

```go
func TestGenerateAndLoadKeyFile(t *testing.T) {
	dir := t.TempDir()
	kf := filepath.Join(dir, "my.key")
	if err := GenerateKeyFile(kf, false); err != nil {
		t.Fatalf("GenerateKeyFile: %v", err)
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(kf)
		if got := fi.Mode().Perm(); got != 0o600 {
			t.Fatalf("perm = %o, want 0600", got)
		}
	}
	if err := GenerateKeyFile(kf, false); !errors.Is(err, ErrDestinationExists) {
		t.Fatalf("expected ErrDestinationExists, got %v", err)
	}
	cred, err := FromKeyFile(kf)
	if err != nil || cred.Mode() != KeyModeKeyFile {
		t.Fatalf("FromKeyFile: %v, mode=%v", err, cred.Mode())
	}
}

func TestParseKeyFileValidation(t *testing.T) {
	// Test CRLF trailing whitespace succeeds; bad prefix, wrong decoded length (31B/33B), invalid base64 return ErrInvalidKeyFile.
}

func TestDeriveKeysAndWipe(t *testing.T) {
	// Verify DeriveEncryptKey(Phrase) & DeriveEncryptKey(KeyFile) return 32-byte deterministic keys via hkdf.Key(..., "celo-v2-enc", 32).
	// Verify DeriveObfuscateKeys(Keyless) returns non-zero 32B embeddedKey, ctrKey ("celo-v2-obf-ctr"), macKey ("celo-v2-obf-mac"), and round-trips when re-derived from embeddedKey.
	// Verify FileError matches via errors.AsType[*FileError](err).
}
```

- [ ] **Step 3: Run tests to verify failure**

Run: `go test ./...`
Expected: FAIL with undefined symbols (`GenerateKeyFile`, `FromKeyFile`, etc.).

- [ ] **Step 4: Implement `errors.go` and `credential.go`**

- `KDFParams.Validate()` enforces `Time >= 1 && Time <= 32`, `MemoryKiB >= 8*1024 && MemoryKiB <= 1024*1024`, `Threads >= 1`.
- `DeriveEncryptKey`: for `KeyModePhrase`, derive `ikm := argon2.IDKey(...)`, `defer clear(ikm)`, then `hkdf.Key(sha256.New, ikm, salt, "celo-v2-enc", 32)`; for `KeyModeKeyFile`, pass key bytes directly as `ikm` to `hkdf.Key`.
- `DeriveObfuscateKeys`: for `KeyModeKeyless`, generate 32 random bytes (when `embeddedKey` not already carried) and derive `ctrKey` (`"celo-v2-obf-ctr"`) + `macKey` (`"celo-v2-obf-mac"`). Provide `FromEmbeddedKey(raw []byte) (Credential, error)` for `Unobfuscate` keyless recovery.

- [ ] **Step 5: Run tests and verify pass**

Run: `go test -race -v ./...`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add -A
git commit -m "feat(core): reset module to Go 1.27 with v2 errors, credentials, and keyfiles"
```

---

### Task 2: Binary Format Codecs (`CELO` & `CLOB` v2) and Safe File I/O

**Files:**
- Create: `format.go`, `format_test.go`
- Create: `internal/fileio/fileio.go`, `internal/fileio/fileio_test.go`

**Interfaces:**
- Consumes: `KeyMode`, `KDFParams`, sentinel errors & `FileError` from Task 1
- Produces:
  - In `package celo` (`format.go`):
    ```go
    const (
        FormatVersion        uint8  = 0x02
        EncryptHeaderSize           = 72
        ObfuscateFooterSize         = 160
        DefaultChunkSize     uint32 = 65536
        MinChunkSize         uint32 = 4096
        MaxChunkSize         uint32 = 4 * 1024 * 1024
        DefaultEncryptExt           = "celo"
        DefaultObfuscateExt         = "celob"
    )
    var (
        EncryptMagic   = [8]byte{0x0a, 0x1a, 'C', 'E', 'L', 'O', 0x0a, 0x1a}
        ObfuscateMagic = [8]byte{0x0a, 0x1a, 'C', 'L', 'O', 'B', 0x0a, 0x1a}
    )
    type FileKind uint8
    const (
        FileKindPlain FileKind = iota
        FileKindEncrypted
        FileKindObfuscated
    )
    type EncryptHeader struct {
        Version     uint8
        KeyMode     KeyMode
        Flags       uint16
        ChunkSize   uint32
        KDF         KDFParams
        Salt        [32]byte
        NoncePrefix [8]byte
    }
    func (h EncryptHeader) MarshalBinary() ([EncryptHeaderSize]byte, error)
    func UnmarshalEncryptHeader(buf []byte) (EncryptHeader, error)

    type SparseConfig struct {
        HeadSize        uint32
        TailSize        uint32
        StrideInterval  uint32
        StrideBlockSize uint32
    }
    func DefaultSparseConfig() SparseConfig // 1 MiB, 64 KiB, 16 MiB, 4 KiB
    func (s SparseConfig) Validate() error

    type ObfuscateFooter struct {
        Version      uint8
        KeyMode      KeyMode
        Flags        uint16
        OriginalSize uint64
        Sparse       SparseConfig
        KDF          KDFParams
        Salt         [32]byte
        BaseNonce    [16]byte
        EmbeddedKey  [32]byte
        FooterMAC    [32]byte
    }
    func (f *ObfuscateFooter) Seal(macKey []byte) ([ObfuscateFooterSize]byte, error)
    func UnmarshalObfuscateFooter(buf []byte) (ObfuscateFooter, error)
    func (f ObfuscateFooter) VerifyMAC(macKey []byte) error

    func PeekEncryptHeader(path string) (EncryptHeader, error)
    func PeekObfuscateFooter(path string) (ObfuscateFooter, error)
    func DetectFileKind(path string) (FileKind, error)
    ```
  - In `package fileio` (`internal/fileio/fileio.go`):
    ```go
    func AtomicWrite(ctx context.Context, dst string, perm os.FileMode, overwrite bool, writeFn func(w io.Writer) error) error
    func ReplaceFile(srcPath, dstPath string, overwrite bool) error
    func SamePathOrFile(a, b string) bool
    func OutputPathForAddExt(src, ext string) string
    func OutputPathForStripExt(src, ext string) string
    func GlobFiles(patterns []string, exclude string) ([]string, error)
    ```

- [ ] **Step 1: Write failing tests in `format_test.go` and `internal/fileio/fileio_test.go`**

```go
func TestEncryptHeaderRoundTripAndBounds(t *testing.T) {
	// Verify exact 72-byte layout offsets [0..72) from Spec §6.2.
	// Review Focus #1: verify KDFMemoryKiB=4_000_000_000, KDFThreads=0, ChunkSize=100, non-zero reserved bytes, and Flags!=0 fail with ErrCorruptHeader; Version=1 fails with ErrUnsupportedVersion; bad magic fails with ErrInvalidMagic.
}

func TestObfuscateFooterSealVerifyAndBounds(t *testing.T) {
	// Verify exact 160-byte layout offsets [0..160) from Spec §6.3, including Magic at [152:160] and HMAC-SHA256 over footer[0:120]||footer[152:160].
	// Review Focus #1: verify StrideInterval=0 or StrideBlockSize=0 fails with ErrCorruptFooter; non-zero EmbeddedKey when KeyMode!=KeyModeKeyless fails with ErrCorruptFooter; wrong macKey fails VerifyMAC with ErrAuthFailed.
}

func TestAtomicWriteAndPathHelpers(t *testing.T) {
	// Verify AtomicWrite leaves pre-existing dst untouched when writeFn errors or ctx is canceled, and leaves zero ".celo-tmp-*" files behind.
	// Verify OutputPathForStripExt("dir/.celo", "celo") returns "dir/.celo" (never "dir/").
	// Verify GlobFiles([]string{dir + "/*"}, "") excludes subdirectories even when exclude is empty.
}
```

- [ ] **Step 2: Run tests to verify failure**

Run: `go test ./...`
Expected: FAIL with undefined types/functions.

- [ ] **Step 3: Implement `format.go` and `internal/fileio/fileio.go`**

- Follow exact byte offsets in Spec §6.2 (72 B header) and §6.3 (160 B footer) using `encoding/binary.LittleEndian`.
- In `ReplaceFile(srcPath, dstPath, overwrite)`: no-op if `SamePathOrFile(srcPath, dstPath)`; reject directories (`ErrIsDirectory`) and existing targets when `!overwrite` (`ErrDestinationExists`); rename `srcPath` to `dstPath` safely across POSIX and Windows.
- In `AtomicWrite`: check directory/existence upfront when `!overwrite`; write to `os.CreateTemp(filepath.Dir(dst), ".celo-tmp-*")`, apply `perm`, `Sync()`, `Close()`, and finalize via `ReplaceFile(tmpName, dst, overwrite)`.
- In `OutputPathForStripExt`: inspect `base := filepath.Base(src)` with `strings.CutSuffix(base, "."+cleanExt)`; only strip when trimmed `base != ""` (fixing v1's `"dir/.celo"` -> `"dir/"` bug).

- [ ] **Step 4: Run tests to verify pass**

Run: `go test -race -v ./...`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add format.go format_test.go internal/fileio/
git commit -m "feat(format,fileio): add v2 CELO/CLOB binary codecs and safe atomic file I/O"
```

---

### Task 3: Streaming Chunked AES-256-GCM Encryption & Decryption

**Files:**
- Create: `encrypt.go`, `encrypt_test.go`

**Interfaces:**
- Consumes: Task 1 (`Credential`, `DeriveEncryptKey`, errors), Task 2 (`EncryptHeader`, `DetectFileKind`, `internal/fileio`)
- Produces (in `package celo`):
  ```go
  type ProgressFunc func(processedBytes, totalBytes int64)

  type StreamOptions struct {
      ChunkSize  uint32
      KDF        KDFParams
      TotalBytes int64
      OnProgress ProgressFunc
  }

  type FileOptions struct {
      Extension    string
      HasCustomExt bool // distinguishes -ext "" from unset default
      Overwrite    bool
      RemoveSource bool
      ChunkSize    uint32
      KDF          KDFParams
      OnProgress   ProgressFunc
  }

  func EncryptStream(ctx context.Context, dst io.Writer, src io.Reader, cred Credential, opts StreamOptions) error
  func DecryptStream(ctx context.Context, dst io.Writer, src io.Reader, cred Credential, opts StreamOptions) error
  func EncryptFile(ctx context.Context, srcPath string, cred Credential, opts FileOptions) (string, error)
  func DecryptFile(ctx context.Context, srcPath string, cred Credential, opts FileOptions) (string, error)
  ```

- [ ] **Step 1: Write failing tests in `encrypt_test.go`**

```go
func TestEncryptDecryptStreamSizesAndModes(t *testing.T) {
	// Sizes: 0, 1, 4096, 65535, 65536, 65537, 200_000 bytes (using ChunkSize=4096 and default 65536) across both FromPhrase and FromKeyBytes.
	// Assert 0-byte input still writes 72B header + 16B final GCM tag = 88 bytes.
}

func TestDecryptStreamTamperDetection(t *testing.T) {
	// Flip 1 bit in: header Flags, header ChunkSize, chunk 0 ciphertext, chunk 1 ciphertext; swap chunk 0 & chunk 1; truncate last chunk; drop final chunk -> all MUST return ErrAuthFailed or ErrCorruptHeader with zero unauthenticated bytes leaked past the tampered chunk.
	// Passing KeyModeKeyFile credential to a KeyModePhrase stream MUST return ErrKeyModeMismatch.
}

func TestEncryptDecryptFileSafetyAndCancellation(t *testing.T) {
	// Review Focus #2: EncryptFile with HasCustomExt=true, Extension="", Overwrite=true, RemoveSource=true (and via symlink) MUST succeed and keep the encrypted file intact on disk.
	// Verify mid-stream context cancellation aborts cleanly, removes temp file, and leaves existing destination untouched.
	// Verify EncryptFile rejects already-encrypted or already-obfuscated inputs with ErrAlreadyEncrypted / ErrAlreadyObfuscated.
}
```

- [ ] **Step 2: Run tests to verify failure**

Run: `go test ./...`
Expected: FAIL with undefined `EncryptStream` / `DecryptStream`.

- [ ] **Step 3: Implement `encrypt.go`**

- Per-chunk 12-byte nonce: `NoncePrefix[0:8] || binary.BigEndian.PutUint32(nonce[8:12], chunkIndex)`. Return `ErrChunkOverflow` if `chunkIndex == math.MaxUint32` and more plaintext remains.
- Per-chunk 37-byte AAD: `sha256(headerBytes[:]) (32 B) || uint32_be(chunkIndex) (4 B) || isFinal (1 B)`.
- Streaming lookahead reader on both `EncryptStream` (`ChunkSize + 1` read buffer to detect EOF before sealing) and `DecryptStream` (`ChunkSize + 16 + 1` read buffer to detect final chunk before `aead.Open`).
- `EncryptFile` / `DecryptFile`: open source, stat mode & size, close source handle **before** calling `os.Rename` (when in-place via `-ext ""` + `-ow`) or `os.Remove` (when `RemoveSource && !fileio.SamePathOrFile(srcPath, dstPath)`).

- [ ] **Step 4: Run tests to verify pass**

Run: `go test -race -v ./...`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add encrypt.go encrypt_test.go
git commit -m "feat(encrypt): implement chunked AES-256-GCM streaming encryption and decryption"
```

---

### Task 4: In-Place Sparse AES-256-CTR Obfuscation & Unobfuscation

**Files:**
- Create: `obfuscate.go`, `obfuscate_test.go`

**Interfaces:**
- Consumes: Task 1 (`Credential`, `DeriveObfuscateKeys`, `FromEmbeddedKey`, errors), Task 2 (`ObfuscateFooter`, `SparseConfig`, `DetectFileKind`, `internal/fileio`), Task 3 (`ProgressFunc`)
- Produces (in `package celo`):
  ```go
  type ByteRange struct {
      Offset int64
      Length int64
  }

  type ObfuscateOptions struct {
      Extension    string
      HasCustomExt bool
      Overwrite    bool
      Sparse       SparseConfig
      KDF          KDFParams
      OnProgress   ProgressFunc
  }

  func ComputeSparseRanges(origSize int64, cfg SparseConfig) ([]ByteRange, error)
  func ObfuscateFile(ctx context.Context, path string, cred Credential, opts ObfuscateOptions) (string, error)
  func UnobfuscateFile(ctx context.Context, path string, cred Credential, opts ObfuscateOptions) (string, error)
  ```

- [ ] **Step 1: Write failing tests in `obfuscate_test.go`**

```go
func TestComputeSparseRanges(t *testing.T) {
	cfg := DefaultSparseConfig() // Head=1MiB, Tail=64KiB, Stride=16MiB, Block=4KiB
	// 0 B -> empty slice; 500 KiB -> [{0, 512000}]; 1MiB+64KiB -> [{0, 1114112}];
	// 35 MiB -> [{0, 1MiB}, {16MiB, 4KiB}, {32MiB, 4KiB}, {35MiB-64KiB, 64KiB}].
	// Assert ranges are sorted and strictly non-overlapping.
}

func TestObfuscateUnobfuscateRoundTrips(t *testing.T) {
	// Test 0 B, 1 KiB, 1.5 MiB, and 20 MiB files across Keyless(), FromPhrase(...), and FromKeyBytes(...).
	// On 20 MiB file: verify bytes at offset 0 (head), 16 MiB (stride), and EOF-64KiB (tail) changed, while interior bytes at offset 2 MiB remained untouched; verify file size grew by +160 bytes and extension became ".celob"; after UnobfuscateFile, verify SHA-256 and file size match original byte-for-byte.
}

func TestObfuscateSafetyInvariants(t *testing.T) {
	// Wrong phrase or wrong keyfile on UnobfuscateFile returns ErrAuthFailed and leaves the .celob file 100% byte-identical (pre-mutation FooterMAC verification).
	// Double-obfuscate returns ErrAlreadyObfuscated; obfuscating a .celo file returns ErrAlreadyEncrypted.
	// Review Focus #3: when target path ("sample.bin.celob" on obfuscate or "sample.bin" on unobfuscate) already exists and Overwrite=false, return ErrDestinationExists BEFORE mutating a single byte of the source file.
}
```

- [ ] **Step 2: Run tests to verify failure**

Run: `go test ./...`
Expected: FAIL with undefined `ComputeSparseRanges`, `ObfuscateFile`, `UnobfuscateFile`.

- [ ] **Step 3: Implement `obfuscate.go`**

- Per-range CTR IV (`[16]byte`): `h := sha256.Sum256(append(baseNonce[:], uint64be(r.Offset)...)); copy(iv[0:12], h[0:12])` (`iv[12:16]` zeros). Apply `cipher.NewCTR(block, iv[:])` in 64 KiB chunks via `f.ReadAt` / `f.WriteAt`.
- Pre-flight check destination collision (`os.Lstat(dstPath)`) **before** opening/mutating `path` when `dstPath != path && !opts.Overwrite`.
- On `ObfuscateFile`: transform ranges, write sealed 160 B footer at `origSize`, `f.Sync()`, `f.Close()`, then rename (`ReplaceFile` when `Overwrite` is true).
- On `UnobfuscateFile`: verify `size >= 160`, unmarshal footer, check `uint64(size) == footer.OriginalSize + 160`, derive `ctrKey`/`macKey` (using `FromEmbeddedKey(footer.EmbeddedKey[:])` when `footer.KeyMode == KeyModeKeyless`), verify `footer.VerifyMAC(macKey)` **before any write**, transform ranges, `f.Truncate(int64(footer.OriginalSize))`, `f.Sync()`, `f.Close()`, then rename if path changes.

- [ ] **Step 4: Run tests to verify pass**

Run: `go test -race -v ./...`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add obfuscate.go obfuscate_test.go
git commit -m "feat(obfuscate): implement sub-second in-place sparse AES-256-CTR obfuscation"
```

---

### Task 5: Terminal Passphrase Utility & Full `cmd/celo` CLI

**Files:**
- Create: `internal/termutil/prompt.go`, `internal/termutil/prompt_test.go`
- Create: `cmd/celo/cli.go`, `cmd/celo/credentials.go`, `cmd/celo/cli_test.go`
- Modify: `cmd/celo/main.go`

**Interfaces:**
- Consumes: Tasks 1–4 (`celo`, `internal/fileio`), `golang.org/x/term`
- Produces:
  - In `package termutil` (`internal/termutil/prompt.go`):
    ```go
    type PasswordReader func() ([]byte, error)
    func DefaultPasswordReader() PasswordReader // calls term.ReadPassword(int(os.Stdin.Fd()))
    func ReadPhrase(w io.Writer, prompt string, read PasswordReader) ([]byte, error)
    func ReadAndConfirmPhrase(w io.Writer, retries uint32, read PasswordReader) ([]byte, error)
    ```
  - In `package main` (`cmd/celo`):
    ```go
    func Run(ctx context.Context, args []string, env func(string) string, stdout, stderr io.Writer, readPass termutil.PasswordReader) int
    ```

- [ ] **Step 1: Write failing tests in `internal/termutil/prompt_test.go` and `cmd/celo/cli_test.go`**

```go
func TestReadAndConfirmPhraseRetries(t *testing.T) {
	// 1. Mismatch on attempt 1 + match on attempt 2 (retries=3) -> succeeds (fixes v1 missing continue bug).
	// 2. Empty input on attempt 1 with retries=0 (unlimited) -> retries and succeeds on attempt 2 (fixes v1 uint32 bug).
	// 3. Exhausting all 3 retries returns error.
}

func TestCLIEndToEndCommandsAndFlags(t *testing.T) {
	// Exercise Run(...) across:
	// - keygen -o k.key; encrypt -key k.key a.txt; decrypt a.txt.celo -key k.key (flags both before and after files!)
	// - filename containing "%" (e.g. "100%raw.bin") prints literal filename without fmt verb corruption.
	// - CELO_KEY_FILE set in env: encrypt uses keyfile by default, encrypt -phrase overrides to phrase, obfuscate STILL defaults to keyless, decrypt on a phrase-encrypted file inspects header and prompts for phrase!
	// - mixed-KeyMode decrypt/unobfuscate batch prompts once for phrase items and uses keyfile/keyless for others.
	// - partial batch failure prints per-file error to stderr and returns exit code 1.
	// - unknown subcommand ("celo bogus") fails with exit code 2 instead of encrypting a file named "bogus".
}
```

- [ ] **Step 2: Run tests to verify failure**

Run: `go test ./...`
Expected: FAIL with undefined `termutil` / `Run`.

- [ ] **Step 3: Implement `internal/termutil/prompt.go` and `cmd/celo/{cli.go,credentials.go,main.go}`**

- Implement flexible flag-interspersed argument normalization (`normalizeArgs(args []string, boolFlags map[string]bool)`) so `celo e -ow a.txt` and `celo e a.txt -ow` parse identically with standard `flag.FlagSet`.
- Detect `-ext` presence via `flagSet.Visit` to populate `HasCustomExt` (allowing `-ext ""`).
- Subcommands: `encrypt` (`e`), `decrypt` (`d`), `obfuscate` (`o`), `unobfuscate` (`u`), `keygen` (`k`), `version` (`v`) (plus placeholder hooks `install-menu` / `uninstall-menu` wired in Task 6).
- Print all filenames with `fmt.Fprintln` / `fmt.Fprintf(w, "  %s\n", name)` (never passing user paths as format strings).

- [ ] **Step 4: Run tests and verify Windows cross-build**

Run: `go test -race -v ./... && CGO_ENABLED=0 GOOS=windows go build ./cmd/celo`
Expected: PASS and clean `celo.exe` build check (proving `int(os.Stdin.Fd())` compiles on Windows). Remove any local `celo.exe` artifact if written, or use `-o /dev/null`.

- [ ] **Step 5: Commit**

```bash
git add internal/termutil/ cmd/celo/
git commit -m "feat(cli): implement v2 CLI with keygen, obfuscate, mixed-mode batches, and Windows-safe prompts"
```

---

### Task 6: Desktop Dialog Abstraction & Per-OS Context Menu Registration (`desktop/`)

**Files:**
- Modify: `go.mod`, `go.sum` (add `github.com/ncruces/zenity`), `cmd/celo/cli.go`, `cmd/celo/cli_test.go`
- Create: `desktop/dialog/dialog.go`, `desktop/dialog/zenity.go`, `desktop/dialog/dialog_test.go`
- Create: `desktop/menu/menu.go`, `desktop/menu/menu_linux.go`, `desktop/menu/menu_windows.go`, `desktop/menu/menu_other.go`, `desktop/menu/menu_test.go`

**Interfaces:**
- Consumes: Go stdlib, `github.com/ncruces/zenity`, `golang.org/x/sys/windows/registry` (on Windows)
- Produces:
  - In `package dialog` (`desktop/dialog`):
    ```go
    type Method uint8
    const (
        MethodPassphrase Method = iota + 1
        MethodKeyFile
    )
    var ErrCanceled = errors.New("dialog canceled")

    type ProgressHandle interface {
        SetPercent(pct int) error
        SetText(text string) error
        Close() error
    }

    type Prompter interface {
        Password(title, prompt string) ([]byte, error)
        ConfirmPassword(title, prompt string) ([]byte, error)
        SelectKeyFile(title string) (string, error)
        ChooseCredentialMethod(title string) (Method, error)
        ConfirmOverwrite(path string) (bool, error)
        StartProgress(parent context.Context, title, text string) (context.Context, ProgressHandle, context.CancelFunc, error)
        NotifyInfo(title, message string) error
        NotifyError(title, message string) error
    }
    func NewZenityPrompter() Prompter
    ```
  - In `package menu` (`desktop/menu`):
    ```go
    var ErrUnsupportedOS = errors.New("context menu unsupported on this OS")

    type ActionSpec struct {
        ID    string // "01encrypt", "02encrypt_rm", "03decrypt", "04decrypt_rm", "05obfuscate", "06unobfuscate"
        Label string // "Encrypt", "Encrypt (delete source)", "Decrypt", "Decrypt (delete source)", "Obfuscate (Fast)", "Unobfuscate"
        Args  []string
    }
    func DefaultActions() []ActionSpec

    type Options struct {
        MenuBinaryPath string
        // Optional overrides for deterministic Linux tests:
        XDGDataHome   string
        XDGConfigHome string
        LookPath      func(string) (string, error)
    }
    type InstallReport struct { Targets []string }

    func ResolveMenuBinaryPath() (string, error) // looks next to os.Executable() for celo-menu / celo-menu.exe, then PATH
    func Install(opts Options) (InstallReport, error)
    func Uninstall(opts Options) (InstallReport, error)
    ```

- [ ] **Step 1: Add `github.com/ncruces/zenity` and write failing tests in `desktop/menu/menu_test.go` and `desktop/dialog/dialog_test.go`**

```go
func TestLinuxMenuInstallIdempotencyAndSpaces(t *testing.T) {
	// Review Focus #4: binary path "/tmp/My Celo Tools/celo-menu" (with spaces) + pre-existing ~/.config/Thunar/uca.xml containing a custom <action><name>Open Terminal Here</name>...</action>.
	// Run Install(...) twice -> assert Dolphin servicemenu, Nemo .nemo_action files, Nautilus executable scripts, and Thunar uca.xml are valid, quote the binary path properly, have all 6 DefaultActions(), don't duplicate entries on second Install, and preserve "Open Terminal Here".
	// Run Uninstall(...) -> assert Celo files/entries are removed while "Open Terminal Here" remains intact in uca.xml.
}

func TestWindowsCommandFormatting(t *testing.T) {
	// Test pure helper FormatWindowsCommand(`C:\Program Files\Celo\celo-menu.exe`, []string{"encrypt", "-rm-source"}) == `"C:\Program Files\Celo\celo-menu.exe" encrypt -rm-source "%1"`.
}

func TestRootPackageHasZeroDesktopDeps(t *testing.T) {
	// Run `go list -deps .` and assert none of the transitive imports of root `github.com/rrivera/celo` contain "desktop", "zenity", or "golang.org/x/term".
}
```

- [ ] **Step 2: Run tests to verify failure**

Run: `go test ./...`
Expected: FAIL with missing `desktop/menu` and `desktop/dialog` packages.

- [ ] **Step 3: Implement `desktop/dialog`, `desktop/menu`, and wire `install-menu` / `uninstall-menu` in `cmd/celo/cli.go`**

- Map `zenity.ErrCanceled` to `dialog.ErrCanceled`. In `StartProgress`, spawn a goroutine watching `dlg.Done()` so clicking Cancel in the native progress dialog calls `cancel()` on the returned `context.Context`.
- `menu_windows.go` (`//go:build windows`): creates `HKCU\Software\Classes\*\shell\Celo` (`MUIVerb="Celo"`, `SubCommands=""`) and `shell\<ID>\command` for each of the 6 `DefaultActions()`; `Uninstall` deletes the `Celo` tree cleanly via `registry.DeleteKey` bottom-up (ignoring `ErrNotExist`).
- `menu_linux.go` (`//go:build linux`): configures Dolphin, Nemo, Nautilus scripts, and Thunar (`uca.xml` parsed/updated cleanly preserving unrelated `<action>` elements, marking Celo actions via `<unique-id>celo-v2-...</unique-id>`).
- Wire `celo install-menu [-bin <path>]` and `celo uninstall-menu` in `cmd/celo/cli.go`.

- [ ] **Step 4: Run tests and cross-platform compile checks**

Run: `go test -race -v ./... && CGO_ENABLED=0 GOOS=windows go build -o /dev/null ./desktop/... ./cmd/celo && CGO_ENABLED=0 GOOS=darwin go build -o /dev/null ./desktop/... ./cmd/celo`
Expected: PASS on Linux + zero-error cross-builds on Windows and macOS.

- [ ] **Step 5: Commit**

```bash
git add go.mod go.sum desktop/ cmd/celo/
git commit -m "feat(desktop): add decoupled native dialogs and Linux/Windows context menu installer"
```

---

### Task 7: `cmd/celo-menu` Right-Click Helper & Windows Named-Pipe Coalescer

**Files:**
- Modify: `go.mod`, `go.sum` (add `github.com/Microsoft/go-winio`)
- Create: `cmd/celo-menu/coalesce.go`, `cmd/celo-menu/pipe_windows.go`, `cmd/celo-menu/pipe_other.go`, `cmd/celo-menu/coalesce_test.go`
- Create: `cmd/celo-menu/runner.go`, `cmd/celo-menu/main.go`, `cmd/celo-menu/runner_test.go`

**Interfaces:**
- Consumes: `celo` (Tasks 1–4), `internal/fileio` (Task 2), `desktop/dialog` (Task 6), `github.com/Microsoft/go-winio` (Windows only)
- Produces (in `cmd/celo-menu`):
  ```go
  type PipeTransport struct {
      Listen func(key string) (net.Listener, error)
      Dial   func(key string, timeout time.Duration) (net.Conn, error)
  }

  // CoalesceFiles returns (batchFiles, isPrimary, err). Secondary instances forward their files and receive isPrimary=false.
  func CoalesceFiles(ctx context.Context, actionKey string, files []string, debounce, maxWait time.Duration, tr PipeTransport) ([]string, bool, error)

  func RunMenuAction(ctx context.Context, args []string, ui dialog.Prompter) error
  ```

- [ ] **Step 1: Add `github.com/Microsoft/go-winio` and write failing tests in `cmd/celo-menu/coalesce_test.go` and `cmd/celo-menu/runner_test.go`**

```go
func TestCoalesceFilesConcurrentInvocations(t *testing.T) {
	// Use a local Unix-domain socket PipeTransport in t.TempDir() to simulate 6 concurrent Explorer launches for the same actionKey ("encrypt-rm").
	// Assert exactly 1 goroutine receives isPrimary=true with all 6 deduplicated file paths, and the other 5 receive isPrimary=false with nil error.
}

func TestRunMenuActionWorkflowsAndCancel(t *testing.T) {
	// Using a deterministic mock dialog.Prompter:
	// 1. "encrypt" (keeps source) vs "encrypt -rm-source" (deletes source) with passphrase and keyfile choices, verifying StartProgress updates reach 100%.
	// 2. "decrypt" & "decrypt -rm-source" auto-detect KeyMode from CELO header (no ChooseCredentialMethod prompt needed!).
	// 3. "obfuscate" runs keyless with zero prompts; "unobfuscate" runs keyless silently or prompts once if footer is KeyModePhrase/KeyModeKeyFile.
	// 4. Overwrite conflict calls ConfirmOverwrite: false skips file leaving existing target untouched; true replaces it.
	// 5. Review Focus #5: returning dialog.ErrCanceled from Password/SelectKeyFile/ConfirmOverwrite or canceling the StartProgress context mid-stream cleans up ".celo-tmp-*" and does NOT invoke NotifyError.
}
```

- [ ] **Step 2: Run tests to verify failure**

Run: `go test ./cmd/celo-menu/...`
Expected: FAIL with missing files/functions.

- [ ] **Step 3: Implement `cmd/celo-menu/{coalesce.go,pipe_windows.go,pipe_other.go,runner.go,main.go}`**

- `coalesce.go`: first process whose `tr.Listen(key)` succeeds becomes primary, accepts JSON-encoded `[]string` messages from secondaries, resets `debounce` timer (250 ms) on each arrival up to `maxWait` (1 s), then closes listener and returns deduplicated slice. Secondary dials `tr.Dial(key, 500*time.Millisecond)`, writes JSON slice, and returns `(nil, false, nil)`.
- `pipe_windows.go` (`//go:build windows`): `\\.\pipe\celo-menu-<username>-<sha256(actionKey)[:12]>` via `winio.ListenPipe` (default current-user DACL) and `winio.DialPipe`.
- `pipe_other.go` (`//go:build !windows`): `CoalescePlatform` returns `(files, true, nil)` immediately.
- `runner.go` + `main.go`: catch errors and route non-cancellation errors to `ui.NotifyError("Celo", err.Error())`.

- [ ] **Step 4: Run tests and verify Windows `-H=windowsgui` cross-build**

Run: `go test -race -v ./... && CGO_ENABLED=0 GOOS=windows go build -ldflags="-H=windowsgui" -o /dev/null ./cmd/celo-menu`
Expected: PASS and clean Windows GUI-subsystem build.

- [ ] **Step 5: Commit**

```bash
git add go.mod go.sum cmd/celo-menu/
git commit -m "feat(celo-menu): add GUI right-click helper with Windows named-pipe batch coalescing"
```

---

### Task 8: GoReleaser v2 Configuration, Documentation & Cross-Platform Verification

**Files:**
- Modify: `.goreleaser.yml`, `README.md`

**Interfaces:**
- Consumes: `cmd/celo` (Task 5), `cmd/celo-menu` (Task 7)
- Produces: Release build configuration and user/library documentation

- [ ] **Step 1: Update `.goreleaser.yml` to GoReleaser v2 schema**

Configure `version: 2` with two `builds`:
- `id: celo` (`main: ./cmd/celo`, `binary: celo`, `env: [CGO_ENABLED=0]`, `goos: [linux, windows, darwin]`, `goarch: [amd64, arm64]`).
- `id: celo-menu` (`main: ./cmd/celo-menu`, `binary: celo-menu`, `env: [CGO_ENABLED=0]`, `goos: [linux, windows]`, `goarch: [amd64, arm64]`, conditional Windows `-H=windowsgui` via GoReleaser template `{{- if eq .Os "windows" }}-H=windowsgui{{- end }}`).
- Bundle both binaries into the per-OS archive (`archives:` with `.zip` override for `windows` and `.tar.gz` default) so `ResolveMenuBinaryPath()` finds `celo-menu` right next to `celo`.

- [ ] **Step 2: Rewrite `README.md` for Celo v2**

Document:
- Encryption vs. fast >1 GB in-place sparse obfuscation (`.celo` vs `.celob`) and security trade-offs.
- CLI usage (`encrypt`, `decrypt`, `obfuscate`, `unobfuscate`, `keygen`, `install-menu`, `uninstall-menu`) with passphrase and saved keyfiles (`-key` / `CELO_KEY_FILE`).
- Go library usage (`EncryptFile`, `DecryptFile`, `ObfuscateFile`, `UnobfuscateFile`, `GenerateKeyFile`).
- Linux & Windows right-click context menu setup (`celo install-menu`).

- [ ] **Step 3: Run full verification suite & cross-compilation matrix**

Run:
```bash
go vet ./...
go test -race -count=1 ./...
for target in linux/amd64 linux/arm64 windows/amd64 windows/arm64 darwin/amd64 darwin/arm64; do
  GOOS=${target%/*} GOARCH=${target#*/} CGO_ENABLED=0 go build -o /dev/null ./cmd/celo
done
for target in linux/amd64 linux/arm64 windows/amd64 windows/arm64; do
  ldflags=""
  [ "${target%/*}" = "windows" ] && ldflags="-H=windowsgui"
  GOOS=${target%/*} GOARCH=${target#*/} CGO_ENABLED=0 go build -ldflags="$ldflags" -o /dev/null ./cmd/celo-menu
done
```
Expected: Every vet, race test, and cross-platform build exits `0`.

- [ ] **Step 4: Commit**

```bash
git add .goreleaser.yml README.md
git commit -m "docs,build: update README and GoReleaser v2 config for Celo revival"
```
