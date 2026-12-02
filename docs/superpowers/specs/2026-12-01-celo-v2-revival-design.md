# Celo v2 Revival — Design Specification

Date: 2026-12-01  
Repository: `github.com/rrivera/celo`  
Target Go Version: Go 1.27 (`go1.27.2`)  
Module Versioning: Go module path remains `github.com/rrivera/celo` (existing tags are `v0.0.0` / `v0.0.1`, so module releases proceed as `v0.x` / `v1.0.0`; "v2" / `0x02` refers strictly to the binary file format version) *(our call)*

---

## 1. Intent & Why

Celo began in 2018 as a small Go CLI and library for local file encryption with a user-defined secret phrase. An audit of the original codebase surfaced zero tests, a broken Windows build, full-file in-memory buffering (`io.ReadAll`) that cannot handle multi-GB files, several data-loss bugs (inverted file-existence checks, `-rm-source` self-deletion, unclosed handles before delete on Windows), and outdated dependencies.

This revival modernizes Celo onto **Go 1.27** with a clean **v2** architecture that:

1. Fixes all correctness, Windows-safety, and streaming-memory issues in full authenticated file encryption.
2. Adds **saved keyfile support** alongside passphrases so users can automate or avoid typing phrases repeatedly.
3. Adds **sub-second in-place sparse obfuscation** for large (>1 GB) files—supporting both keyless (self-contained) and keyed operation—so hiding big files from casual browsing, OS thumbnails, and indexers doesn't incur gigabytes of disk I/O or heavy CPU work.
4. Provides **cross-platform right-click context menu integration** (Linux and Windows) in a cleanly separated desktop package and companion GUI-subsystem binary, keeping core `celo` completely free of UI/desktop dependencies.

---

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
- **Pure, minimal core library (`github.com/rrivera/celo`)**: Streaming encryption/decryption, in-place sparse obfuscation/unobfuscation, and keyfile generation/loading with only Go stdlib + `golang.org/x/crypto`. Zero TTY, dialog, or OS shell-menu imports.
- **Multi-GB scalability**:
  - Encryption/decryption runs in constant memory (~128 KiB buffers) via chunked AES-256-GCM.
  - Obfuscation/unobfuscation runs in-place in milliseconds on 10+ GB files with near-zero extra disk space.
- **Flexible credentials**:
  - Passphrase (Argon2id) and explicit keyfile (`celo keygen`, `-key <path>`, `CELO_KEY_FILE`).
  - Obfuscation supports **both** keyless (random key embedded in authenticated footer) and keyed (passphrase or keyfile).
- **Cross-platform reliability**:
  - Core library and CLI build (`CGO_ENABLED=0`) and work cleanly on **Linux, Windows, and macOS**.
  - Context menu installation/uninstallation and native dialogs work cleanly on **Linux and Windows**, structured behind per-OS build tags so macOS can be added later.
- **No console flash on Windows**: Right-click menu actions invoke a tiny Windows GUI-subsystem companion binary (`celo-menu.exe` compiled with `-ldflags="-H=windowsgui"`).
- **Comprehensive verification**: Full unit and round-trip tests (including cross-compilation verification for Windows, Linux, and macOS).

### Non-Goals
- **Legacy v1 (2018) `.celo` file compatibility**: Explicitly dropped. No v1 reader or migration path is required.
- **macOS right-click menu / Finder Sync Extension / Quick Actions**: Out of scope for this revival (core CLI/lib still compiles and runs on macOS).
- **Windows 11 MSIX / COM `IExplorerCommand` top-level context menu**: Out of scope (requires C++/C# DLL + code-signing certificate). Per-user HKCU Registry context menu (top-level on Win10, *"Show more options"* on Win11) is used instead.
- **OS Keyring / Credential Manager integration**: Out of scope; explicit keyfiles are used instead.
- **Full cryptographic confidentiality in obfuscation mode**: Obfuscation intentionally leaves untouched interior chunks for sub-second speed on multi-GB files; users needing full confidentiality use `encrypt`.

### Anti-Goals
- **Silent data corruption or accidental file deletion**:
  - Wrong phrase/key on `unobfuscate` must never mutate the target file.
  - `-rm-source` must never delete the newly written output file when source and destination paths coincide.
  - Failed writes must never delete a pre-existing target file.
  - Open file handles must always be explicitly closed before `os.Rename` or `os.Remove` (mandatory on Windows).
- **Silent CLI failure**: Multi-file batches must report per-file errors to stderr and exit non-zero if any file failed.
- **Coupling desktop/UI dependencies into the core `celo` package**: Library consumers must never compile or link dialog or registry packages.

---

## 3. Constraints

- **Go 1.27** (`go 1.27` in `go.mod`), using modern Go idioms (`crypto/hkdf`, `clear()`, `errors.Join`, `errors.AsType`, `strings.CutSuffix`, `range` over int, etc.).
- **Pure Go (`CGO_ENABLED=0`)**: No CGo dependencies anywhere so cross-compilation works from any host OS.
- **No admin/root privileges required** to install or uninstall right-click context menus (per-user paths on Linux, `HKEY_CURRENT_USER` on Windows).
- **Single repository** (`github.com/rrivera/celo`).

---

## 4. Approaches Considered

Three architectural approaches were evaluated:

1. **Approach 1: Single-Module Monorepo with Clean Package Split *(Selected)***
   - One `go.mod` (`go 1.27`) with strict package boundaries: root `celo` (pure crypto/obfuscate/keyfile), `internal/fileio`, `desktop/menu`, `desktop/dialog` (using zero-CGo `ncruces/zenity`), `cmd/celo` (full CLI including `install-menu`/`uninstall-menu`), and `cmd/celo-menu` (GUI-subsystem right-click helper).
   - *Trade-off*: Root `go.mod` lists desktop dependencies, though Go's per-package compilation and module pruning ensure library-only importers never compile or link them. Gives the simplest versioning, GoReleaser packaging, and single-CLI ergonomics (`celo install-menu`).
2. **Approach 2: Multi-Module Monorepo (`go.mod` + `desktop/go.mod`)**
   - Strictly separates root `go.mod` (only `x/crypto`) from `desktop/go.mod`.
   - *Trade-off*: Cleanest possible root `go.mod`, at the cost of dual module versioning (`v2.x` + `desktop/v2.x`), `go.work` management, and moving `install-menu` off `celo` onto `celo-menu`.
3. **Approach 3: Single-Module with Zero Third-Party Dialog Dependencies**
   - Same layout as Approach 1, but hand-rolls `os/exec` wrappers over `kdialog`/`zenity` on Linux and PowerShell WinForms on Windows.
   - *Trade-off*: Fewer dependencies, but noticeably slower Windows dialogs (~300–500 ms PowerShell startup) and more custom OS glue to maintain.

**Why Approach 1 won**: Best balance of clean Go package isolation, instant zero-CGo Win32/Linux native dialogs, zero Windows console flashes via `cmd/celo-menu`, and simple single-module release management.

---

## 5. Package Layout & Architecture

```text
github.com/rrivera/celo/
├── go.mod                      # module github.com/rrivera/celo (go 1.27)
├── doc.go
├── errors.go                   # Sentinel & structured errors (stdlib errors.Is / errors.AsType)
├── credential.go               # Credential types (Phrase, KeyFile, Keyless) & keyfile I/O
├── format.go                   # v2 Encrypt header + v2 Obfuscate footer binary codecs
├── encrypt.go                  # Streaming chunked AES-256-GCM Encrypt / Decrypt + file helpers
├── obfuscate.go                # In-place sparse AES-256-CTR Obfuscate / Unobfuscate
├── internal/
│   ├── fileio/                 # Atomic temp-file write, Windows-safe close-before-rename/remove, safe Glob
│   └── termutil/               # Terminal passphrase prompt & confirmation (imports golang.org/x/term)
├── desktop/
│   ├── dialog/                 # Thin UI dialog interface + ncruces/zenity implementation
│   └── menu/                   # Context menu install/uninstall (menu_linux.go, menu_windows.go, menu_other.go)
├── cmd/
│   ├── celo/                   # Main CLI binary
│   └── celo-menu/              # Right-click helper binary (-H=windowsgui on Windows)
└── .goreleaser.yml             # Updated to GoReleaser v2 config building both binaries
```

**Dependency rules**:
- Root package `celo` imports **only** Go stdlib, `golang.org/x/crypto/argon2`, and `internal/fileio`. It never imports `golang.org/x/term`, `desktop/...`, or `ncruces/zenity`.
- Legacy subpackages (`errors/`, `file/`, `messages/`) are removed and replaced by idiomatic root `errors.go` and `internal/fileio` *(our call: drops the custom 2018 `errors.E` hierarchy in favor of standard Go wrapped errors + `errors.Is`/`errors.AsType`, since no legacy compatibility is required)*.

---

## 6. Cryptographic & Binary Format Specifications

### 6.1 Keyfile Format

Generated by `celo.GenerateKeyFile` / `celo keygen`:
- 32 cryptographically random bytes from `crypto/rand.Reader`.
- Encoded as a single-line recognizable text file:
  ```text
  CELO-KEY-V2:<standard-base64-of-32-bytes>\n
  ```
- Created with `0600` file permissions on Unix (and `O_CREATE|O_EXCL` unless overwrite is explicitly requested).
- On load: trims trailing whitespace/CRLF, requires exact `CELO-KEY-V2:` prefix, decodes base64, and validates length == 32 bytes.

### 6.2 Encrypted File Format (`CELO` v2 — Streaming Chunked AES-256-GCM)

#### Header (Fixed 72 Bytes)

| Offset | Size | Field | Encoding / Value |
|---|---|---|---|
| `0..8` | 8 B | Magic | `\x0a\x1aCELO\x0a\x1a` |
| `8` | 1 B | Version | `0x02` |
| `9` | 1 B | KeyMode | `0x01` = Passphrase (Argon2id), `0x02` = Keyfile (HKDF-SHA256) |
| `10..12` | 2 B | Flags | `uint16` LE (`0x0000`) |
| `12..16` | 4 B | ChunkSize | `uint32` LE (default `65536` = 64 KiB; valid range `4 KiB..4 MiB`) |
| `16..20` | 4 B | KDFTime | `uint32` LE (`1` for Phrase, `0` for Keyfile) |
| `20..24` | 4 B | KDFMemoryKiB | `uint32` LE (`65536` = 64 MiB for Phrase, `0` for Keyfile) |
| `24` | 1 B | KDFThreads | `uint8` (`4` for Phrase, `0` for Keyfile) |
| `25..32` | 7 B | Reserved | Zero bytes |
| `32..64` | 32 B | Salt | Random 32 bytes from `crypto/rand` |
| `64..72` | 8 B | NoncePrefix | Random 8 bytes from `crypto/rand` |

#### Key Derivation
- **Mode `0x01` (Passphrase)**:
  1. `ikm = argon2.IDKey(phrase, salt, kdfTime, kdfMemoryKiB, kdfThreads, 32)`
  2. `aeadKey = hkdf.Key(sha256.New, ikm, salt, "celo-v2-enc", 32)` (Go stdlib `crypto/hkdf`)
  3. Zero `ikm` via `clear(ikm)`.
- **Mode `0x02` (Keyfile)**:
  1. `aeadKey = hkdf.Key(sha256.New, keyBytes, salt, "celo-v2-enc", 32)`
- Always `defer clear(aeadKey)` after initializing the AES-256-GCM cipher.

#### Chunked Stream Framing (STREAM Construction)
- Plaintext is split into chunks of `ChunkSize` bytes (`chunkIndex = 0, 1, 2, ...`, `uint32`).
- Every non-final chunk has exact plaintext length `ChunkSize` (ciphertext length `ChunkSize + 16`).
- The final chunk has plaintext length `0..ChunkSize` (`isFinal = 1`). A 0-byte input file produces exactly one final chunk (0 plaintext bytes + 16-byte GCM tag), preventing silent truncation to an empty stream.
- **Per-chunk 12-byte GCM nonce**: `NoncePrefix[0:8] || uint32_be(chunkIndex)`. (Supports up to $2^{32}$ chunks = 256 TiB at 64 KiB/chunk; return an explicit error if `chunkIndex` would overflow `uint32`.)
- **Per-chunk 37-byte AAD**: `SHA256(header[0:72]) (32 B) || uint32_be(chunkIndex) (4 B) || isFinal (1 B)`.
  - Authenticates the entire header (including KDF params, mode, chunk size, reserved bytes).
  - Prevents chunk reordering, duplication, dropping, or stream truncation.
- **Streaming reader lookahead**: Decrypter reads up to `ChunkSize + 16 + 1` bytes per iteration; if fewer than `ChunkSize + 16 + 1` bytes are returned before `io.EOF`, the chunk is authenticated with `isFinal = 1`; otherwise the extra 1 byte seeds the next chunk buffer and the current chunk is authenticated with `isFinal = 0`.

#### File Writing, Cancellation & Atomicity (Encrypt / Decrypt)
- Core streaming APIs accept `context.Context` and an optional progress callback (`func(processedBytes, totalBytes int64)`) checked on every chunk iteration so both CLI and `celo-menu` can report real-time progress and cancel multi-GB operations cleanly without leaking partial files.
- Always write output to a temporary file in the **same directory** as the destination (`os.CreateTemp(filepath.Dir(dst), ".celo-tmp-*")`), copying the source file's permissions on POSIX where supported.
- On error or context cancellation: close and remove the temp file; pre-existing destination files are never truncated or deleted.
- On success: `Sync()` and explicitly `Close()` both source and temp files **before** checking overwrite rules and renaming temp -> destination.
  - When `overwrite == false`: check/refuse if destination already exists (and avoid clobbering).
  - When `overwrite == true`: on Windows, if destination exists and `os.Rename` fails with existence/access semantics, handle replacement safely (or remove closed target only after temp is synced, or use platform atomic replace).
- If `removeSource == true`: only remove the source file if `sourcePath` and `destPath` do **not** resolve to the same file (via `os.SameFile` / cleaned path check), and only after all handles are closed and rename succeeded. Return an error if `os.Remove` fails rather than ignoring it.

---

### 6.3 Obfuscated File Format (`CLOB` v2 — In-Place Sparse AES-256-CTR + Footer)

#### Range Selection (Deterministic from `origSize` and Footer Parameters)
Default parameters *(our call—configurable in the library)*:
- `HeadSize = 1 MiB` (`1_048_576`)
- `TailSize = 64 KiB` (`65_536`)
- `StrideInterval = 16 MiB` (`16_777_216`)
- `StrideBlockSize = 4 KiB` (`4_096`)

Given original file length `origSize`:
1. If `origSize == 0`: no byte ranges transformed (footer still appended).
2. If `origSize <= HeadSize + TailSize`: single contiguous range `[0, origSize)`. (Small files are 100% obfuscated.)
3. Otherwise:
   - Head: `[0, HeadSize)`
   - Strided interior blocks: for `pos = StrideInterval; pos < origSize - TailSize; pos += StrideInterval`, transform `[pos, min(pos + StrideBlockSize, origSize - TailSize))` (skipping any `pos < HeadSize` so ranges never overlap; if `pos < HeadSize`, advance to first multiple `>= HeadSize`).
   - Tail: `[origSize - TailSize, origSize)`.

Ranges are strictly sorted and non-overlapping. For a 10 GB file with defaults, Celo touches ~1 MiB + 64 KiB + ~640 × 4 KiB ≈ **3.6 MiB** total—completing in tens of milliseconds with zero file copy.

#### Key Derivation & Per-Range CTR Stream
- Base 32-byte `secret`:
  - **KeyMode `0x00` (Keyless)**: 32 random bytes generated on obfuscate and stored in `EmbeddedKey` in the footer.
  - **KeyMode `0x01` (Passphrase)**: `argon2.IDKey(phrase, salt, kdfTime, kdfMemoryKiB, kdfThreads, 32)` (not stored).
  - **KeyMode `0x02` (Keyfile)**: 32 bytes from keyfile (not stored).
- Derive two independent keys via `crypto/hkdf` (SHA-256):
  - `ctrKey = hkdf.Key(sha256.New, secret, salt, "celo-v2-obf-ctr", 32)`
  - `macKey = hkdf.Key(sha256.New, secret, salt, "celo-v2-obf-mac", 32)`
- For each range starting at byte offset `rangeOffset`:
  - Derive a unique 16-byte CTR IV: `iv[0:12] = SHA256(baseNonce[0:16] || uint64_be(rangeOffset))[0:12]`, `iv[12:16] = 0x00000000`.
  - Apply `cipher.NewCTR(aesBlock, iv)` in-place using a small reusable buffer (e.g. 64 KiB) via `ReadAt` / `WriteAt`.

#### Appended Footer (Fixed 160 Bytes at EOF)

| Offset | Size | Field | Encoding / Value |
|---|---|---|---|
| `0` | 1 B | Version | `0x02` |
| `1` | 1 B | KeyMode | `0x00` = Keyless, `0x01` = Passphrase, `0x02` = Keyfile |
| `2..4` | 2 B | Flags | `uint16` LE (`0x0000`) |
| `4..12` | 8 B | OriginalSize | `uint64` LE (original file size before footer) |
| `12..16` | 4 B | HeadSize | `uint32` LE |
| `16..20` | 4 B | TailSize | `uint32` LE |
| `20..24` | 4 B | StrideInterval | `uint32` LE |
| `24..28` | 4 B | StrideBlockSize | `uint32` LE |
| `28..32` | 4 B | KDFTime | `uint32` LE (`1` for Phrase, else `0`) |
| `32..36` | 4 B | KDFMemoryKiB | `uint32` LE (`65536` for Phrase, else `0`) |
| `36` | 1 B | KDFThreads | `uint8` (`4` for Phrase, else `0`) |
| `37..40` | 3 B | Reserved | Zero bytes |
| `40..72` | 32 B | Salt | Random 32 bytes |
| `72..88` | 16 B | BaseNonce | Random 16 bytes |
| `88..120` | 32 B | EmbeddedKey | Random 32 bytes if `KeyMode == 0x00`, else zeros |
| `120..152` | 32 B | FooterMAC | `HMAC-SHA256(macKey, footer[0:120] || footer[152:160])` |
| `152..160` | 8 B | Magic | `\x0a\x1aCLOB\x0a\x1a` |

#### Safety Invariants for Obfuscate / Unobfuscate
- **Double-obfuscation guard**: Before obfuscating, check EOF for `CLOB` magic (and start of file for `CELO` magic). Reject already-obfuscated or already-encrypted files with a typed error (`ErrAlreadyObfuscated` / `ErrAlreadyEncrypted`).
- **Pre-mutation authentication on unobfuscate**:
  1. Verify file size `>= 160` and EOF matches `CLOB` magic.
  2. Parse footer and verify `actualFileSize == OriginalSize + 160` and valid parameter bounds.
  3. Derive `macKey` (from `EmbeddedKey` if `KeyMode == 0x00`, or from user's phrase/keyfile if `0x01`/`0x02`) and verify `hmac.Equal(expectedMAC, footer.FooterMAC)`.
  4. **Only after `FooterMAC` passes** does Celo apply CTR in-place and call `f.Truncate(OriginalSize)`. A wrong passphrase or keyfile leaves the file completely untouched.
- **Extension handling**:
  - Encrypt appends `.celo` by default (configurable via `-ext`).
  - Obfuscate appends `.celob` by default (configurable via `-ext`; `-ext ""` disables renaming) so OS file managers immediately stop generating video/image/document thumbnails for obfuscated files, and right-click menus can distinguish encrypted vs. obfuscated files.
  - Because Windows forbids renaming an open file, `f.Sync()` and `f.Close()` always run **before** `os.Rename`.
  - If destination name already exists and `-ow` is false, fail **before** mutating the file in-place!
- **Hidden files named `.celo` / `.celob`**: Strip extension only from the base filename (`filepath.Base`), never producing a trailing directory path like `dir/`.

---

## 7. CLI Design (`cmd/celo`)

### Commands
- `celo encrypt [flags] <file|glob...>` (alias `e`)
- `celo decrypt [flags] <file|glob...>` (alias `d`)
- `celo obfuscate [flags] <file|glob...>` (alias `o`)
- `celo unobfuscate [flags] <file|glob...>` (alias `u`)
- `celo keygen [flags]` (alias `k`) — generates a keyfile (`-o <path>`, `-ow`)
- `celo install-menu` — installs right-click context menu for current OS (locating sibling `celo-menu` binary)
- `celo uninstall-menu` — removes right-click context menu entries
- `celo version` — prints version/build info

*(Our call: remove the ambiguous "omitted subcommand defaults to encrypt" behavior from v1, or keep explicit subcommands only, so typos like `celo version` or `celo foo` never accidentally try to encrypt files named `version`.)*

### Credential & Mode Flags *(precedence & batch rules settled as our call)*
- **Encrypt**:
  - Explicit `-phrase` or `-phrase-env <VAR>`: use passphrase (overrides `CELO_KEY_FILE` if set in the environment).
  - Explicit `-key <path>`: use that keyfile.
  - Otherwise, if `CELO_KEY_FILE` is set in the environment: use that keyfile.
  - Otherwise: prompt interactively for passphrase via `internal/termutil` (with confirmation unless `-nc`, fixing v1's broken retry loop and `int(os.Stdin.Fd())` Windows bug).
  - Reject mutually exclusive flags (`-key` combined with `-phrase` or `-phrase-env`).
- **Decrypt**:
  - Pre-scans `CELO` headers across all target files to determine each file's `KeyMode` (`0x01` passphrase vs. `0x02` keyfile).
  - Explicit `-key` on a `0x01` file or explicit `-phrase`/`-phrase-env` on a `0x02` file fails clearly with a mode-mismatch error.
  - When neither flag forces a mode, `CELO_KEY_FILE` is used automatically for `0x02` files, while `0x01` files use `-phrase-env` or prompt interactively—so having `CELO_KEY_FILE` set doesn't break decrypting passphrase files.
  - Mixed-`KeyMode` batches prompt/load at most **once per distinct `KeyMode`** present in the batch.
- **Obfuscate**:
  - Default (no credential flags): **keyless** (embeds random key in footer). Having `CELO_KEY_FILE` set in the environment does *not* silently convert keyless obfuscation into keyed obfuscation—keyed obfuscation requires explicit `-key <path>`, `-phrase`, or `-phrase-env <VAR>`.
- **Unobfuscate**:
  - Pre-scans `CLOB` footers across all target files to inspect each file's `KeyMode`:
    - `0x00` (Keyless): unobfuscates immediately without prompting.
    - `0x01` (Phrase): uses `-phrase-env` or prompts interactively (once for all `0x01` files in the batch).
    - `0x02` (Keyfile): uses `-key` or `CELO_KEY_FILE` (or errors clearly explaining a keyfile is required).
  - Mixed-`KeyMode` batches handle each file according to its footer mode, prompting at most once per mode present.
- **Common File Flags**: `-ow` (overwrite), `-rm-source` (encrypt/decrypt only; obfuscate is already in-place), `-ext <ext>` (empty string allowed to disable extension), `-exclude <glob>`.
- **Argument parsing & output fixes**:
  - Support flags either before or after positional file arguments (e.g., `celo e -ow file.txt` and `celo e file.txt -ow`).
  - Always filter out directories in `fileio.Glob` regardless of whether `-exclude` is empty.
  - Never pass filenames as `fmt.Fprintf` format strings.
  - On multi-file runs, print every per-file error to `stderr` and exit with status code `1` if any file failed.

---

## 8. Desktop Integration (`desktop/` + `cmd/celo-menu`)

### 8.1 `desktop/dialog`
Defines a small `Prompter` interface (mockable in tests):
- `Password(title, prompt string) ([]byte, error)`
- `ConfirmPassword(title, prompt string) ([]byte, error)`
- `SelectKeyFile(title string) (string, error)`
- `ChooseCredentialMethod(title string) (Method, error)` (Passphrase vs. Keyfile, for right-click Encrypt)
- `ConfirmOverwrite(path string) (bool, error)` (Yes/No confirmation dialog when destination already exists)
- `StartProgress(parent context.Context, title, text string) (ProgressHandle, context.CancelFunc, error)` — opens a cancellable native progress dialog (`SetPercent(int)`, `SetText(string)`, `Close()`); clicking Cancel cancels the returned context, cleanly aborting the operation and removing any temporary output file.
- `NotifyInfo(title, message string) error`
- `NotifyError(title, message string) error`

Default implementation uses `github.com/ncruces/zenity` (zero CGo: native Win32 dialogs on Windows, `zenity`/`kdialog` on Linux).

### 8.2 `desktop/menu`
Per-OS registration behind build tags (`menu_linux.go`, `menu_windows.go`, `menu_other.go`):
- Exposes `Install(opts Options) (InstallReport, error)` and `Uninstall() (InstallReport, error)`.
- Registers a **"Celo"** context submenu with six actions invoking `celo-menu`:
  1. **Encrypt** (`celo-menu encrypt <files...>`) — keeps original source file
  2. **Encrypt (delete source)** (`celo-menu encrypt -rm-source <files...>`) — deletes source after successful write
  3. **Decrypt** (`celo-menu decrypt <files...>`) — keeps original encrypted file
  4. **Decrypt (delete source)** (`celo-menu decrypt -rm-source <files...>`) — deletes `.celo` source after successful write
  5. **Obfuscate (Fast)** (`celo-menu obfuscate <files...>`) — keyless in-place obfuscation
  6. **Unobfuscate** (`celo-menu unobfuscate <files...>`) — automatic keyless or keyed reversal
- **Windows (`menu_windows.go`)**:
  - Uses `golang.org/x/sys/windows/registry` to write a per-user cascading submenu under `HKCU\Software\Classes\*\shell\Celo` (`MUIVerb = "Celo"`, `SubCommands = ""`) with ordered subkeys under `shell\01encrypt`, `02encrypt_rm`, `03decrypt`, `04decrypt_rm`, `05obfuscate`, `06unobfuscate`, each invoking `"<path-to-celo-menu.exe>" <action> [flags] "%1"`.
  - No admin privileges needed. Works top-level on Windows 10 and under *"Show more options"* on Windows 11.
- **Linux (`menu_linux.go`)**:
  - Auto-detects installed file managers (checking `$XDG_DATA_HOME` / `~/.local/share`, `~/.config`, and binaries on `$PATH`) and writes user-level entries for each detected manager:
    - **Dolphin (KDE)**: `~/.local/share/kio/servicemenus/celo.desktop` (with `X-KDE-Submenu=Celo` and `%F`).
    - **Nemo (Cinnamon)**: `~/.local/share/nemo/actions/celo-*.nemo_action` (with `%F`).
    - **Nautilus (GNOME)**: executable scripts in `~/.local/share/nautilus/scripts/Celo/` reading `$NAUTILUS_SCRIPT_SELECTED_FILE_PATHS`.
    - **Thunar (XFCE)**: safely inserts/removes tagged `<action>` elements in `~/.config/Thunar/uca.xml` (preserving all unrelated custom actions).
  - Returns a report listing which file managers were configured (or a clear message if none were detected).
- **Other OS (`menu_other.go`)**: returns `ErrUnsupportedOS`.

### 8.3 `cmd/celo-menu`
- Compiled with `-ldflags="-H=windowsgui"` on Windows (via GoReleaser and documented build command).
- Accepts `<action> [flags] <file...>`.
- **Windows Named-Pipe Batch Coalescer (`coalesce_windows.go` / `coalesce_other.go`)**:
  - Because Windows Explorer invokes `"%1"` shell commands by spawning one `celo-menu.exe` process per selected file, `celo-menu.exe` uses a per-user Windows named pipe (`\\.\pipe\celo-menu-<sid-or-user>-<actionKey>`) with a short debounce window (~250 ms):
    - The first process creates the pipe listener (primary), collects incoming file paths from sibling launches while resetting the short idle timer (capped at a small max wait, e.g. 1 s), then closes the pipe and processes all collected files in **one single batch with one prompt and one progress dialog**.
    - Secondary sibling processes connect to the existing pipe, send their file path(s), and exit `0` immediately.
  - On Linux (`coalesce_other.go`), file managers already pass all selected files to one process (`%F` / `$NAUTILUS_SCRIPT_SELECTED_FILE_PATHS`), so coalescing is a pass-through no-op.
- **Action Flows**:
  - **Overwrite conflict**: Before encrypting/decrypting/renaming any file whose destination already exists, prompt via `dialog.ConfirmOverwrite(dst)` (skip file if user declines).
  - **Obfuscate**: Runs keyless in-place obfuscation silently; shows `NotifyError` on failure or `NotifyInfo` on completion.
  - **Unobfuscate**: Pre-scans footers across the batch—keyless files run silently; passphrase or keyfile items prompt once per mode via native dialog automatically.
  - **Encrypt / Decrypt**:
    - On Encrypt: prompts via `ChooseCredentialMethod` (Passphrase vs. Keyfile), then `ConfirmPassword` or `SelectKeyFile`.
    - On Decrypt: pre-scans `CELO` headers across the batch and prompts once per detected `KeyMode` (`Password` for `0x01`, `SelectKeyFile` for `0x02`).
    - Opens `StartProgress` with total bytes across the batch and streams progress updates; clicking **Cancel** cancels the `context.Context`, cleans up any in-flight temp file, and stops remaining files cleanly.
- Errors are always surfaced via `dialog.NotifyError` since stderr is not visible in GUI mode.

---

## 9. Testing & Release Strategy

- **Unit & Integration Tests** (`go test -race ./...`):
  - Encrypt/decrypt round-trips: 0-byte, 1-byte, exact chunk boundary (`64 KiB`), `64 KiB ± 1`, multi-chunk (`>200 KiB`), passphrase and keyfile modes.
  - Tamper & corruption tests: flipped bit in header, flipped bit in ciphertext, truncated chunk, dropped final chunk, reordered chunks, wrong phrase, wrong keyfile.
  - Obfuscate/unobfuscate round-trips: 0-byte, tiny (<64 KiB), medium (between head and head+tail), large sparse (>20 MiB using temp/sparse file verifying interior untouched and exact byte-for-byte restoration), keyless, passphrase, and keyfile modes.
  - Safety tests: wrong key/phrase leaves obfuscated file untouched, double-obfuscation rejected, overwrite=false preserves existing file, write failure preserves existing file, `-rm-source` with `-ext ""` never deletes output, `dir/.celo` filename edge case, `%` in filenames.
  - Keyfile tests: generation, permissions, malformed prefix/length rejection.
  - CLI tests: flag ordering, exit codes on batch partial failure, `fileio.Glob` directory exclusion.
  - Desktop tests: menu file generation/idempotent install+uninstall against temp XDG/config dirs (Linux), mock dialog flows in `celo-menu` logic.
- **Cross-Compile Verification**: Verify `GOOS=windows`, `GOOS=linux`, `GOOS=darwin` builds for both `cmd/celo` and `cmd/celo-menu` with `CGO_ENABLED=0`.
- **GoReleaser v2**: Update `.goreleaser.yml` to v2 schema building `celo` (Linux/Windows/macOS, `amd64` + `arm64`) and `celo-menu` (Linux/Windows, with `-H=windowsgui` on Windows).

---

## 10. Calls Made by Designer (For User Review)

The following defaults were chosen where requirements were open; adjust any of these before planning:
1. **Go module path stays `github.com/rrivera/celo`**: Existing tags are `v0.0.0` / `v0.0.1`, so module releases proceed at `v0.x` / `v1.0.0` (avoiding `/v2` import path churn), while "v2" / `0x02` refers strictly to the binary format version.
2. **Default sparse obfuscation geometry**: `Head = 1 MiB`, `Tail = 64 KiB`, `StrideInterval = 16 MiB`, `StrideBlockSize = 4 KiB`.
3. **Explicit subcommands only**: Dropping v1's implicit "no subcommand means encrypt" so typos/unknown commands fail safely instead of treating command names as filenames.
4. **Credential precedence & mixed-mode batches**: `decrypt` and `unobfuscate` inspect headers/footers first (so `CELO_KEY_FILE` applies only to keyfile items), `-phrase` overrides `CELO_KEY_FILE` on `encrypt`/`decrypt`/`obfuscate`, and mixed-`KeyMode` batches prompt at most once per distinct mode present.
5. **Right-click `Obfuscate` defaults to keyless**: Fast zero-prompt right-click obfuscation; keyed obfuscation remains available via CLI (`-phrase` / `-key`), and right-click `Unobfuscate` automatically prompts if it detects a keyed footer.
6. **Drop legacy `errors/`, `file/`, `messages/` subpackages**: Replace with idiomatic Go 1.27 root sentinel/typed errors and `internal/fileio`.

## 11. Left to the Builder

- Exact Go function/option signatures on the `celo` package (keeping them idiomatic, stateless, and context-cancellable where helpful).
- Exact internal buffer sizing, error message phrasing, and progress/summary CLI formatting.
- Exact XML/INI serialization helpers for Linux file managers (Dolphin, Nemo, Nautilus, Thunar).
- Exact Windows atomic file-replacement helper when `overwrite == true`.
