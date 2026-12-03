<p align="center">
  <img src="assets/celo-128.png" alt="Celo logo" width="88" height="88" />
</p>

<h1 align="center">Celo</h1>

<p align="center">
  <a href="https://github.com/rrivera/celo/actions/workflows/ci.yml"><img src="https://github.com/rrivera/celo/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://pkg.go.dev/github.com/rrivera/celo"><img src="https://pkg.go.dev/badge/github.com/rrivera/celo.svg" alt="Go Reference" /></a>
  <a href="go.mod"><img src="https://img.shields.io/github/go-mod/go-version/rrivera/celo" alt="Go Version" /></a>
</p>

Celo is a cross-platform Go library and CLI for **file encryption** (`.celo`) and **sub-second in-place obfuscation** (`.celob`) for large files,
with support for user defined passphrases, portable saved keyfiles, and optional cross-platform GUI.

Celo aims to provide an extremely friendly approach for users to encrypt or obfuscate arbitrary files without deep cryptography knowledge,
offering two ways to protect files depending on your goal:

- Encryption: provides full confidentiality and tamper detection for files and streams of any size, producing .celo outputs and requiring either a
  user-defined passphrase for key derivation or a reusable keyfile.
- Obfuscation: encrypts files using a randomly generated key stored inside the output .celob file. Useful for hiding content from previews,
  thumbnails, and casual browsing almost instantly without duplicating the file on disk. It trades full confidentiality for speed and convenience,
  removing the need to remember a phrase or manage keys. Note that while the output file is technically encrypted, the key is stored alongside it,
  making it fairly easy for a third party to decrypt. Prefer encryption if the intention is full confidentiality.

For large files, obfuscation only scrambles the start, the end, and small slices throughout the middle so it finishes almost immediately without
rewriting the entire file. If you want extra control, obfuscation can also require a passphrase or keyfile instead of storing the key inside the file.

---

## Modes & Trade-Offs

| Mode                        | Default Ext | Algorithm                                                                                                             | Memory / Speed                                             | Best For                                                                                                                                                                 |
| --------------------------- | ----------- | --------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **Encrypt / Decrypt**       | `.celo`     | Chunked **AES-256-GCM** (64 KiB STREAM chunks, Argon2id or HKDF-SHA256, authenticated header)                         | Constant ~128 KiB RAM; disk-speed streaming                | True confidentiality and tamper detection for any file size                                                                                                              |
| **Obfuscate / Unobfuscate** | `.celob`    | In-place sparse **AES-256-CTR** (first 1 MiB + last 64 KiB + 4 KiB every 16 MiB) + 160-byte HMAC-authenticated footer | **Milliseconds** even on 10+ GB files; ~0 extra disk space | Quickly hiding large media/archives from OS thumbnails, previews, indexers, and casual browsing _(leaves interior gaps plaintext; not a substitute for full encryption)_ |

---

## Installation

Requires Go 1.27+ to build from source (`CGO_ENABLED=0`):

```bash
# Linux (CLI + optional right-click helper)
go build -o celo ./cmd/celo
go build -o celo-menu ./cmd/celo-menu

# macOS (CLI)
go build -o celo ./cmd/celo
```

On Windows, compile both `celo.exe` and the GUI-subsystem right-click helper `celo-menu.exe` (uses native Win32 dialogs with zero external dependencies and no console flash):

```powershell
go build -o celo.exe ./cmd/celo
go build -ldflags="-H=windowsgui" -o celo-menu.exe ./cmd/celo-menu
```

### Desktop GUI (`celo-ui`)

A cross-platform GPUI desktop app lives in `ui/` (requires Rust and the `celo` CLI binary on `PATH` or next to `celo-ui`):

```bash
cargo run --manifest-path ui/Cargo.toml
```

<p align="center">
  <img src="assets/celo_ss.png" alt="Celo Desktop GUI" width="580" />
</p>

On Debian/Ubuntu, `celo` (CLI + right-click context menu) and `celo-ui` (desktop GUI + launcher icon) are packaged as separate `.deb` files:

```bash
sudo apt install ./celo_*_amd64.deb ./celo-ui_*_amd64.deb
```

---

## CLI Usage

```bash
celo <command> [flags] <file|glob...>
```

### Generate a Portable Keyfile

```bash
celo keygen -o ~/.celo.key
export CELO_KEY_FILE=~/.celo.key
```

### Encrypt & Decrypt (`.celo`)

```bash
# Passphrase (interactive prompt with confirmation)
celo encrypt secret.pdf
celo decrypt secret.pdf.celo

# Using an explicit keyfile (or CELO_KEY_FILE env var)
celo e -key ~/.celo.key archive.tar.gz
celo d -key ~/.celo.key archive.tar.gz.celo

# Override CELO_KEY_FILE with a passphrase
celo e -phrase -rm-source notes.txt
```

### Fast In-Place Obfuscation (`.celob`)

```bash
# Keyless (default — embeds random key in authenticated footer for instant reversal)
celo obfuscate movie.mp4
celo unobfuscate movie.mp4.celob

# Keyed obfuscation (requires matching phrase or keyfile; wrong key leaves file untouched)
celo o -phrase movie.mp4
celo o -key ~/.celo.key movie.mp4
celo u movie.mp4.celob
```

> **Good to know:** `obfuscate` stays keyless by default even when `CELO_KEY_FILE` is set—pass `-key`, `-phrase`, or `-phrase-env` explicitly if you want keyed obfuscation. Passing `-rm-source` performs a standard file delete after a successful write (it does not securely wipe underlying SSD blocks or backups).

### Common Flags

| Flag                | Commands                | Purpose                                              |
| ------------------- | ----------------------- | ---------------------------------------------------- |
| `-key <path>`       | `e`, `d`, `o`, `u`      | Use a specific keyfile                               |
| `-phrase`           | `e`, `d`, `o`, `u`      | Prompt for a passphrase (overrides `CELO_KEY_FILE`)  |
| `-phrase-env <var>` | `e`, `d`, `o`, `u`      | Read passphrase from an environment variable         |
| `-nc`               | `e`, `o`                | Skip passphrase confirmation prompt                  |
| `-ow`               | `e`, `d`, `o`, `u`, `k` | Overwrite an existing output file                    |
| `-rm-source`        | `e`, `d`                | Delete the source file after a successful write      |
| `-ext <ext>`        | `e`, `d`, `o`, `u`      | Custom extension (`-ext ""` edits in-place)          |
| `-exclude <glob>`   | `e`, `d`, `o`, `u`      | Skip matching filenames                              |
| `-o <path>`         | `keygen` (`k`)          | Output path for the new keyfile (default `celo.key`) |
| `-bin <path>`       | `install-menu`          | Explicit path to `celo-menu.exe`                     |

Run `celo <command> -h` or `celo version` (`v`) for details.

### Right-Click Context Menu (Linux & Windows)

Place `celo-menu` (`celo-menu.exe` on Windows) next to `celo` or on your `PATH`, then run:

```bash
celo install-menu
# To remove later:
celo uninstall-menu
```

- **Linux**: Auto-detects and configures **Dolphin (KDE)**, **Nemo (Cinnamon)**, **Nautilus (GNOME scripts)**, and **Thunar (XFCE)** under user directories (no root required). GUI prompts use `zenity` or `kdialog` when installed.
- **Windows**: Registers a per-user `Celo` cascading submenu in `HKCU` (no admin required) with zero external dependencies, native Win32 dialogs, named-pipe multi-file batch coalescing, overwrite confirmation, and cancellable progress dialogs.

---

## Go Library Usage

The root package `github.com/rrivera/celo` is pure Go stdlib + `golang.org/x/crypto/argon2` with zero UI or desktop dependencies:

```go
cred, err := celo.FromKeyFile("my.key") // or celo.FromPhrase([]byte("...")) / celo.Keyless()
if err != nil {
	log.Fatal(err)
}
defer cred.Wipe()

encPath, err := celo.EncryptFile(ctx, "backup.tar", cred, celo.FileOptions{})
decPath, err := celo.DecryptFile(ctx, encPath, cred, celo.FileOptions{Overwrite: true})

obfPath, err := celo.ObfuscateFile(ctx, "movie.mp4", celo.Keyless(), celo.ObfuscateOptions{})
origPath, err := celo.UnobfuscateFile(ctx, obfPath, celo.Keyless(), celo.ObfuscateOptions{})
```

---

## Development & Verification

```bash
# Format all Go files
make fmt        # or: gofmt -w -s .

# Run full verification (gofmt check, go vet, race tests, dependency check, cross-builds)
make verify
```

---

## Celo: Name origin

_Celo_ comes from the Latin verb _**cēlō**_, verb meaning _to hide, to conceal, to keep secret, or to disguise_

> [latin-dictionary: celo](http://www.latin-dictionary.net/search/latin/celo)

---

MIT License — © Ruben Rivera
