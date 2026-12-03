//! Wire-protocol types shared between `celo-ui` and the Go `celo worker`
//! subcommand (`cmd/celo/worker.go`).
//!
//! All messages are newline-delimited JSON (NDJSON). Sensitive fields such as
//! passphrases are redacted in [`std::fmt::Debug`] and zeroized on [`Drop`].

use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// Detected Celo v2 container format of a file on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    /// Unencrypted / non-Celo regular file.
    Plain,
    /// Streaming AES-256-GCM encrypted file (`.celo`).
    Encrypted,
    /// In-place sparse AES-256-CTR obfuscated file (`.celob`).
    Obfuscated,
    /// Unrecognized or unreadable file (see `FileInspectResult::error`).
    Unknown,
}

/// Key derivation mode recorded in a `.celo` header or `.celob` footer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyMode {
    /// Random key embedded in the `.celob` footer (instant reversal without a secret).
    Keyless,
    /// Argon2id passphrase-derived key.
    Phrase,
    /// Portable 32-byte `.key` file (HKDF-SHA256).
    Keyfile,
    /// Unrecognized key mode byte.
    Unknown,
}

/// Credential selection sent from the UI to `celo worker`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialMode {
    /// Let the worker infer the mode from supplied fields or `CELO_KEY_FILE`.
    Auto,
    /// Derive keys from a user-entered passphrase.
    Phrase,
    /// Load key material from a `.key` file.
    Keyfile,
    /// Use embedded-key keyless obfuscation (`.celob` only).
    Keyless,
}

/// Credential payload included in a [`WorkerRequest`].
///
/// Implements custom [`fmt::Debug`] (redacting `phrase` as `"[REDACTED]"`) and
/// [`Drop`] (zeroizing `phrase` in memory) so secrets never leak into logs or
/// linger in freed heap buffers.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct CredentialInput {
    /// Selected credential mode, or `None` to let the worker default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<CredentialMode>,
    /// UTF-8 passphrase when `mode` is [`CredentialMode::Phrase`].
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub phrase: String,
    /// Path to a Celo v2 `.key` file when `mode` is [`CredentialMode::Keyfile`].
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub key_path: String,
}

impl fmt::Debug for CredentialInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialInput")
            .field("mode", &self.mode)
            .field(
                "phrase",
                if self.phrase.is_empty() {
                    &""
                } else {
                    &"[REDACTED]"
                },
            )
            .field("key_path", &self.key_path)
            .finish()
    }
}

impl Drop for CredentialInput {
    fn drop(&mut self) {
        self.phrase.zeroize();
    }
}

/// Per-operation flags mirroring the `celo` CLI options.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WorkerOptions {
    /// Overwrite destination files if they already exist (`-ow`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub overwrite: bool,
    /// Delete the source file after a successful encrypt/decrypt (`-rm-source`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub remove_source: bool,
    /// Custom extension override when `has_custom_ext` is true (`-ext`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ext: String,
    /// Distinguishes an explicit empty `ext` (in-place mode) from an omitted flag.
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_custom_ext: bool,
    /// Glob pattern of filenames to skip (`-exclude`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub exclude: String,
    /// Destination path for `keygen` (`-o`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub output_path: String,
    /// Optional explicit path to `celo-menu` for `install-menu` (`-bin`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub menu_bin_path: String,
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// Top-level JSON request written as a single line to `celo worker`'s stdin.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerRequest {
    /// Action name (`inspect`, `encrypt`, `decrypt`, `obfuscate`, `unobfuscate`,
    /// `keygen`, `install-menu`, `uninstall-menu`, or `version`).
    pub action: String,
    /// Input file paths (or glob patterns) for file operations.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<String>,
    /// Key material specification for cryptographic operations.
    #[serde(default)]
    pub credential: CredentialInput,
    /// Operation flags.
    #[serde(default)]
    pub options: WorkerOptions,
}

/// Per-file inspection metadata returned by the `inspect` action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileInspectResult {
    /// Path that was inspected.
    pub path: String,
    /// Detected container format.
    pub kind: FileKind,
    /// Key mode recorded in the header/footer, if `kind` is Celo-formatted.
    #[serde(default)]
    pub key_mode: Option<KeyMode>,
    /// File size in bytes.
    #[serde(default)]
    pub size: u64,
    /// Stat or header/footer parsing error, if inspection failed.
    #[serde(default)]
    pub error: Option<String>,
}

/// Streaming NDJSON event emitted by `celo worker` on stdout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WorkerEvent {
    /// Result of an `inspect` request.
    Inspect {
        /// Per-file inspection entries in request order.
        #[serde(default)]
        files: Vec<FileInspectResult>,
    },
    /// Signals that a file batch has been resolved and processing is starting.
    Start {
        /// Number of files in the batch.
        #[serde(default)]
        total_files: usize,
        /// Sum of regular input file sizes in bytes.
        #[serde(default)]
        overall_total: u64,
    },
    /// Throttled byte-level progress update for the active file and batch.
    Progress {
        /// Path currently being processed.
        #[serde(default)]
        file: String,
        /// 1-based index of `file` within the batch.
        #[serde(default)]
        file_index: usize,
        /// Total files in the batch.
        #[serde(default)]
        total_files: usize,
        /// Bytes processed so far for `file`.
        #[serde(default)]
        file_bytes: u64,
        /// Expected byte length of `file`.
        #[serde(default)]
        file_total: u64,
        /// Cumulative bytes processed across the entire batch.
        #[serde(default)]
        overall_bytes: u64,
        /// Total expected bytes across the batch.
        #[serde(default)]
        overall_total: u64,
    },
    /// Per-file completion notification (success or failure).
    FileDone {
        /// Source file path.
        #[serde(default)]
        input: String,
        /// Written destination path on success.
        #[serde(default)]
        output: String,
        /// Non-empty error message if this file failed.
        #[serde(default)]
        error: String,
    },
    /// Terminal event emitted when the requested action finishes or is canceled.
    Done {
        /// Output paths produced by the operation.
        #[serde(default)]
        succeeded: Vec<String>,
        /// Count of failed files.
        #[serde(default)]
        failed: usize,
        /// True if the operation stopped early due to a cancel request.
        #[serde(default)]
        canceled: bool,
        /// Human-readable summary (used by `version`, `keygen`, or empty-match notices).
        #[serde(default)]
        message: String,
        /// OS menu targets updated by `install-menu` / `uninstall-menu`.
        #[serde(default)]
        targets: Vec<String>,
    },
    /// Terminal event emitted on request-level or fatal worker errors.
    Error {
        /// Human-readable error description.
        #[serde(default)]
        message: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_passphrase() {
        let cred = CredentialInput {
            mode: Some(CredentialMode::Phrase),
            phrase: "super-secret-phrase".to_string(),
            key_path: String::new(),
        };
        let formatted = format!("{cred:?}");
        assert!(formatted.contains("[REDACTED]"));
        assert!(!formatted.contains("super-secret-phrase"));
    }

    #[test]
    fn roundtrip_request_and_events() {
        let req = WorkerRequest {
            action: "encrypt".to_string(),
            files: vec!["/tmp/a.txt".to_string()],
            credential: CredentialInput {
                mode: Some(CredentialMode::Phrase),
                phrase: "pw".to_string(),
                key_path: String::new(),
            },
            options: WorkerOptions {
                overwrite: true,
                remove_source: false,
                ext: "enc".to_string(),
                has_custom_ext: true,
                exclude: "*.log".to_string(),
                ..Default::default()
            },
        };
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains(r#""action":"encrypt""#));
        assert!(json.contains(r#""has_custom_ext":true"#));

        let ev: WorkerEvent = serde_json::from_str(
            r#"{"type":"progress","file":"/tmp/a.txt","file_index":1,"total_files":1,"file_bytes":512,"file_total":1024,"overall_bytes":512,"overall_total":1024}"#,
        )
        .unwrap();
        assert!(matches!(
            ev,
            WorkerEvent::Progress {
                file_bytes: 512,
                file_total: 1024,
                ..
            }
        ));

        let inspect: WorkerEvent = serde_json::from_str(
            r#"{"type":"inspect","files":[{"path":"/tmp/a.celo","kind":"encrypted","key_mode":"keyfile","size":2048}]}"#,
        )
        .unwrap();
        assert!(matches!(inspect, WorkerEvent::Inspect { files } if files.len() == 1));
    }
}
