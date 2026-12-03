//! Subprocess bridge to the Go `celo worker` backend.
//!
//! Handles locating the `celo` executable, spawning `celo worker` without a
//! console window flash on Windows, writing zeroized JSON requests to stdin,
//! streaming NDJSON [`crate::protocol::WorkerEvent`]s back to the UI, and sending graceful
//! cancellation commands.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;

use anyhow::{Context, Result};
use zeroize::Zeroizing;

use crate::protocol::{WorkerEvent, WorkerRequest};

/// Win32 process creation flag that suppresses spawning a visible console
/// window when `celo-ui.exe` invokes `celo.exe` (`CREATE_NO_WINDOW`).
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Resolves the `celo` backend binary in precedence order:
/// 1. Explicit UI override path (if provided and exists on disk)
/// 2. Sibling `celo` / `celo.exe` next to the running `celo-ui` executable
/// 3. `CELO_BIN` environment variable
/// 4. `$PATH` lookup via `which`
pub fn resolve_celo_binary(override_path: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = override_path
        && p.is_file()
    {
        return Some(p.to_path_buf());
    }

    let bin_name = if cfg!(windows) { "celo.exe" } else { "celo" };

    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join(bin_name);
        if sibling.is_file() {
            return Some(sibling);
        }
    }

    if let Ok(env_bin) = std::env::var("CELO_BIN") {
        let p = PathBuf::from(env_bin);
        if p.is_file() {
            return Some(p);
        }
    }

    which::which(bin_name).ok()
}

/// Handle to a running `celo worker` subprocess, used to request graceful
/// cancellation over stdin.
#[derive(Clone)]
pub struct WorkerHandle {
    stdin: Arc<Mutex<Option<ChildStdin>>>,
}

impl WorkerHandle {
    /// Requests graceful cancellation by sending `{"action":"cancel"}\n` to the
    /// worker's stdin so any in-progress `.celo-tmp-*` files are cleaned up
    /// before exit.
    pub fn cancel(&self) {
        if let Ok(mut guard) = self.stdin.lock()
            && let Some(mut stdin) = guard.take()
        {
            let _ = stdin.write_all(b"{\"action\":\"cancel\"}\n");
            let _ = stdin.flush();
        }
    }
}

/// Spawns `celo worker`, sends `request` over stdin in a [`Zeroizing`] buffer,
/// and returns a [`WorkerHandle`] plus an `mpsc::Receiver` yielding parsed
/// [`WorkerEvent`]s until the worker exits.
pub fn spawn_worker(
    celo_bin: &Path,
    request: WorkerRequest,
) -> Result<(WorkerHandle, mpsc::Receiver<WorkerEvent>)> {
    let mut cmd = Command::new(celo_bin);
    cmd.arg("worker")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child: Child = cmd
        .spawn()
        .with_context(|| format!("failed to start {}", celo_bin.display()))?;

    let mut stdin = child.stdin.take().context("failed to open worker stdin")?;
    let stdout = child
        .stdout
        .take()
        .context("failed to open worker stdout")?;
    let stderr = child
        .stderr
        .take()
        .context("failed to open worker stderr")?;

    // Serialize into Zeroizing<String> so any passphrase in the JSON buffer is
    // wiped from memory as soon as it is written to the pipe.
    let mut payload = Zeroizing::new(serde_json::to_string(&request)?);
    payload.push('\n');
    stdin
        .write_all(payload.as_bytes())
        .context("failed to write worker request")?;
    stdin.flush().context("failed to flush worker request")?;

    // Keep stdin open until the worker finishes so WorkerHandle::cancel() can
    // deliver {"action":"cancel"} at any point during long-running operations.
    let stdin_slot = Arc::new(Mutex::new(Some(stdin)));
    let handle = WorkerHandle {
        stdin: Arc::clone(&stdin_slot),
    };
    let (tx, rx) = mpsc::channel();

    // Drain stderr concurrently on its own thread to prevent pipe buffer
    // deadlocks if the child writes unexpected diagnostics.
    let stderr_handle = thread::spawn(move || {
        let mut buf = String::new();
        let _ = BufReader::new(stderr)
            .take(64 * 1024)
            .read_to_string(&mut buf);
        buf
    });

    thread::spawn(move || {
        let reader = BufReader::new(stdout);
        let mut saw_terminal = false;

        for line in reader.lines() {
            match line {
                Ok(raw) => {
                    let trimmed = raw.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    match serde_json::from_str::<WorkerEvent>(trimmed) {
                        Ok(ev) => {
                            if matches!(ev, WorkerEvent::Done { .. } | WorkerEvent::Error { .. }) {
                                saw_terminal = true;
                            }
                            if tx.send(ev).is_err() {
                                break;
                            }
                        }
                        Err(err) => {
                            let _ = tx.send(WorkerEvent::Error {
                                message: format!("invalid worker event: {err}"),
                            });
                            saw_terminal = true;
                            break;
                        }
                    }
                }
                Err(err) => {
                    let _ = tx.send(WorkerEvent::Error {
                        message: format!("worker stdout read error: {err}"),
                    });
                    saw_terminal = true;
                    break;
                }
            }
        }

        // Release stdin once stdout closes so the child can finish exiting cleanly.
        if let Ok(mut guard) = stdin_slot.lock() {
            let _ = guard.take();
        }

        let status = child.wait();
        let stderr_text = stderr_handle.join().unwrap_or_default();

        // Surface abnormal exits (e.g. panic or missing shared lib) if no Done/Error
        // event was emitted before stdout closed.
        if !saw_terminal {
            let msg = match status {
                Ok(st) if !st.success() => {
                    let extra = stderr_text.trim();
                    if extra.is_empty() {
                        format!("celo worker exited with status {st}")
                    } else {
                        format!("celo worker exited with status {st}: {extra}")
                    }
                }
                Ok(_) => "celo worker exited unexpectedly without a result".to_string(),
                Err(err) => format!("failed waiting for celo worker: {err}"),
            };
            let _ = tx.send(WorkerEvent::Error { message: msg });
        }
    });

    Ok((handle, rx))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{CredentialInput, CredentialMode, FileKind, KeyMode, WorkerOptions};
    use std::sync::OnceLock;

    /// Builds `./cmd/celo` once per test binary invocation so backend tests
    /// exercise the real Go worker protocol end-to-end.
    fn test_celo_bin() -> &'static PathBuf {
        static BIN: OnceLock<PathBuf> = OnceLock::new();
        BIN.get_or_init(|| {
            let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .expect("repo root");
            let out_dir = std::env::temp_dir().join("celo-ui-test-bin");
            std::fs::create_dir_all(&out_dir).expect("create temp bin dir");
            let bin_path = out_dir.join(if cfg!(windows) { "celo.exe" } else { "celo" });

            let status = Command::new("go")
                .current_dir(repo_root)
                .args(["build", "-o"])
                .arg(&bin_path)
                .arg("./cmd/celo")
                .status()
                .expect("run go build ./cmd/celo");
            assert!(status.success(), "go build ./cmd/celo failed: {status}");
            bin_path
        })
    }

    fn collect_events(rx: mpsc::Receiver<WorkerEvent>) -> Vec<WorkerEvent> {
        rx.into_iter().collect()
    }

    #[test]
    fn end_to_end_keygen_encrypt_inspect_decrypt() {
        let bin = test_celo_bin();
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("my.key");
        let src_path = dir.path().join("hello.txt");
        let payload = b"celo gpui backend integration test payload";
        std::fs::write(&src_path, payload).unwrap();

        // 1. Keygen
        let (_h, rx) = spawn_worker(
            bin,
            WorkerRequest {
                action: "keygen".into(),
                files: vec![],
                credential: CredentialInput::default(),
                options: WorkerOptions {
                    output_path: key_path.to_string_lossy().into_owned(),
                    ..Default::default()
                },
            },
        )
        .unwrap();
        let evs = collect_events(rx);
        assert!(matches!(
            evs.last(),
            Some(WorkerEvent::Done { failed: 0, .. })
        ));
        assert!(key_path.is_file());

        // 2. Encrypt with keyfile
        let (_h, rx) = spawn_worker(
            bin,
            WorkerRequest {
                action: "encrypt".into(),
                files: vec![src_path.to_string_lossy().into_owned()],
                credential: CredentialInput {
                    mode: Some(CredentialMode::Keyfile),
                    phrase: String::new(),
                    key_path: key_path.to_string_lossy().into_owned(),
                },
                options: WorkerOptions {
                    remove_source: true,
                    ..Default::default()
                },
            },
        )
        .unwrap();
        let evs = collect_events(rx);
        assert!(matches!(
            evs.last(),
            Some(WorkerEvent::Done { failed: 0, succeeded, .. }) if succeeded.len() == 1
        ));
        let enc_path = dir.path().join("hello.txt.celo");
        assert!(enc_path.is_file());
        assert!(!src_path.exists());

        // 3. Inspect encrypted file
        let (_h, rx) = spawn_worker(
            bin,
            WorkerRequest {
                action: "inspect".into(),
                files: vec![enc_path.to_string_lossy().into_owned()],
                credential: CredentialInput::default(),
                options: WorkerOptions::default(),
            },
        )
        .unwrap();
        let evs = collect_events(rx);
        assert!(matches!(
            &evs[0],
            WorkerEvent::Inspect { files }
                if files.len() == 1
                    && files[0].kind == FileKind::Encrypted
                    && files[0].key_mode == Some(KeyMode::Keyfile)
        ));

        // 4. Decrypt back
        let (_h, rx) = spawn_worker(
            bin,
            WorkerRequest {
                action: "decrypt".into(),
                files: vec![enc_path.to_string_lossy().into_owned()],
                credential: CredentialInput {
                    mode: Some(CredentialMode::Keyfile),
                    phrase: String::new(),
                    key_path: key_path.to_string_lossy().into_owned(),
                },
                options: WorkerOptions::default(),
            },
        )
        .unwrap();
        let evs = collect_events(rx);
        assert!(matches!(
            evs.last(),
            Some(WorkerEvent::Done { failed: 0, .. })
        ));
        assert_eq!(std::fs::read(&src_path).unwrap(), payload);
    }

    #[test]
    fn end_to_end_obfuscate_and_unobfuscate_keyless() {
        let bin = test_celo_bin();
        let dir = tempfile::tempdir().unwrap();
        let src_path = dir.path().join("video.bin");
        let payload = vec![0x42u8; 8192];
        std::fs::write(&src_path, &payload).unwrap();

        let (_h, rx) = spawn_worker(
            bin,
            WorkerRequest {
                action: "obfuscate".into(),
                files: vec![src_path.to_string_lossy().into_owned()],
                credential: CredentialInput {
                    mode: Some(CredentialMode::Keyless),
                    phrase: String::new(),
                    key_path: String::new(),
                },
                options: WorkerOptions::default(),
            },
        )
        .unwrap();
        let evs = collect_events(rx);
        assert!(matches!(
            evs.last(),
            Some(WorkerEvent::Done { failed: 0, .. })
        ));

        let obf_path = dir.path().join("video.bin.celob");
        let (_h, rx) = spawn_worker(
            bin,
            WorkerRequest {
                action: "unobfuscate".into(),
                files: vec![obf_path.to_string_lossy().into_owned()],
                credential: CredentialInput::default(),
                options: WorkerOptions::default(),
            },
        )
        .unwrap();
        let evs = collect_events(rx);
        assert!(matches!(
            evs.last(),
            Some(WorkerEvent::Done { failed: 0, .. })
        ));
        assert_eq!(std::fs::read(&src_path).unwrap(), payload);
    }
}
