//! Subprocess bridge to the Go `celo worker` backend.
//!
//! Handles locating the `celo` executable, spawning `celo worker` without a
//! console window flash on Windows, writing zeroized JSON requests to stdin,
//! streaming NDJSON [`crate::protocol::WorkerEvent`]s back to the UI, and sending graceful
//! cancellation commands.

use std::ffi::{OsStr, OsString};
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

/// Normalizes an explicit binary path to an absolute regular-file path without
/// adding Windows `\\?\` verbatim prefixes.
fn normalize_regular_file(path: &Path) -> Option<PathBuf> {
    if !path.is_file() {
        return None;
    }
    if path.is_absolute() {
        Some(path.to_path_buf())
    } else {
        std::env::current_dir().ok().map(|cwd| cwd.join(path))
    }
}

/// Resolves the `celo` backend binary in precedence order:
/// 1. Explicit UI override path (if provided and exists on disk)
/// 2. Sibling `celo` / `celo.exe` next to the running `celo-ui` executable
/// 3. `CELO_BIN` environment variable
/// 4. Absolute directories in `$PATH` via `which` (skipping empty or relative
///    `PATH` entries so an untrusted working directory cannot hijack execution)
pub fn resolve_celo_binary(override_path: Option<&Path>) -> Option<PathBuf> {
    let exe = std::env::current_exe().ok();
    let celo_env = std::env::var_os("CELO_BIN");
    let path_env = std::env::var_os("PATH");
    resolve_celo_binary_with(
        override_path,
        exe.as_deref(),
        celo_env.as_deref(),
        path_env.as_deref(),
    )
}

pub(crate) fn resolve_celo_binary_with(
    override_path: Option<&Path>,
    current_exe: Option<&Path>,
    celo_bin_env: Option<&OsStr>,
    path_env: Option<&OsStr>,
) -> Option<PathBuf> {
    if let Some(p) = override_path
        && let Some(norm) = normalize_regular_file(p)
    {
        return Some(norm);
    }

    let bin_name = if cfg!(windows) { "celo.exe" } else { "celo" };

    if let Some(exe) = current_exe
        && let Some(dir) = exe.parent()
        && let Some(sibling) = normalize_regular_file(&dir.join(bin_name))
    {
        return Some(sibling);
    }

    if let Some(env_bin) = celo_bin_env
        && !env_bin.is_empty()
        && let Some(norm) = normalize_regular_file(Path::new(env_bin))
    {
        return Some(norm);
    }

    let path_raw = path_env?;
    let abs_dirs: Vec<PathBuf> = std::env::split_paths(path_raw)
        .filter(|d| !d.as_os_str().is_empty() && d.is_absolute())
        .collect();
    if abs_dirs.is_empty() {
        return None;
    }
    let sanitized_path: OsString = std::env::join_paths(abs_dirs).ok()?;
    which::which_in(bin_name, Some(sanitized_path), std::env::temp_dir()).ok()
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

    // Serialize into Zeroizing<String> without mutating/reallocating it afterwards
    // so no prior passphrase buffer can be dropped unzeroized on growth.
    let payload = Zeroizing::new(serde_json::to_string(&request)?);
    stdin
        .write_all(payload.as_bytes())
        .context("failed to write worker request")?;
    stdin
        .write_all(b"\n")
        .context("failed to write worker request newline")?;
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

    /// Builds `./cmd/celo` once per test binary invocation into an isolated
    /// `0700` temporary directory so backend tests exercise the real Go worker
    /// protocol end-to-end without `/tmp` collisions or hijacking risks.
    fn test_celo_bin() -> &'static Path {
        static BIN: OnceLock<(tempfile::TempDir, PathBuf)> = OnceLock::new();
        &BIN.get_or_init(|| {
            let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .expect("repo root");
            let temp_dir = tempfile::Builder::new()
                .prefix("celo-ui-test-")
                .tempdir()
                .expect("create isolated temp bin dir");
            let bin_path = temp_dir
                .path()
                .join(if cfg!(windows) { "celo.exe" } else { "celo" });

            let status = Command::new("go")
                .current_dir(repo_root)
                .args(["build", "-o"])
                .arg(&bin_path)
                .arg("./cmd/celo")
                .status()
                .expect("run go build ./cmd/celo");
            assert!(status.success(), "go build ./cmd/celo failed: {status}");
            (temp_dir, bin_path)
        })
        .1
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

    #[test]
    fn test_celo_bin_uses_isolated_tempdir_and_rejects_relative_path_entries() {
        let bin = test_celo_bin();
        // Must NOT use the fixed world-predictable "celo-ui-test-bin" directory name.
        assert!(
            !bin.to_string_lossy().contains("celo-ui-test-bin"),
            "test_celo_bin used predictable shared dir: {}",
            bin.display()
        );

        let fake_cwd = tempfile::tempdir().unwrap();
        let bin_name = if cfg!(windows) { "celo.exe" } else { "celo" };
        let fake_rel_bin = fake_cwd.path().join(bin_name);
        std::fs::copy(bin, &fake_rel_bin).unwrap();

        // Relative and empty PATH segments must never match.
        let rel_only =
            std::env::join_paths([Path::new(""), Path::new("."), Path::new("rel")]).unwrap();
        assert_eq!(
            resolve_celo_binary_with(None, None, None, Some(&rel_only)),
            None
        );

        // Absolute PATH segment resolves cleanly.
        let with_abs = std::env::join_paths([Path::new("."), fake_cwd.path()]).unwrap();
        let resolved = resolve_celo_binary_with(None, None, None, Some(&with_abs));
        assert!(resolved.is_some());
    }
}
