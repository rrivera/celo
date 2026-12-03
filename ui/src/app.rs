//! Main GPUI application view (`CeloApp`) and headless UI tests.
//!
//! Design overview:
//! - **Single-window layout**: `TitleBar` (draggable + window controls + theme
//!   toggle + tools menu), segmented `TabBar` for modes, file dropzone/list,
//!   credential selector, options/advanced drawer, and progress/status footer.
//! - **Non-blocking execution**: All `celo worker` I/O runs on GPUI's background
//!   executor (`cx.background_executor()`); events are pumped one-by-one back
//!   onto the UI thread so progress bars and cancellation stay responsive.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};

use gpui_kit::{
    Anchor, AnyElement, App, AppContext as _, Context, Entity, ExternalPaths, InteractiveElement,
    IntoElement, ParentElement, PathPromptOptions, Render, SharedString, Styled, Subscription,
    Window,
    component::{
        ActiveTheme as _, Disableable as _, Icon, IconName, Sizable as _, TitleBar,
        alert::Alert,
        button::{Button, ButtonVariants as _},
        checkbox::Checkbox,
        collapsible::Collapsible,
        input::{Input, InputContentType, InputEvent, InputState},
        popover::Popover,
        progress::Progress,
        radio::{Radio, RadioGroup},
        scroll::ScrollableElement as _,
        tab::{Tab, TabBar},
        theme::ThemeMode,
        window_corner_radii,
    },
    div,
    prelude::FluentBuilder as _,
    px, svg,
};

use crate::{
    assets::CELO_LOGO_PATH,
    backend::{self, WorkerHandle},
    protocol::{
        CredentialInput, CredentialMode, FileInspectResult, FileKind, KeyMode, WorkerEvent,
        WorkerOptions, WorkerRequest,
    },
    theme,
};

/// Active operation tab in [`CeloApp`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppMode {
    /// Streaming AES-256-GCM encryption (`.celo`).
    Encrypt,
    /// Streaming AES-256-GCM decryption.
    Decrypt,
    /// In-place sparse AES-256-CTR obfuscation (`.celob`).
    Obfuscate,
    /// Reversal of `.celob` sparse obfuscation.
    Unobfuscate,
    /// Portable 32-byte Celo v2 `.key` file generation.
    Keygen,
}

impl AppMode {
    const ALL: [AppMode; 5] = [
        AppMode::Encrypt,
        AppMode::Decrypt,
        AppMode::Obfuscate,
        AppMode::Unobfuscate,
        AppMode::Keygen,
    ];

    fn from_index(index: usize) -> Self {
        Self::ALL.get(index).copied().unwrap_or(Self::Encrypt)
    }

    fn index(self) -> usize {
        Self::ALL.iter().position(|m| *m == self).unwrap_or(0)
    }

    fn label(self) -> &'static str {
        match self {
            Self::Encrypt => "Encrypt",
            Self::Decrypt => "Decrypt",
            Self::Obfuscate => "Obfuscate",
            Self::Unobfuscate => "Unobfuscate",
            Self::Keygen => "Keygen",
        }
    }

    fn action_name(self) -> &'static str {
        match self {
            Self::Encrypt => "encrypt",
            Self::Decrypt => "decrypt",
            Self::Obfuscate => "obfuscate",
            Self::Unobfuscate => "unobfuscate",
            Self::Keygen => "keygen",
        }
    }

    fn supports_keyless(self) -> bool {
        matches!(self, Self::Obfuscate | Self::Unobfuscate)
    }

    fn needs_confirmation(self) -> bool {
        matches!(self, Self::Encrypt | Self::Obfuscate)
    }

    fn supports_remove_source(self) -> bool {
        matches!(self, Self::Encrypt | Self::Decrypt)
    }

    fn default_ext(self) -> &'static str {
        match self {
            Self::Encrypt | Self::Decrypt => "celo",
            Self::Obfuscate | Self::Unobfuscate => "celob",
            Self::Keygen => "",
        }
    }
}

/// File queued in the UI dropzone/list along with its inspected Celo v2 metadata.
#[derive(Debug, Clone)]
pub struct FileEntry {
    /// Absolute or user-selected path on disk.
    pub path: PathBuf,
    /// Format detected by `celo worker` (`inspect`).
    pub kind: FileKind,
    /// Required key mode (`phrase`, `keyfile`, or `keyless`) when `kind` is Celo-formatted.
    pub key_mode: Option<KeyMode>,
    /// File length in bytes.
    pub size: u64,
    /// Any error reported while inspecting this file's header/footer.
    pub inspect_error: Option<String>,
}

impl FileEntry {
    fn new_pending(path: PathBuf) -> Self {
        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        Self {
            path,
            kind: FileKind::Unknown,
            key_mode: None,
            size,
            inspect_error: None,
        }
    }

    fn badge_text(&self) -> String {
        if self.inspect_error.is_some() && self.key_mode.is_none() {
            return match self.kind {
                FileKind::Encrypted => "CELO · Error".into(),
                FileKind::Obfuscated => "CLOB · Error".into(),
                _ => "Error".into(),
            };
        }
        match (self.kind, self.key_mode) {
            (FileKind::Plain, _) => "Plain".into(),
            (FileKind::Encrypted, Some(KeyMode::Phrase)) => "CELO · Phrase".into(),
            (FileKind::Encrypted, Some(KeyMode::Keyfile)) => "CELO · Keyfile".into(),
            (FileKind::Encrypted, _) => "CELO".into(),
            (FileKind::Obfuscated, Some(KeyMode::Keyless)) => "CLOB · Keyless".into(),
            (FileKind::Obfuscated, Some(KeyMode::Phrase)) => "CLOB · Phrase".into(),
            (FileKind::Obfuscated, Some(KeyMode::Keyfile)) => "CLOB · Keyfile".into(),
            (FileKind::Obfuscated, _) => "CLOB".into(),
            (FileKind::Unknown, _) => "File".into(),
        }
    }
}

/// Live progress state for an in-flight `celo worker` batch.
#[derive(Debug, Clone, Default)]
struct RunProgress {
    active: bool,
    current_file: String,
    file_index: usize,
    total_files: usize,
    overall_bytes: u64,
    overall_total: u64,
}

impl RunProgress {
    /// Computes overall completion percentage clamped to `[0.0, 100.0]`,
    /// falling back to file count when total byte size is zero (e.g. empty files).
    fn percent(&self) -> f32 {
        let raw = if self.overall_total == 0 {
            if self.total_files == 0 {
                0.0
            } else {
                ((self.file_index as f32) / (self.total_files as f32)) * 100.0
            }
        } else {
            ((self.overall_bytes as f64 / self.overall_total as f64) * 100.0) as f32
        };
        raw.clamp(0.0, 100.0)
    }
}

/// Returns a user-writable absolute default destination for `keygen` (`<home>/celo.key`),
/// falling back to `<cwd>/celo.key` if no home directory environment variable is set.
fn default_keygen_output_path() -> PathBuf {
    let base = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::current_dir().ok());
    match base {
        Some(dir) => dir.join("celo.key"),
        None => PathBuf::from("celo.key"),
    }
}

/// Post-operation notification rendered in the footer.
#[derive(Debug, Clone)]
enum StatusBanner {
    Success { title: String, details: String },
    Error { title: String, details: String },
    Info { title: String, details: String },
}

/// Root GPUI view holding all UI state, input entities, and worker handles.
pub struct CeloApp {
    /// Currently selected operation tab.
    pub mode: AppMode,
    /// Active Dark or Light theme.
    pub theme_mode: ThemeMode,
    /// Resolved path to the Go `celo` backend binary (`None` triggers a warning banner).
    pub celo_bin: Option<PathBuf>,
    /// Version string reported by `celo worker` (`version`), if resolved.
    pub celo_version: Option<String>,

    /// Files currently queued in the dropzone/list.
    pub files: Vec<FileEntry>,
    /// Active credential mode (`Phrase`, `Keyfile`, or `Keyless`).
    pub cred_mode: CredentialMode,
    /// Value of `CELO_KEY_FILE` at startup, if set.
    pub env_key_file: Option<String>,

    /// Masked passphrase input entity.
    pub phrase_input: Entity<InputState>,
    /// Passphrase confirmation input entity (Encrypt and keyed Obfuscate).
    pub confirm_input: Entity<InputState>,
    /// Keyfile path input entity.
    pub keyfile_input: Entity<InputState>,
    /// Custom `-ext` input entity.
    pub ext_input: Entity<InputState>,
    /// Glob `-exclude` input entity.
    pub exclude_input: Entity<InputState>,
    /// Keygen `-o` destination path input entity.
    pub keygen_output_input: Entity<InputState>,

    /// Mirror of CLI `-ow` (overwrite existing destination).
    pub overwrite: bool,
    /// Mirror of CLI `-rm-source` (delete source after encrypt/decrypt).
    pub remove_source: bool,
    /// Enables explicit `-ext` override (including empty string for in-place mode).
    pub custom_ext_enabled: bool,
    /// Whether the Advanced collapsible section is expanded.
    pub advanced_open: bool,

    progress: RunProgress,
    active_worker: Option<WorkerHandle>,
    completed_inputs: Vec<PathBuf>,
    status: Option<StatusBanner>,
    last_generated_key: Option<PathBuf>,

    /// Keeps `InputEvent::Change` subscriptions alive for the lifetime of the view.
    _subscriptions: Vec<Subscription>,
}

impl Drop for CeloApp {
    fn drop(&mut self) {
        if let Some(ref handle) = self.active_worker {
            handle.cancel();
        }
    }
}

impl CeloApp {
    /// Initializes all input entities, subscribes to input changes for live
    /// validation, resolves the `celo` backend binary, and queries its version.
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        Self::new_with_paths(Vec::new(), window, cx)
    }

    /// Initializes [`CeloApp`] and optionally queues startup file paths passed
    /// on the command line (e.g. from desktop launcher `%F` file drops).
    pub fn new_with_paths(
        initial_paths: Vec<PathBuf>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let env_key = std::env::var("CELO_KEY_FILE")
            .ok()
            .filter(|s| !s.trim().is_empty());
        // Match CLI precedence: Encrypt defaults to Keyfile when CELO_KEY_FILE is set.
        let initial_cred_mode = if env_key.is_some() {
            CredentialMode::Keyfile
        } else {
            CredentialMode::Phrase
        };

        let phrase_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Enter passphrase…")
                .masked(true)
        });
        let confirm_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Confirm passphrase…")
                .masked(true)
        });
        let keyfile_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx).placeholder("Path to .key file…");
            if let Some(ref k) = env_key {
                s = s.default_value(k.clone());
            }
            s
        });
        let ext_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("e.g. celo (empty = in-place)"));
        let exclude_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("e.g. *.tmp, *.log"));
        let default_keygen = default_keygen_output_path().to_string_lossy().into_owned();
        let keygen_output_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Output keyfile path…")
                .default_value(default_keygen)
        });

        // Re-render on every keystroke so passphrase mismatch warnings and the
        // primary submit button's disabled state stay live.
        let mut subs = Vec::new();
        for input in [
            &phrase_input,
            &confirm_input,
            &keyfile_input,
            &ext_input,
            &exclude_input,
            &keygen_output_input,
        ] {
            subs.push(cx.subscribe(input, |_, _, ev: &InputEvent, cx| {
                if matches!(ev, InputEvent::Change) {
                    cx.notify();
                }
            }));
        }

        let celo_bin = backend::resolve_celo_binary(None);
        let mut app = Self {
            mode: AppMode::Encrypt,
            theme_mode: ThemeMode::Dark,
            celo_bin,
            celo_version: None,
            files: Vec::new(),
            cred_mode: initial_cred_mode,
            env_key_file: env_key,
            phrase_input,
            confirm_input,
            keyfile_input,
            ext_input,
            exclude_input,
            keygen_output_input,
            overwrite: false,
            remove_source: false,
            custom_ext_enabled: false,
            advanced_open: false,
            progress: RunProgress::default(),
            active_worker: None,
            completed_inputs: Vec::new(),
            status: None,
            last_generated_key: None,
            _subscriptions: subs,
        };
        app.fetch_version(cx);
        if !initial_paths.is_empty() {
            app.add_paths(initial_paths, cx);
        }
        app
    }

    fn default_keyed_cred_mode(&self) -> CredentialMode {
        if self.env_key_file.is_some() {
            CredentialMode::Keyfile
        } else {
            CredentialMode::Phrase
        }
    }

    /// Switches the active operation tab and adjusts default credential mode
    /// (Obfuscate always defaults to Keyless, even when `CELO_KEY_FILE` is set).
    pub fn set_mode(&mut self, mode: AppMode, cx: &mut Context<Self>) {
        if self.mode == mode || self.progress.active {
            return;
        }
        self.mode = mode;
        self.status = None;
        self.cred_mode = match mode {
            AppMode::Obfuscate => CredentialMode::Keyless,
            AppMode::Encrypt => {
                if self.env_key_file.is_some() {
                    CredentialMode::Keyfile
                } else {
                    CredentialMode::Phrase
                }
            }
            AppMode::Decrypt => {
                if self.cred_mode == CredentialMode::Keyless {
                    if self.env_key_file.is_some() {
                        CredentialMode::Keyfile
                    } else {
                        CredentialMode::Phrase
                    }
                } else {
                    self.cred_mode
                }
            }
            AppMode::Unobfuscate | AppMode::Keygen => self.cred_mode,
        };
        cx.notify();
    }

    /// Toggles between Celo's Dark and Light themes.
    pub fn toggle_theme(&mut self, cx: &mut Context<Self>) {
        self.theme_mode = match self.theme_mode {
            ThemeMode::Dark => ThemeMode::Light,
            ThemeMode::Light => ThemeMode::Dark,
        };
        theme::apply_celo_theme(self.theme_mode, cx);
        cx.notify();
    }

    /// Returns `true` when the user has typed a non-empty confirmation
    /// passphrase that differs from the primary passphrase.
    pub fn passphrase_mismatch(&self, cx: &App) -> bool {
        if self.mode == AppMode::Keygen
            || !self.mode.needs_confirmation()
            || self.cred_mode != CredentialMode::Phrase
        {
            return false;
        }
        let p = self.phrase_input.read(cx).value();
        let c = self.confirm_input.read(cx).value();
        !c.is_empty() && p != c
    }

    /// Returns `true` when the active tab has valid inputs and no worker is running.
    pub fn can_submit(&self, cx: &App) -> bool {
        if self.progress.active || self.celo_bin.is_none() {
            return false;
        }
        if self.mode == AppMode::Keygen {
            return !self.keygen_output_input.read(cx).value().trim().is_empty();
        }
        if self.files.is_empty() {
            return false;
        }
        match self.cred_mode {
            CredentialMode::Keyless | CredentialMode::Auto => self.mode.supports_keyless(),
            CredentialMode::Phrase => {
                let p = self.phrase_input.read(cx).value();
                if p.is_empty() {
                    return false;
                }
                if self.mode.needs_confirmation() {
                    let c = self.confirm_input.read(cx).value();
                    !c.is_empty() && p == c
                } else {
                    true
                }
            }
            CredentialMode::Keyfile => !self.keyfile_input.read(cx).value().trim().is_empty(),
        }
    }

    /// Queries `celo worker` (`version`) asynchronously to verify backend
    /// compatibility before enabling operations.
    fn fetch_version(&mut self, cx: &mut Context<Self>) {
        let Some(bin) = self.celo_bin.clone() else {
            return;
        };
        let req = WorkerRequest {
            action: "version".into(),
            files: vec![],
            credential: CredentialInput::default(),
            options: WorkerOptions::default(),
        };
        let (_h, rx) = match backend::spawn_worker(&bin, req) {
            Ok(pair) => pair,
            Err(err) => {
                self.apply_version_probe_result(Err(err.to_string()), cx);
                return;
            }
        };
        cx.spawn(async move |this, cx| {
            let outcome = cx
                .background_executor()
                .spawn(async move {
                    for ev in rx {
                        match ev {
                            WorkerEvent::Done { message, .. } if !message.is_empty() => {
                                return Ok(message);
                            }
                            WorkerEvent::Error { message } => {
                                return Err(message);
                            }
                            _ => {}
                        }
                    }
                    Err("celo binary did not respond to worker version check".into())
                })
                .await;
            let _ = this.update(cx, |app, cx| {
                app.apply_version_probe_result(outcome, cx);
            });
        })
        .detach();
    }

    fn apply_version_probe_result(
        &mut self,
        outcome: std::result::Result<String, String>,
        cx: &mut Context<Self>,
    ) {
        match outcome {
            Ok(ver) => {
                self.celo_version = Some(ver);
            }
            Err(err) => {
                self.celo_bin = None;
                self.celo_version = None;
                self.status = Some(StatusBanner::Error {
                    title: "Incompatible celo Binary".into(),
                    details: err,
                });
            }
        }
        cx.notify();
    }

    /// Appends unique regular (non-symlink) UTF-8 files to the queue and dispatches
    /// an async `inspect` request to detect `.celo` / `.celob` headers and footers.
    fn add_paths(&mut self, paths: Vec<PathBuf>, cx: &mut Context<Self>) {
        if paths.is_empty() {
            return;
        }
        let mut added = Vec::new();
        let mut skipped = 0usize;
        for p in paths {
            let is_regular = std::fs::symlink_metadata(&p)
                .map(|m| m.file_type().is_file())
                .unwrap_or(false);
            if !is_regular {
                skipped += 1;
                continue;
            }
            let Some(utf8_path) = p.to_str().map(str::to_owned) else {
                skipped += 1;
                continue;
            };
            if !self.files.iter().any(|f| f.path == p) {
                added.push(utf8_path);
                self.files.push(FileEntry::new_pending(p));
            }
        }
        if added.is_empty() {
            if skipped > 0 {
                self.status = Some(StatusBanner::Info {
                    title: "Skipped Unsupported Paths".into(),
                    details: format!(
                        "{skipped} item(s) skipped (only regular UTF-8 files are supported; directories and symlinks are ignored)."
                    ),
                });
                cx.notify();
            }
            return;
        }
        self.status = None;
        cx.notify();

        let Some(bin) = self.celo_bin.clone() else {
            return;
        };
        let req = WorkerRequest {
            action: "inspect".into(),
            files: added,
            credential: CredentialInput::default(),
            options: WorkerOptions::default(),
        };
        let Ok((_h, rx)) = backend::spawn_worker(&bin, req) else {
            return;
        };
        cx.spawn(async move |this, cx| {
            let outcome = cx
                .background_executor()
                .spawn(async move {
                    for ev in rx {
                        match ev {
                            WorkerEvent::Inspect { files } => return Ok(files),
                            WorkerEvent::Error { message } => return Err(message),
                            _ => {}
                        }
                    }
                    Ok(Vec::new())
                })
                .await;

            let _ = this.update(cx, |app, cx| match outcome {
                Ok(inspected) if !inspected.is_empty() => {
                    app.apply_inspect_results(inspected, cx);
                }
                Ok(_) => {}
                Err(message) => {
                    app.status = Some(StatusBanner::Error {
                        title: "File Inspection Error".into(),
                        details: message,
                    });
                    cx.notify();
                }
            });
        })
        .detach();
    }

    /// Updates queued entries with `inspect` results and auto-switches the tab
    /// and credential mode across all queued files without ever leaving an
    /// unsupported `Keyless` credential selected on `Decrypt`.
    fn apply_inspect_results(&mut self, results: Vec<FileInspectResult>, cx: &mut Context<Self>) {
        for r in results {
            if let Some(entry) = self
                .files
                .iter_mut()
                .find(|f| f.path.to_str() == Some(r.path.as_str()))
            {
                entry.kind = r.kind;
                entry.key_mode = r.key_mode;
                if r.size > 0 {
                    entry.size = r.size;
                }
                entry.inspect_error = r.error;
            }
        }

        if !self.progress.active && !self.files.is_empty() {
            let all_encrypted = self.files.iter().all(|f| f.kind == FileKind::Encrypted);
            let all_obfuscated = self.files.iter().all(|f| f.kind == FileKind::Obfuscated);

            let has_phrase = self
                .files
                .iter()
                .any(|f| f.key_mode == Some(KeyMode::Phrase));
            let has_keyfile = self
                .files
                .iter()
                .any(|f| f.key_mode == Some(KeyMode::Keyfile));
            let all_keyless = self
                .files
                .iter()
                .all(|f| f.key_mode == Some(KeyMode::Keyless));

            if all_encrypted {
                self.mode = AppMode::Decrypt;
                if has_phrase {
                    self.cred_mode = CredentialMode::Phrase;
                } else if has_keyfile {
                    self.cred_mode = CredentialMode::Keyfile;
                } else if matches!(
                    self.cred_mode,
                    CredentialMode::Keyless | CredentialMode::Auto
                ) {
                    self.cred_mode = self.default_keyed_cred_mode();
                }
            } else if all_obfuscated {
                self.mode = AppMode::Unobfuscate;
                if has_phrase {
                    self.cred_mode = CredentialMode::Phrase;
                } else if has_keyfile {
                    self.cred_mode = CredentialMode::Keyfile;
                } else if all_keyless {
                    self.cred_mode = CredentialMode::Keyless;
                }
            }
        }
        cx.notify();
    }

    fn browse_files(&mut self, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: true,
            prompt: Some("Select files for Celo".into()),
        });
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(paths))) = rx.await {
                let _ = this.update(cx, |app, cx| {
                    app.add_paths(paths, cx);
                });
            }
        })
        .detach();
    }

    fn browse_keyfile(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Select Celo keyfile".into()),
        });
        cx.spawn_in(window, async move |this, cx| {
            if let Ok(Ok(Some(paths))) = rx.await
                && let Some(p) = paths.into_iter().next()
            {
                let _ = this.update_in(cx, |app, window, cx| {
                    let s = p.to_string_lossy().into_owned();
                    app.keyfile_input
                        .update(cx, |input, cx| input.set_value(s, window, cx));
                    cx.notify();
                });
            }
        })
        .detach();
    }

    fn browse_keygen_output(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let current = self.keygen_output_input.read(cx).value().trim().to_string();
        let dir = Path::new(&current)
            .parent()
            .filter(|p| !p.as_os_str().is_empty() && p.is_dir())
            .map(Path::to_path_buf)
            .or_else(|| default_keygen_output_path().parent().map(Path::to_path_buf))
            .unwrap_or_else(|| PathBuf::from("."));
        let rx = cx.prompt_for_new_path(&dir, Some("celo.key"));
        cx.spawn_in(window, async move |this, cx| {
            if let Ok(Ok(Some(p))) = rx.await {
                let _ = this.update_in(cx, |app, window, cx| {
                    let s = p.to_string_lossy().into_owned();
                    app.keygen_output_input
                        .update(cx, |input, cx| input.set_value(s, window, cx));
                    cx.notify();
                });
            }
        })
        .detach();
    }

    fn browse_celo_binary(&mut self, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Select celo CLI binary".into()),
        });
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(paths))) = rx.await
                && let Some(p) = paths.into_iter().next()
            {
                let _ = this.update(cx, |app, cx| {
                    app.celo_bin = backend::resolve_celo_binary(Some(&p));
                    app.celo_version = None;
                    app.status = None;
                    app.fetch_version(cx);
                    cx.notify();
                });
            }
        })
        .detach();
    }

    fn run_menu_command(&mut self, action: &'static str, cx: &mut Context<Self>) {
        let Some(bin) = self.celo_bin.clone() else {
            self.status = Some(StatusBanner::Error {
                title: "celo binary not found".into(),
                details: "Select the celo CLI binary first.".into(),
            });
            cx.notify();
            return;
        };
        let req = WorkerRequest {
            action: action.into(),
            files: vec![],
            credential: CredentialInput::default(),
            options: WorkerOptions::default(),
        };
        match backend::spawn_worker(&bin, req) {
            Ok((_h, rx)) => {
                cx.spawn(async move |this, cx| {
                    let events: Vec<WorkerEvent> = cx
                        .background_executor()
                        .spawn(async move { rx.into_iter().collect() })
                        .await;
                    let _ = this.update(cx, |app, cx| {
                        for ev in events {
                            match ev {
                                WorkerEvent::Done { targets, .. } => {
                                    let msg = if targets.is_empty() {
                                        if action == "install-menu" {
                                            "No supported file managers detected.".into()
                                        } else {
                                            "No Celo context menu entries found.".into()
                                        }
                                    } else {
                                        format!("Targets: {}", targets.join(", "))
                                    };
                                    app.status = Some(StatusBanner::Info {
                                        title: if action == "install-menu" {
                                            "Context Menu Installed".into()
                                        } else {
                                            "Context Menu Removed".into()
                                        },
                                        details: msg,
                                    });
                                }
                                WorkerEvent::Error { message } => {
                                    app.status = Some(StatusBanner::Error {
                                        title: "Context Menu Error".into(),
                                        details: message,
                                    });
                                }
                                _ => {}
                            }
                        }
                        cx.notify();
                    });
                })
                .detach();
            }
            Err(err) => {
                self.status = Some(StatusBanner::Error {
                    title: "Failed to run celo".into(),
                    details: err.to_string(),
                });
                cx.notify();
            }
        }
    }

    fn start_operation(&mut self, cx: &mut Context<Self>) {
        if !self.can_submit(cx) {
            return;
        }
        let Some(bin) = self.celo_bin.clone() else {
            return;
        };

        let request = if self.mode == AppMode::Keygen {
            WorkerRequest {
                action: "keygen".into(),
                files: vec![],
                credential: CredentialInput::default(),
                options: WorkerOptions {
                    overwrite: self.overwrite,
                    output_path: self.keygen_output_input.read(cx).value().trim().to_string(),
                    ..Default::default()
                },
            }
        } else {
            let credential = match self.cred_mode {
                CredentialMode::Phrase => CredentialInput {
                    mode: Some(CredentialMode::Phrase),
                    phrase: self.phrase_input.read(cx).value().to_string(),
                    key_path: String::new(),
                },
                CredentialMode::Keyfile => CredentialInput {
                    mode: Some(CredentialMode::Keyfile),
                    phrase: String::new(),
                    key_path: self.keyfile_input.read(cx).value().trim().to_string(),
                },
                CredentialMode::Keyless => CredentialInput {
                    mode: Some(CredentialMode::Keyless),
                    phrase: String::new(),
                    key_path: String::new(),
                },
                CredentialMode::Auto => CredentialInput::default(),
            };
            WorkerRequest {
                action: self.mode.action_name().into(),
                files: self
                    .files
                    .iter()
                    .map(|f| f.path.to_string_lossy().into_owned())
                    .collect(),
                credential,
                options: WorkerOptions {
                    overwrite: self.overwrite,
                    remove_source: self.mode.supports_remove_source() && self.remove_source,
                    ext: if self.custom_ext_enabled {
                        self.ext_input.read(cx).value().trim().to_string()
                    } else {
                        String::new()
                    },
                    has_custom_ext: self.custom_ext_enabled,
                    exclude: self.exclude_input.read(cx).value().trim().to_string(),
                    ..Default::default()
                },
            }
        };

        self.status = None;
        self.last_generated_key = None;
        self.completed_inputs.clear();
        self.progress = RunProgress {
            active: true,
            total_files: if self.mode == AppMode::Keygen {
                1
            } else {
                self.files.len()
            },
            ..Default::default()
        };

        match backend::spawn_worker(&bin, request) {
            Ok((handle, rx)) => {
                self.active_worker = Some(handle);
                cx.notify();
                self.pump_worker_events(rx, cx);
            }
            Err(err) => {
                self.progress.active = false;
                self.status = Some(StatusBanner::Error {
                    title: "Failed to start worker".into(),
                    details: err.to_string(),
                });
                cx.notify();
            }
        }
    }

    /// Signals the active `celo worker` to abort gracefully via stdin.
    pub fn cancel_operation(&mut self, cx: &mut Context<Self>) {
        if let Some(ref handle) = self.active_worker {
            handle.cancel();
        }
        cx.notify();
    }

    /// Bridges the blocking `mpsc::Receiver<WorkerEvent>` onto GPUI's background
    /// executor one event at a time so progress updates stream smoothly to the UI.
    fn pump_worker_events(&self, rx: mpsc::Receiver<WorkerEvent>, cx: &mut Context<Self>) {
        let mode = self.mode;
        let rx = Arc::new(Mutex::new(rx));
        cx.spawn(async move |this, cx| {
            let mut file_errors: Vec<String> = Vec::new();
            loop {
                let rx_ref = Arc::clone(&rx);
                let next = cx
                    .background_executor()
                    .spawn(async move { rx_ref.lock().ok().and_then(|g| g.recv().ok()) })
                    .await;
                let Some(ev) = next else {
                    let _ = this.update(cx, |app, cx| {
                        app.progress.active = false;
                        app.active_worker = None;
                        cx.notify();
                    });
                    break;
                };
                let is_terminal =
                    matches!(ev, WorkerEvent::Done { .. } | WorkerEvent::Error { .. });
                let _ = this.update(cx, |app, cx| {
                    app.handle_worker_event(ev, mode, &mut file_errors, cx);
                });
                if is_terminal {
                    break;
                }
            }
        })
        .detach();
    }

    /// Applies a single [`WorkerEvent`] to progress state or the terminal status banner.
    fn handle_worker_event(
        &mut self,
        ev: WorkerEvent,
        mode: AppMode,
        file_errors: &mut Vec<String>,
        cx: &mut Context<Self>,
    ) {
        match ev {
            WorkerEvent::Start {
                total_files,
                overall_total,
            } => {
                self.progress.total_files = total_files;
                self.progress.overall_total = overall_total;
            }
            WorkerEvent::Progress {
                file,
                file_index,
                total_files,
                overall_bytes,
                overall_total,
                ..
            } => {
                self.progress.current_file = Path::new(&file)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(&file)
                    .to_string();
                self.progress.file_index = file_index;
                self.progress.total_files = total_files;
                self.progress.overall_bytes = overall_bytes;
                self.progress.overall_total = overall_total;
            }
            WorkerEvent::FileDone {
                input,
                output: _,
                error,
            } => {
                if error.is_empty() {
                    if !input.is_empty() {
                        self.completed_inputs.push(PathBuf::from(input));
                    }
                } else if input.is_empty() {
                    file_errors.push(error);
                } else {
                    let name = Path::new(&input)
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or(&input);
                    file_errors.push(format!("{name}: {error}"));
                }
            }
            WorkerEvent::Done {
                succeeded,
                failed,
                canceled,
                message,
                ..
            } => {
                self.progress.active = false;
                self.active_worker = None;
                if !self.completed_inputs.is_empty() {
                    self.files
                        .retain(|entry| !self.completed_inputs.contains(&entry.path));
                    self.completed_inputs.clear();
                }

                if canceled {
                    self.status = Some(StatusBanner::Info {
                        title: "Operation Canceled".into(),
                        details: format!("{} completed before cancellation.", succeeded.len()),
                    });
                } else if failed > 0 {
                    const MAX_ERROR_LINES: usize = 4;
                    let details = if file_errors.is_empty() {
                        format!("{} succeeded, {} failed.", succeeded.len(), failed)
                    } else if file_errors.len() <= MAX_ERROR_LINES {
                        file_errors.join("\n")
                    } else {
                        format!(
                            "{}\n…and {} more error(s)",
                            file_errors[..MAX_ERROR_LINES].join("\n"),
                            file_errors.len() - MAX_ERROR_LINES
                        )
                    };
                    let title = if succeeded.is_empty() {
                        format!("{} Failed ({failed} error(s))", mode.label())
                    } else {
                        format!(
                            "{} Partial Failure ({} succeeded, {failed} error(s))",
                            mode.label(),
                            succeeded.len()
                        )
                    };
                    self.status = Some(StatusBanner::Error { title, details });
                } else if mode == AppMode::Keygen {
                    if let Some(first) = succeeded.first() {
                        self.last_generated_key = Some(PathBuf::from(first));
                    }
                    self.status = Some(StatusBanner::Success {
                        title: "Keyfile Generated".into(),
                        details: if message.is_empty() {
                            succeeded.join("\n")
                        } else {
                            message
                        },
                    });
                } else {
                    let count = succeeded.len();
                    let summary = if count <= 4 {
                        succeeded.join("\n")
                    } else {
                        format!(
                            "{}\n…and {} more file(s)",
                            succeeded[..4].join("\n"),
                            count - 4
                        )
                    };
                    self.status = Some(StatusBanner::Success {
                        title: format!("{} Completed ({count} file(s))", mode.label()),
                        details: summary,
                    });
                }
            }
            WorkerEvent::Error { message } => {
                self.progress.active = false;
                self.active_worker = None;
                self.status = Some(StatusBanner::Error {
                    title: format!("{} Error", mode.label()),
                    details: message,
                });
            }
            WorkerEvent::Inspect { .. } => {}
        }
        cx.notify();
    }

    /// Renders the draggable `TitleBar` with Celo branding, Dark/Light theme
    /// toggle, and the tools/context-menu popover.
    fn render_header(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let is_dark = self.theme_mode == ThemeMode::Dark;
        let theme_icon = if is_dark {
            IconName::Sun
        } else {
            IconName::Moon
        };
        let bin_summary = self
            .celo_bin
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "Not found".to_string());
        let ver_summary = self
            .celo_version
            .clone()
            .unwrap_or_else(|| "unknown".to_string());

        TitleBar::new()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(svg().path(CELO_LOGO_PATH).size(px(18.)).flex_shrink_0())
                    .child(
                        div()
                            .text_sm()
                            .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                            .text_color(cx.theme().foreground)
                            .child("Celo"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(cx.theme().muted_foreground)
                            .child("— File Encryption & Sparse Obfuscation"),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_1()
                    .pr_2()
                    .child(
                        Button::new("theme-toggle")
                            .ghost()
                            .small()
                            .icon(Icon::new(theme_icon))
                            .tooltip(if is_dark {
                                "Switch to Light theme"
                            } else {
                                "Switch to Dark theme"
                            })
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.toggle_theme(cx);
                            })),
                    )
                    .child(
                        Popover::new("tools-menu")
                            .anchor(Anchor::TopRight)
                            .trigger(
                                Button::new("tools-menu-btn")
                                    .ghost()
                                    .small()
                                    .icon(Icon::new(IconName::Settings))
                                    .tooltip("Tools & Context Menu"),
                            )
                            .content({
                                let entity = cx.entity().clone();
                                move |state, _window, cx| {
                                    let popover_entity = cx.entity().clone();
                                    let _ = state;
                                    let close = move |window: &mut Window, cx: &mut App| {
                                        popover_entity.update(cx, |s, cx| s.dismiss(window, cx));
                                    };
                                    div()
                                        .w(px(260.))
                                        .flex()
                                        .flex_col()
                                        .gap_1()
                                        .child(
                                            Button::new("menu-install")
                                                .ghost()
                                                .small()
                                                .label("Install Right-Click Menu")
                                                .on_click({
                                                    let entity = entity.clone();
                                                    let close = close.clone();
                                                    move |_, window, cx| {
                                                        close(window, cx);
                                                        entity.update(cx, |app, cx| {
                                                            app.run_menu_command(
                                                                "install-menu",
                                                                cx,
                                                            );
                                                        });
                                                    }
                                                }),
                                        )
                                        .child(
                                            Button::new("menu-uninstall")
                                                .ghost()
                                                .small()
                                                .label("Uninstall Right-Click Menu")
                                                .on_click({
                                                    let entity = entity.clone();
                                                    let close = close.clone();
                                                    move |_, window, cx| {
                                                        close(window, cx);
                                                        entity.update(cx, |app, cx| {
                                                            app.run_menu_command(
                                                                "uninstall-menu",
                                                                cx,
                                                            );
                                                        });
                                                    }
                                                }),
                                        )
                                        .child(
                                            Button::new("menu-select-bin")
                                                .ghost()
                                                .small()
                                                .label("Select celo binary…")
                                                .on_click({
                                                    let entity = entity.clone();
                                                    let close = close.clone();
                                                    move |_, window, cx| {
                                                        close(window, cx);
                                                        entity.update(cx, |app, cx| {
                                                            app.browse_celo_binary(cx);
                                                        });
                                                    }
                                                }),
                                        )
                                        .child(
                                            div()
                                                .mt_1()
                                                .pt_1p5()
                                                .border_t_1()
                                                .border_color(cx.theme().border)
                                                .text_xs()
                                                .text_color(cx.theme().muted_foreground)
                                                .child(format!(
                                                    "celo ({ver_summary}): {bin_summary}"
                                                )),
                                        )
                                }
                            }),
                    ),
            )
    }

    /// Renders the drag-and-drop zone, Browse button, and queued file list
    /// with inspected Celo format badges.
    fn render_file_section(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let border = cx.theme().border;
        let card_bg = cx.theme().group_box;
        let muted_fg = cx.theme().muted_foreground;
        let fg = cx.theme().foreground;
        let accent = cx.theme().primary;

        div()
            .flex()
            .flex_col()
            .gap_2()
            .p_3()
            .rounded_lg()
            .border_1()
            .border_color(border)
            .bg(card_bg)
            .on_drop::<ExternalPaths>(cx.listener(|this, paths: &ExternalPaths, _, cx| {
                this.add_paths(paths.paths().to_vec(), cx);
            }))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(Icon::new(IconName::File))
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(gpui_kit::FontWeight::MEDIUM)
                                    .text_color(fg)
                                    .child(if self.files.is_empty() {
                                        "Drop files here".to_string()
                                    } else {
                                        format!("{} file(s) selected", self.files.len())
                                    }),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_1p5()
                            .when(!self.files.is_empty(), |d| {
                                d.child(
                                    Button::new("clear-files")
                                        .ghost()
                                        .xsmall()
                                        .label("Clear")
                                        .disabled(self.progress.active)
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.files.clear();
                                            this.status = None;
                                            cx.notify();
                                        })),
                                )
                            })
                            .child(
                                Button::new("browse-files")
                                    .outline()
                                    .xsmall()
                                    .icon(Icon::new(IconName::FolderOpen))
                                    .label("Browse…")
                                    .disabled(self.progress.active)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.browse_files(cx);
                                    })),
                            ),
                    ),
            )
            .when(self.files.is_empty(), |d| {
                d.child(
                    div()
                        .py_4()
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_xs()
                        .text_color(muted_fg)
                        .child(
                            "Drag & drop files or click Browse… (auto-detects .celo and .celob)",
                        ),
                )
            })
            .when(!self.files.is_empty(), |d| {
                d.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_1()
                        .max_h(px(140.))
                        .overflow_y_scrollbar()
                        .children(self.files.iter().enumerate().map(|(idx, entry)| {
                            let name = entry
                                .path
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or("file")
                                .to_string();
                            let badge = entry.badge_text();
                            let has_err = entry.inspect_error.is_some();
                            let inspect_err = entry.inspect_error.clone();
                            let badge_fg = if has_err { cx.theme().danger } else { accent };
                            let size_str = format_bytes(entry.size);
                            div()
                                .id(("file-row", idx))
                                .flex()
                                .flex_col()
                                .gap_0p5()
                                .px_2()
                                .py_1()
                                .rounded_md()
                                .bg(cx.theme().background)
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .justify_between()
                                        .child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .gap_2()
                                                .min_w_0()
                                                .child(
                                                    div()
                                                        .text_xs()
                                                        .text_color(fg)
                                                        .truncate()
                                                        .child(name),
                                                )
                                                .child(
                                                    div()
                                                        .px_1p5()
                                                        .py_0p5()
                                                        .rounded_sm()
                                                        .text_xs()
                                                        .bg(cx.theme().secondary)
                                                        .text_color(badge_fg)
                                                        .child(badge),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .gap_2()
                                                .flex_shrink_0()
                                                .child(
                                                    div()
                                                        .text_xs()
                                                        .text_color(muted_fg)
                                                        .child(size_str),
                                                )
                                                .child(
                                                    Button::new(("remove-file", idx))
                                                        .ghost()
                                                        .xsmall()
                                                        .icon(Icon::new(IconName::Close))
                                                        .disabled(self.progress.active)
                                                        .on_click(cx.listener(
                                                            move |this, _, _, cx| {
                                                                if idx < this.files.len() {
                                                                    this.files.remove(idx);
                                                                    cx.notify();
                                                                }
                                                            },
                                                        )),
                                                ),
                                        ),
                                )
                                .when_some(inspect_err, |d, err_msg| {
                                    d.child(
                                        div()
                                            .text_xs()
                                            .text_color(cx.theme().danger)
                                            .truncate()
                                            .child(err_msg),
                                    )
                                })
                        })),
                )
            })
    }

    /// Renders the credential mode radio group and active secret inputs
    /// (masked passphrase + confirmation, keyfile path, or keyless notice).
    fn render_credentials_section(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let supports_keyless = self.mode.supports_keyless();
        let selected_idx = match self.cred_mode {
            CredentialMode::Phrase => 0,
            CredentialMode::Keyfile => 1,
            CredentialMode::Keyless | CredentialMode::Auto => {
                if supports_keyless {
                    2
                } else {
                    0
                }
            }
        };
        let mismatch = self.passphrase_mismatch(cx);

        div()
            .flex()
            .flex_col()
            .gap_2()
            .p_3()
            .rounded_lg()
            .border_1()
            .border_color(cx.theme().border)
            .bg(cx.theme().group_box)
            .child(
                div()
                    .text_xs()
                    .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                    .text_color(cx.theme().muted_foreground)
                    .child("CREDENTIALS"),
            )
            .child(
                RadioGroup::horizontal("cred-mode-group")
                    .selected_index(Some(selected_idx))
                    .disabled(self.progress.active)
                    .child(Radio::new("cred-phrase").label("Passphrase"))
                    .child(Radio::new("cred-keyfile").label("Keyfile"))
                    .when(supports_keyless, |g| {
                        g.child(Radio::new("cred-keyless").label("Keyless"))
                    })
                    .on_change(cx.listener(move |this, idx: &usize, _, cx| {
                        this.cred_mode = match *idx {
                            0 => CredentialMode::Phrase,
                            1 => CredentialMode::Keyfile,
                            2 if supports_keyless => CredentialMode::Keyless,
                            _ => CredentialMode::Phrase,
                        };
                        cx.notify();
                    })),
            )
            .when(self.cred_mode == CredentialMode::Phrase, |d| {
                d.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_2()
                        .child(
                            Input::new(&self.phrase_input)
                                .id("phrase-input")
                                .mask_toggle()
                                .content_type(InputContentType::Password)
                                .disabled(self.progress.active),
                        )
                        .when(self.mode.needs_confirmation(), |d2| {
                            d2.child(
                                Input::new(&self.confirm_input)
                                    .id("confirm-input")
                                    .mask_toggle()
                                    .content_type(InputContentType::Password)
                                    .disabled(self.progress.active),
                            )
                            .when(mismatch, |d3| {
                                d3.child(
                                    div()
                                        .id("mismatch-warning")
                                        .text_xs()
                                        .text_color(cx.theme().danger)
                                        .child("Passphrases do not match."),
                                )
                            })
                        }),
                )
            })
            .when(self.cred_mode == CredentialMode::Keyfile, |d| {
                d.child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(
                            div().flex_1().child(
                                Input::new(&self.keyfile_input)
                                    .id("keyfile-input")
                                    .cleanable(true)
                                    .disabled(self.progress.active),
                            ),
                        )
                        .child(
                            Button::new("browse-keyfile")
                                .outline()
                                .small()
                                .label("Browse…")
                                .disabled(self.progress.active)
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.browse_keyfile(window, cx);
                                })),
                        ),
                )
            })
            .when(
                self.cred_mode == CredentialMode::Keyless && supports_keyless,
                |d| {
                    d.child(
                        div()
                            .text_xs()
                            .text_color(cx.theme().muted_foreground)
                            .child("Keyless mode embeds a random key in the .celob footer for instant reversal."),
                    )
                },
            )
    }

    /// Renders Overwrite / Delete Source checkboxes and the collapsible
    /// Advanced drawer (`-ext` and `-exclude`).
    fn render_options_section(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let chevron = if self.advanced_open {
            IconName::ChevronDown
        } else {
            IconName::ChevronRight
        };

        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap_4()
                    .child(
                        Checkbox::new("opt-overwrite")
                            .label("Overwrite existing")
                            .checked(self.overwrite)
                            .disabled(self.progress.active)
                            .on_change(cx.listener(|this, checked: &bool, _, cx| {
                                this.overwrite = *checked;
                                cx.notify();
                            })),
                    )
                    .when(self.mode.supports_remove_source(), |d| {
                        d.child(
                            Checkbox::new("opt-rm-source")
                                .label("Delete source after success")
                                .checked(self.remove_source)
                                .disabled(self.progress.active)
                                .on_change(cx.listener(|this, checked: &bool, _, cx| {
                                    this.remove_source = *checked;
                                    cx.notify();
                                })),
                        )
                    }),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1p5()
                    .child(
                        Button::new("toggle-advanced")
                            .ghost()
                            .xsmall()
                            .icon(Icon::new(chevron))
                            .label("Advanced options (-ext, -exclude)")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.advanced_open = !this.advanced_open;
                                cx.notify();
                            })),
                    )
                    .child(
                        Collapsible::new()
                            .w_full()
                            .open(self.advanced_open)
                            .motion_id("advanced-collapsible")
                            .content(
                                div()
                                    .w_full()
                                    .p_2p5()
                                    .rounded_md()
                                    .border_1()
                                    .border_color(cx.theme().border)
                                    .bg(cx.theme().group_box)
                                    .flex()
                                    .flex_col()
                                    .gap_2()
                                    .child(
                                        Checkbox::new("opt-custom-ext")
                                            .label(format!(
                                                "Override extension (-ext; default .{})",
                                                self.mode.default_ext()
                                            ))
                                            .checked(self.custom_ext_enabled)
                                            .disabled(self.progress.active)
                                            .on_change(cx.listener(
                                                |this, checked: &bool, _, cx| {
                                                    this.custom_ext_enabled = *checked;
                                                    cx.notify();
                                                },
                                            )),
                                    )
                                    .when(self.custom_ext_enabled, |d| {
                                        d.child(
                                            div().w_full().child(
                                                Input::new(&self.ext_input)
                                                    .id("ext-input")
                                                    .w_full()
                                                    .cleanable(true)
                                                    .disabled(self.progress.active),
                                            ),
                                        )
                                    })
                                    .child(
                                        div()
                                            .w_full()
                                            .flex()
                                            .flex_col()
                                            .gap_1()
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .text_color(cx.theme().muted_foreground)
                                                    .child("Exclude glob (-exclude)"),
                                            )
                                            .child(
                                                Input::new(&self.exclude_input)
                                                    .id("exclude-input")
                                                    .w_full()
                                                    .cleanable(true)
                                                    .disabled(self.progress.active),
                                            ),
                                    ),
                            ),
                    ),
            )
    }

    /// Renders the Keygen tab for creating a portable 32-byte `.key` file.
    fn render_keygen_section(&self, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .flex()
            .flex_col()
            .gap_3()
            .p_3()
            .rounded_lg()
            .border_1()
            .border_color(cx.theme().border)
            .bg(cx.theme().group_box)
            .child(
                div()
                    .text_sm()
                    .font_weight(gpui_kit::FontWeight::MEDIUM)
                    .text_color(cx.theme().foreground)
                    .child("Generate a portable 32-byte Celo v2 keyfile"),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        div().flex_1().child(
                            Input::new(&self.keygen_output_input)
                                .id("keygen-output")
                                .disabled(self.progress.active),
                        ),
                    )
                    .child(
                        Button::new("browse-keygen")
                            .outline()
                            .small()
                            .label("Browse…")
                            .disabled(self.progress.active)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.browse_keygen_output(window, cx);
                            })),
                    ),
            )
            .child(
                Checkbox::new("keygen-overwrite")
                    .label("Overwrite existing keyfile")
                    .checked(self.overwrite)
                    .disabled(self.progress.active)
                    .on_change(cx.listener(|this, checked: &bool, _, cx| {
                        this.overwrite = *checked;
                        cx.notify();
                    })),
            )
            .when_some(self.last_generated_key.clone(), |d, key_path| {
                d.child(
                    Button::new("use-generated-key")
                        .outline()
                        .small()
                        .icon(Icon::new(IconName::File))
                        .label("Use generated keyfile in Encrypt/Decrypt")
                        .on_click(cx.listener(move |this, _, window, cx| {
                            let s = key_path.to_string_lossy().into_owned();
                            this.keyfile_input
                                .update(cx, |input, cx| input.set_value(s, window, cx));
                            this.cred_mode = CredentialMode::Keyfile;
                            this.mode = AppMode::Encrypt;
                            cx.notify();
                        })),
                )
            })
    }

    /// Renders the live progress bar, terminal status alert, and primary/Cancel buttons.
    fn render_footer(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let can_run = self.can_submit(cx);
        let pct = self.progress.percent();

        let action_label = if self.mode == AppMode::Keygen {
            "Generate Keyfile".to_string()
        } else if self.files.is_empty() {
            self.mode.label().to_string()
        } else {
            format!("{} {} File(s)", self.mode.label(), self.files.len())
        };

        div()
            .flex()
            .flex_col()
            .gap_2p5()
            .mt_auto()
            .pt_2()
            .border_t_1()
            .border_color(cx.theme().border)
            .when(self.progress.active, |d| {
                d.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_1()
                        .child(Progress::new("op-progress").value(pct).small())
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .text_xs()
                                .text_color(cx.theme().muted_foreground)
                                .child(if self.progress.current_file.is_empty() {
                                    "Starting…".to_string()
                                } else {
                                    format!(
                                        "{} ({}/{})",
                                        self.progress.current_file,
                                        self.progress.file_index.max(1),
                                        self.progress.total_files.max(1)
                                    )
                                })
                                .child(if self.progress.overall_total > 0 {
                                    format!(
                                        "{} / {} ({:.0}%)",
                                        format_bytes(self.progress.overall_bytes),
                                        format_bytes(self.progress.overall_total),
                                        pct
                                    )
                                } else {
                                    format!("{pct:.0}%")
                                }),
                        ),
                )
            })
            .when_some(self.status.as_ref(), |d, banner| {
                let alert: AnyElement = match banner {
                    StatusBanner::Success { title, details } => {
                        Alert::success("status-banner", details.clone())
                            .title(title.clone())
                            .into_any_element()
                    }
                    StatusBanner::Error { title, details } => {
                        Alert::error("status-banner", details.clone())
                            .title(title.clone())
                            .into_any_element()
                    }
                    StatusBanner::Info { title, details } => {
                        Alert::info("status-banner", details.clone())
                            .title(title.clone())
                            .into_any_element()
                    }
                };
                d.child(alert)
            })
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        div().flex_1().child(
                            Button::new("run-action")
                                .primary()
                                .w_full()
                                .label(action_label)
                                .loading(self.progress.active)
                                .disabled(!can_run)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.start_operation(cx);
                                })),
                        ),
                    )
                    .when(self.progress.active, |d| {
                        d.child(
                            Button::new("cancel-action")
                                .danger()
                                .label("Cancel")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.cancel_operation(cx);
                                })),
                        )
                    }),
            )
    }
}

impl Render for CeloApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        // Round only the bottom corners here: TitleBar rounds the top corners
        // and gpui-component's Root wrapper draws the outer window_border.
        let radii = window_corner_radii(window, cx);
        div()
            .size_full()
            .flex()
            .flex_col()
            .rounded_bl(radii.bottom_left)
            .rounded_br(radii.bottom_right)
            .bg(cx.theme().background)
            .text_color(cx.theme().foreground)
            .child(self.render_header(cx))
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .flex()
                    .flex_col()
                    .p_4()
                    .gap_3()
                    .when(self.celo_bin.is_none(), |d| {
                        d.child(
                            div()
                                .flex()
                                .items_center()
                                .gap_2()
                                .child(
                                    div().flex_1().child(
                                        Alert::warning(
                                            "missing-bin",
                                            "Could not locate the `celo` CLI binary next to celo-ui or on PATH.",
                                        )
                                        .title("Backend Binary Missing"),
                                    ),
                                )
                                .child(
                                    Button::new("pick-celo-bin")
                                        .outline()
                                        .small()
                                        .label("Locate…")
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.browse_celo_binary(cx);
                                        })),
                                ),
                        )
                    })
                    .child(
                        TabBar::new("mode-tabs")
                            .segmented()
                            .selected_index(self.mode.index())
                            .children(
                                AppMode::ALL
                                    .iter()
                                    .map(|m| Tab::new().label(SharedString::from(m.label()))),
                            )
                            .on_click(cx.listener(|this, idx: &usize, _, cx| {
                                this.set_mode(AppMode::from_index(*idx), cx);
                            })),
                    )
                    .when(self.mode != AppMode::Keygen, |d| {
                        d.child(
                            div()
                                .flex_1()
                                .min_h_0()
                                .overflow_y_scrollbar()
                                .flex()
                                .flex_col()
                                .gap_3()
                                .child(self.render_file_section(cx))
                                .child(self.render_credentials_section(cx))
                                .child(self.render_options_section(cx)),
                        )
                    })
                    .when(self.mode == AppMode::Keygen, |d| {
                        d.child(
                            div()
                                .flex_1()
                                .min_h_0()
                                .overflow_y_scrollbar()
                                .flex()
                                .flex_col()
                                .child(self.render_keygen_section(cx)),
                        )
                    })
                    .child(self.render_footer(cx)),
            )
    }
}

/// Formats a byte count using binary (1024-based) human-readable units.
fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut val = bytes as f64;
    let mut idx = 0;
    while val >= 1024.0 && idx + 1 < UNITS.len() {
        val /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{bytes} B")
    } else {
        format!("{val:.1} {}", UNITS[idx])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gpui_kit::{TestAppContext, WindowOptions, px, size, test::TestWindowExt as _};

    #[gpui_kit::test]
    fn ui_mode_defaults_theme_toggle_and_passphrase_mismatch(cx: &mut TestAppContext) {
        cx.update(gpui_kit::init);
        cx.update(|cx| theme::apply_celo_theme(ThemeMode::Dark, cx));

        let (handle, view) = cx
            .update(|cx| {
                gpui_kit::open_window(
                    WindowOptions {
                        window_bounds: Some(gpui_kit::WindowBounds::Windowed(
                            gpui_kit::Bounds::centered(None, size(px(580.), px(720.)), cx),
                        )),
                        ..Default::default()
                    },
                    cx,
                    |window, cx| cx.new(|cx| CeloApp::new(window, cx)),
                )
            })
            .expect("open test window");

        // Initial state: Encrypt mode, Dark theme
        cx.update(|cx| {
            let app = view.read(cx);
            assert_eq!(app.mode, AppMode::Encrypt);
            assert_eq!(app.theme_mode, ThemeMode::Dark);
            assert!(!app.can_submit(cx));
        });

        // Switching to Obfuscate defaults to Keyless
        view.update(cx, |app, cx| app.set_mode(AppMode::Obfuscate, cx));
        cx.update(|cx| {
            let app = view.read(cx);
            assert_eq!(app.mode, AppMode::Obfuscate);
            assert_eq!(app.cred_mode, CredentialMode::Keyless);
        });

        // Theme toggle switches Dark -> Light -> Dark
        view.update(cx, |app, cx| app.toggle_theme(cx));
        cx.update(|cx| assert_eq!(view.read(cx).theme_mode, ThemeMode::Light));
        view.update(cx, |app, cx| app.toggle_theme(cx));
        cx.update(|cx| assert_eq!(view.read(cx).theme_mode, ThemeMode::Dark));

        // Passphrase mismatch detection on Encrypt
        view.update(cx, |app, cx| {
            app.set_mode(AppMode::Encrypt, cx);
            app.cred_mode = CredentialMode::Phrase;
        });
        cx.update_window(handle, |_, window, cx| {
            let phrase_entity = view.read(cx).phrase_input.clone();
            let confirm_entity = view.read(cx).confirm_input.clone();
            phrase_entity.update(cx, |s, cx| s.set_value("alpha", window, cx));
            confirm_entity.update(cx, |s, cx| s.set_value("beta", window, cx));
            assert!(view.read(cx).passphrase_mismatch(cx));
            assert!(!view.read(cx).can_submit(cx));

            confirm_entity.update(cx, |s, cx| s.set_value("alpha", window, cx));
            assert!(!view.read(cx).passphrase_mismatch(cx));
        })
        .unwrap();
    }

    #[gpui_kit::test]
    fn ui_inspect_autoswitches_mode_and_credential(cx: &mut TestAppContext) {
        cx.update(gpui_kit::init);
        cx.update(|cx| theme::apply_celo_theme(ThemeMode::Dark, cx));

        let (_handle, view) = cx
            .update(|cx| {
                gpui_kit::open_window(WindowOptions::default(), cx, |window, cx| {
                    cx.new(|cx| CeloApp::new(window, cx))
                })
            })
            .expect("open test window");

        // Uniform .celo (keyfile) files auto-switch to Decrypt + Keyfile
        view.update(cx, |app, cx| {
            let p = PathBuf::from("/tmp/example.bin.celo");
            app.files.push(FileEntry::new_pending(p.clone()));
            app.apply_inspect_results(
                vec![FileInspectResult {
                    path: p.to_string_lossy().into_owned(),
                    kind: FileKind::Encrypted,
                    key_mode: Some(KeyMode::Keyfile),
                    size: 128,
                    error: None,
                }],
                cx,
            );
        });
        cx.update(|cx| {
            let app = view.read(cx);
            assert_eq!(app.mode, AppMode::Decrypt);
            assert_eq!(app.cred_mode, CredentialMode::Keyfile);
        });

        // Uniform .celob (keyless) files auto-switch to Unobfuscate + Keyless
        view.update(cx, |app, cx| {
            app.files.clear();
            let p = PathBuf::from("/tmp/movie.mp4.celob");
            app.files.push(FileEntry::new_pending(p.clone()));
            app.apply_inspect_results(
                vec![FileInspectResult {
                    path: p.to_string_lossy().into_owned(),
                    kind: FileKind::Obfuscated,
                    key_mode: Some(KeyMode::Keyless),
                    size: 4096,
                    error: None,
                }],
                cx,
            );
        });
        cx.update(|cx| {
            let app = view.read(cx);
            assert_eq!(app.mode, AppMode::Unobfuscate);
            assert_eq!(app.cred_mode, CredentialMode::Keyless);
        });
    }

    #[gpui_kit::test]
    fn ui_mixed_and_corrupt_inspect_never_leaves_invalid_keyless_decrypt(cx: &mut TestAppContext) {
        cx.update(gpui_kit::init);
        cx.update(|cx| theme::apply_celo_theme(ThemeMode::Dark, cx));

        let (_handle, view) = cx
            .update(|cx| {
                gpui_kit::open_window(WindowOptions::default(), cx, |window, cx| {
                    cx.new(|cx| CeloApp::new(window, cx))
                })
            })
            .expect("open test window");

        // 1. Default keygen output path must be an absolute path, not bare "celo.key".
        cx.update(|cx| {
            let keygen_val = view.read(cx).keygen_output_input.read(cx).value();
            assert!(
                Path::new(keygen_val.as_ref()).is_absolute(),
                "expected absolute default keygen path, got {keygen_val}"
            );
        });

        // 2. Progress percentage clamps to [0.0, 100.0].
        let over = RunProgress {
            active: true,
            current_file: "x".into(),
            file_index: 2,
            total_files: 1,
            overall_bytes: 250,
            overall_total: 100,
        };
        assert_eq!(over.percent(), 100.0);

        // 3. Starting from Obfuscate (Keyless), inspecting a corrupt .celo (key_mode: None)
        // must switch to Decrypt and reset cred_mode away from Keyless so submit stays disabled.
        view.update(cx, |app, cx| {
            app.set_mode(AppMode::Obfuscate, cx);
            assert_eq!(app.cred_mode, CredentialMode::Keyless);

            let corrupt = PathBuf::from("/tmp/corrupt.celo");
            app.files.push(FileEntry::new_pending(corrupt.clone()));
            app.apply_inspect_results(
                vec![FileInspectResult {
                    path: corrupt.to_string_lossy().into_owned(),
                    kind: FileKind::Encrypted,
                    key_mode: None,
                    size: 64,
                    error: Some("corrupt header".into()),
                }],
                cx,
            );
        });
        cx.update(|cx| {
            let app = view.read(cx);
            assert_eq!(app.mode, AppMode::Decrypt);
            assert_ne!(app.cred_mode, CredentialMode::Keyless);
            assert!(!app.can_submit(cx));
        });

        // 4. Mixed [keyless.celob, phrase.celob] must select Phrase rather than Keyless.
        view.update(cx, |app, cx| {
            app.files.clear();
            let p1 = PathBuf::from("/tmp/one.celob");
            let p2 = PathBuf::from("/tmp/two.celob");
            app.files.push(FileEntry::new_pending(p1.clone()));
            app.files.push(FileEntry::new_pending(p2.clone()));
            app.apply_inspect_results(
                vec![
                    FileInspectResult {
                        path: p1.to_string_lossy().into_owned(),
                        kind: FileKind::Obfuscated,
                        key_mode: Some(KeyMode::Keyless),
                        size: 512,
                        error: None,
                    },
                    FileInspectResult {
                        path: p2.to_string_lossy().into_owned(),
                        kind: FileKind::Obfuscated,
                        key_mode: Some(KeyMode::Phrase),
                        size: 512,
                        error: None,
                    },
                ],
                cx,
            );
        });
        cx.update(|cx| {
            let app = view.read(cx);
            assert_eq!(app.mode, AppMode::Unobfuscate);
            assert_eq!(app.cred_mode, CredentialMode::Phrase);
            assert!(!app.can_submit(cx));
        });

        // 5. Failed backend version probe disables celo_bin and surfaces Error status.
        view.update(cx, |app, cx| {
            app.celo_bin = Some(PathBuf::from("/usr/bin/fake-celo"));
            app.apply_version_probe_result(Err("unknown command: worker".into()), cx);
        });
        cx.update(|cx| {
            let app = view.read(cx);
            assert!(app.celo_bin.is_none());
            assert!(matches!(app.status, Some(StatusBanner::Error { .. })));
            assert!(!app.can_submit(cx));
        });
    }

    #[gpui_kit::test]
    fn ui_done_prunes_completed_files_and_formats_capped_errors(cx: &mut TestAppContext) {
        cx.update(gpui_kit::init);
        cx.update(|cx| theme::apply_celo_theme(ThemeMode::Dark, cx));

        let (_handle, view) = cx
            .update(|cx| {
                gpui_kit::open_window(WindowOptions::default(), cx, |window, cx| {
                    cx.new(|cx| CeloApp::new(window, cx))
                })
            })
            .expect("open test window");

        view.update(cx, |app, cx| {
            app.files
                .push(FileEntry::new_pending(PathBuf::from("/tmp/ok.txt")));
            app.files
                .push(FileEntry::new_pending(PathBuf::from("/tmp/fail.txt")));

            let mut file_errors = Vec::new();
            app.handle_worker_event(
                WorkerEvent::FileDone {
                    input: "/tmp/ok.txt".into(),
                    output: "/tmp/ok.txt.celo".into(),
                    error: String::new(),
                },
                AppMode::Encrypt,
                &mut file_errors,
                cx,
            );
            app.handle_worker_event(
                WorkerEvent::FileDone {
                    input: String::new(),
                    output: String::new(),
                    error: "/tmp/dir: path is a directory".into(),
                },
                AppMode::Encrypt,
                &mut file_errors,
                cx,
            );
            for i in 0..5 {
                app.handle_worker_event(
                    WorkerEvent::FileDone {
                        input: format!("/tmp/fail_{i}.txt"),
                        output: String::new(),
                        error: "destination exists".into(),
                    },
                    AppMode::Encrypt,
                    &mut file_errors,
                    cx,
                );
            }
            app.handle_worker_event(
                WorkerEvent::Done {
                    succeeded: vec!["/tmp/ok.txt.celo".into()],
                    failed: 6,
                    canceled: false,
                    message: String::new(),
                    targets: vec![],
                },
                AppMode::Encrypt,
                &mut file_errors,
                cx,
            );
        });

        cx.update(|cx| {
            let app = view.read(cx);
            // "/tmp/ok.txt" succeeded so it must be pruned, leaving only "/tmp/fail.txt".
            assert_eq!(app.files.len(), 1);
            assert_eq!(app.files[0].path, PathBuf::from("/tmp/fail.txt"));

            match app.status.as_ref().expect("status banner") {
                StatusBanner::Error { title, details } => {
                    assert!(
                        title.contains("1 succeeded"),
                        "partial failure title should note succeeded count: {title}"
                    );
                    assert!(
                        !details.starts_with(": "),
                        "empty input should not have leading colon: {details}"
                    );
                    assert!(
                        details.contains("…and 2 more error(s)"),
                        "errors should be capped to 4 lines: {details}"
                    );
                }
                other => panic!("expected Error banner, got {other:?}"),
            }
        });
    }

    #[gpui_kit::test]
    fn ui_custom_ext_input_matches_full_width_of_advanced_drawer(cx: &mut TestAppContext) {
        cx.update(gpui_kit::init);
        cx.update(|cx| theme::apply_celo_theme(ThemeMode::Dark, cx));

        let (handle, view) = cx
            .update(|cx| {
                gpui_kit::open_window(
                    WindowOptions {
                        window_bounds: Some(gpui_kit::WindowBounds::Windowed(
                            gpui_kit::Bounds::centered(None, size(px(580.), px(720.)), cx),
                        )),
                        ..Default::default()
                    },
                    cx,
                    |window, cx| cx.new(|cx| CeloApp::new(window, cx)),
                )
            })
            .expect("open test window");

        view.update(cx, |app, cx| {
            app.advanced_open = true;
            app.custom_ext_enabled = true;
            cx.notify();
        });

        cx.update_window(handle, |_, window, cx| {
            // Render multiple frames so Collapsible's MotionReveal spring settles.
            for _ in 0..10 {
                window.render_frame(cx);
            }
            let ext_bounds = window.find("ext-input").bounds();
            let exclude_bounds = window.find("exclude-input").bounds();
            assert!(
                ext_bounds.size.width >= px(500.),
                "ext-input should span full drawer width (>=500px in 580px window): ext={ext_bounds:?}, exclude={exclude_bounds:?}"
            );
            assert!(
                (ext_bounds.size.width - exclude_bounds.size.width).abs() < px(2.),
                "ext-input width ({:?}) should match exclude-input width ({:?})",
                ext_bounds.size.width,
                exclude_bounds.size.width
            );
        })
        .unwrap();
    }
}
