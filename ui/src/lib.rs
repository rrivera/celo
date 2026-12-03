//! Cross-platform GPUI desktop interface (`celo-ui`) for Celo.
//!
//! `celo-ui` delegates all cryptographic and file-format operations to the Go
//! `celo worker` subcommand over an NDJSON stdin/stdout pipe so there is a
//! single cryptographic source of truth across the CLI, context menu, and GUI.

/// Main GPUI window view, event loop bridge, and headless UI tests.
pub mod app;
/// Embedded Celo SVG logo combined with `gpui-kit` component icons.
pub mod assets;
/// `celo` binary discovery and async `celo worker` subprocess management.
pub mod backend;
/// Serde types defining the NDJSON wire protocol shared with `cmd/celo/worker.go`.
pub mod protocol;
/// Dark (obsidian-slate + amber-gold) and Light theme palettes.
pub mod theme;
