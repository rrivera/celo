//! Embedded asset source for `celo-ui`.
//!
//! Serves Celo's vector logo from compile-time `include_bytes!` while delegating
//! all standard `gpui-component` UI icons to `gpui_kit::assets::Assets`.

use std::borrow::Cow;

use gpui_kit::{AssetSource, Result, SharedString, assets::Assets as KitAssets};

/// Asset path used by GPUI `svg().path(...)` to render the Celo logo.
pub const CELO_LOGO_PATH: &str = "celo-logo.svg";

/// Compile-time embedded Celo logo SVG (`assets/celo.svg`).
const CELO_LOGO_SVG: &[u8] = include_bytes!("../../assets/celo.svg");

/// Asset source combining Celo's embedded SVG logo with `gpui-kit`'s bundled
/// component icons so the binary has zero external asset dependencies.
#[derive(Default)]
pub struct CeloAssets;

impl AssetSource for CeloAssets {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        if path == CELO_LOGO_PATH {
            return Ok(Some(Cow::Borrowed(CELO_LOGO_SVG)));
        }
        KitAssets.load(path)
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        let mut items = KitAssets.list(path)?;
        if CELO_LOGO_PATH.starts_with(path) {
            items.push(CELO_LOGO_PATH.into());
        }
        Ok(items)
    }
}
