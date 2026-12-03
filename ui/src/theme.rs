//! Theme configuration for `celo-ui`.
//!
//! Defines Celo's obsidian-slate + amber-gold palette (matching `assets/celo.svg`)
//! for Dark mode and a high-contrast slate + amber palette for Light mode.

use gpui_kit::{
    App, Hsla,
    component::theme::{Theme, ThemeMode},
    rgb,
};

/// Converts a 24-bit `0xRRGGBB` hex literal into GPUI's `Hsla` color type.
fn hex(color: u32) -> Hsla {
    rgb(color).into()
}

/// Applies Celo's custom palette for `mode` (`ThemeMode::Dark` or `ThemeMode::Light`).
///
/// Always pairs [`Theme::change`] with [`Theme::update`] so both `Theme::tokens`
/// and `gpui_base::Theme` stay synchronized across all open windows.
pub fn apply_celo_theme(mode: ThemeMode, cx: &mut App) {
    Theme::change(mode, None, cx);
    Theme::update(cx, |theme| match mode {
        ThemeMode::Dark => {
            let c = &mut theme.colors;
            // Core obsidian-slate surfaces and text
            c.background = hex(0x0B1120);
            c.foreground = hex(0xF8FAFC);
            c.muted = hex(0x131C31);
            c.muted_foreground = hex(0x94A3B8);
            c.border = hex(0x1E293B);
            c.input = hex(0x334155);
            c.ring = hex(0xF59E0B);

            // Amber-gold primary actions and progress accents
            c.primary = hex(0xF59E0B);
            c.primary_hover = hex(0xFBBF24);
            c.primary_active = hex(0xD97706);
            c.primary_foreground = hex(0x0B1120);
            c.button_primary = hex(0xF59E0B);
            c.button_primary_hover = hex(0xFBBF24);
            c.button_primary_active = hex(0xD97706);
            c.button_primary_foreground = hex(0x0B1120);
            c.progress_bar = hex(0xF59E0B);
            c.caret = hex(0xF59E0B);

            // Secondary buttons, cards, popovers, and tabs
            c.secondary = hex(0x172033);
            c.secondary_hover = hex(0x1E293B);
            c.secondary_active = hex(0x273549);
            c.secondary_foreground = hex(0xF8FAFC);
            c.button_secondary = hex(0x172033);
            c.button_secondary_hover = hex(0x1E293B);
            c.button_secondary_active = hex(0x273549);
            c.button_secondary_foreground = hex(0xF8FAFC);

            c.accent = hex(0x1E293B);
            c.accent_foreground = hex(0xF8FAFC);
            c.popover = hex(0x0F172A);
            c.popover_foreground = hex(0xF8FAFC);
            c.group_box = hex(0x0F172A);
            c.group_box_foreground = hex(0xF8FAFC);
            c.list = hex(0x0F172A);
            c.list_hover = hex(0x172033);
            c.list_active = hex(0x1E293B);
            c.list_active_border = hex(0xF59E0B);
            c.tab_bar = hex(0x0F172A);
            c.tab = hex(0x0F172A);
            c.tab_active = hex(0x172033);
            c.tab_foreground = hex(0x94A3B8);
            c.tab_active_foreground = hex(0xF8FAFC);
            c.drop_target = hex(0x172033);
            c.drag_border = hex(0xF59E0B);

            // Client-side window chrome
            c.title_bar = hex(0x0F172A);
            c.title_bar_border = hex(0x1E293B);
            c.window_border = hex(0x334155);
        }
        ThemeMode::Light => {
            let c = &mut theme.colors;
            // Slate-white surfaces
            c.background = hex(0xF8FAFC);
            c.foreground = hex(0x0F172A);
            c.muted = hex(0xF1F5F9);
            c.muted_foreground = hex(0x64748B);
            c.border = hex(0xE2E8F0);
            c.input = hex(0xCBD5E1);
            c.ring = hex(0xD97706);

            // Warm amber primary accent
            c.primary = hex(0xD97706);
            c.primary_hover = hex(0xB45309);
            c.primary_active = hex(0x92400E);
            c.primary_foreground = hex(0xFFFFFF);
            c.button_primary = hex(0xD97706);
            c.button_primary_hover = hex(0xB45309);
            c.button_primary_active = hex(0x92400E);
            c.button_primary_foreground = hex(0xFFFFFF);
            c.progress_bar = hex(0xD97706);
            c.caret = hex(0xD97706);
            c.drag_border = hex(0xD97706);

            c.secondary = hex(0xF1F5F9);
            c.secondary_hover = hex(0xE2E8F0);
            c.secondary_active = hex(0xCBD5E1);
            c.secondary_foreground = hex(0x0F172A);

            // Client-side window chrome
            c.title_bar = hex(0xF1F5F9);
            c.title_bar_border = hex(0xE2E8F0);
            c.window_border = hex(0xCBD5E1);
        }
    });
}
