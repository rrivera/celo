//! Binary entry point for `celo-ui`.

// Suppress the Windows console window in release builds while keeping stdout/stderr
// available during `cargo run` / debug builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use gpui_kit::{
    AppContext as _, Bounds, Size, TitlebarOptions, WindowBounds, WindowDecorations, WindowOptions,
    component::{TitleBar, theme::ThemeMode},
    px, size,
};

use celo_ui::{app::CeloApp, assets::CeloAssets, theme};

fn main() {
    gpui_kit::application().with_assets(CeloAssets).run(|cx| {
        gpui_kit::init(cx);
        theme::apply_celo_theme(ThemeMode::Dark, cx);

        // Quit the process cleanly when the main window is closed on all platforms.
        cx.on_window_closed(|cx, _| {
            if cx.windows().is_empty() {
                cx.quit();
            }
        })
        .detach();

        let bounds = Bounds::centered(None, size(px(580.), px(720.)), cx);

        // Use client-side decorations + TitleBar::window_options() so the window
        // stays draggable and resizable everywhere (including GNOME Wayland,
        // which ignores server-side decoration requests). `app_id` binds the
        // running window to `celo-ui.desktop` and its hicolor icon on Linux.
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            window_min_size: Some(Size {
                width: px(480.),
                height: px(560.),
            }),
            titlebar: Some(TitlebarOptions {
                title: Some("Celo".into()),
                ..TitleBar::title_bar_options()
            }),
            window_decorations: Some(WindowDecorations::Client),
            app_id: Some("celo-ui".into()),
            ..TitleBar::window_options()
        };

        gpui_kit::open_window(options, cx, |window, cx| {
            cx.new(|cx| CeloApp::new(window, cx))
        })
        .expect("failed to open Celo window");
    });
}
