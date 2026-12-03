//! Binary entry point for `celo-ui`.

// Suppress the Windows console window in release builds while keeping stdout/stderr
// available during `cargo run` / debug builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;

use gpui_kit::{
    AppContext as _, Bounds, Size, TitlebarOptions, WindowBounds, WindowDecorations, WindowOptions,
    component::{TitleBar, theme::ThemeMode},
    px, size,
};

use celo_ui::{app::CeloApp, assets::CeloAssets, theme};

fn main() {
    let initial_paths: Vec<PathBuf> = std::env::args_os().skip(1).map(PathBuf::from).collect();

    gpui_kit::application()
        .with_assets(CeloAssets)
        .run(move |cx| {
            gpui_kit::init(cx);
            theme::apply_celo_theme(ThemeMode::Dark, cx);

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

            let startup_paths = initial_paths.clone();
            let mut app_entity = None;
            gpui_kit::open_window(options, cx, |window, cx| {
                let entity = cx.new(|cx| CeloApp::new_with_paths(startup_paths, window, cx));
                app_entity = Some(entity.clone());
                entity
            })
            .expect("failed to open Celo window");

            // Cancel any in-flight `celo worker` batch immediately and quit cleanly
            // when the main window is closed on all platforms.
            cx.on_window_closed(move |cx, _| {
                if cx.windows().is_empty() {
                    if let Some(ref entity) = app_entity {
                        entity.update(cx, |app, cx| app.cancel_operation(cx));
                    }
                    cx.quit();
                }
            })
            .detach();
        });
}
