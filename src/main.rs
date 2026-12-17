// HeMiUnlocker – shows which processes hold a locked file and offers to close them.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod i18n;
mod launcher;
mod locks;
mod log;
mod look;
mod ownership;
mod procs;
mod shell_menu;
mod suspect;
mod theme;
mod ui;
mod unlock;

use gpui_kit::*;
use std::path::PathBuf;

fn main() {
    // as OsString: a file name that is not valid Unicode (NTFS allows it) must not end the app (args() would panic)
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    log::catch_panics();
    log::started(&args);
    let first = args.first().and_then(|a| a.to_str());
    // the installer after an installation or a move to another folder: the File Explorer item points to this exe
    if first == Some("--repair") {
        shell_menu::repair_installed();
        return;
    }
    // the installer, "File Explorer menu only": the items switched on (there is no window in Start to do it); a
    // failure gives a non-zero exit code
    if first == Some("--menu-on") {
        if shell_menu::set(true).is_err() {
            std::process::exit(1);
        }
        return;
    }
    // "Unlock" from the File Explorer menu: no window, only a notification at the end
    if first == Some(unlock::SWITCH) {
        let (paths, elevated) = unlock::args(&args[1..]);
        if paths.is_empty() {
            unlock::nothing_found();
        } else {
            unlock::run(paths, elevated);
        }
        return;
    }
    // "Undo" of a take ownership: started as administrator by the window
    if first == Some(ownership::RESTORE_SWITCH) {
        if let Some(file) = args[1..]
            .iter()
            .find(|a| !a.as_encoded_bytes().starts_with(b"--"))
        {
            ownership::restore(std::path::Path::new(file));
        }
        return;
    }
    // "Take ownership": the same without the window, as administrator
    if first == Some(ownership::SWITCH) {
        let (paths, elevated) = unlock::args(&args[1..]);
        if paths.is_empty() {
            unlock::nothing_found();
        } else {
            ownership::run(paths, elevated);
        }
        return;
    }

    // files / folders given on the command line (also the way a context-menu item will start it)
    let paths: Vec<PathBuf> = args
        .into_iter()
        .map(PathBuf::from)
        .filter(|p| p.exists())
        .map(|p| std::path::absolute(&p).unwrap_or(p))
        .collect();

    shell_menu::repair();

    // the icons the components draw (the spinner); without them they stay blank
    gpui_kit::application()
        .with_assets(gpui_kit::assets::Assets)
        .run(move |cx| {
            gpui_kit::init(cx);
            use gpui_kit::component::theme::{Theme, ThemeRegistry};
            // the colors of the components (tooltips, scroll bars): HeMi Light / HeMi Dark, the window itself over Mica
            if ThemeRegistry::global_mut(cx)
                .load_themes_from_str(include_str!("../assets/hemi-theme.json"))
                .is_ok()
            {
                let themes = ThemeRegistry::global(cx).themes();
                if let (Some(light), Some(dark)) =
                    (themes.get("HeMi Light"), themes.get("HeMi Dark"))
                {
                    let (light, dark) = (light.clone(), dark.clone());
                    Theme::update(cx, |t| {
                        t.light_theme = light;
                        t.dark_theme = dark;
                    });
                }
            }
            let options = WindowOptions {
                // Mica on Windows 11 22H2 and newer; older Windows: the plain color of the window (app.rs)
                window_background: if theme::mica() {
                    WindowBackgroundAppearance::MicaBackdrop
                } else {
                    WindowBackgroundAppearance::Opaque
                },
                window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
                    None,
                    size(px(780.0), px(600.0)),
                    cx,
                ))),
                window_min_size: Some(size(px(560.0), px(440.0))),
                titlebar: Some(TitlebarOptions {
                    title: Some("HeMiUnlocker".into()),
                    ..Default::default()
                }),
                app_id: Some("HeMiUnlocker".into()),
                ..Default::default()
            };
            gpui_kit::open_window(options, cx, move |window, cx| {
                cx.new(|cx| app::HeMiUnlockerApp::new(paths, window, cx))
            })
            .detach();
        });
}
