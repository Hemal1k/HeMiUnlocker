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
mod unlock;

use eframe::egui;
use std::path::PathBuf;

fn main() -> eframe::Result {
    // as OsString: a file name that is not valid Unicode (NTFS allows it) must not end the app (args() would panic)
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    log::catch_panics();
    log::started(&args);
    let first = args.first().and_then(|a| a.to_str());
    // the installer after an installation or a move to another folder: the File Explorer item points to this exe
    if first == Some("--repair") {
        shell_menu::repair_installed();
        return Ok(());
    }
    // the installer, "File Explorer menu only": the items switched on (there is no window in Start to do it); a
    // failure gives a non-zero exit code
    if first == Some("--menu-on") {
        if shell_menu::set(true).is_err() {
            std::process::exit(1);
        }
        return Ok(());
    }
    // "Unlock" from the File Explorer menu: no window, only a notification at the end
    if first == Some(unlock::SWITCH) {
        let (paths, elevated) = unlock::args(&args[1..]);
        if paths.is_empty() {
            unlock::nothing_found();
        } else {
            unlock::run(paths, elevated);
        }
        return Ok(());
    }
    // "Undo" of a take ownership: started as administrator by the window
    if first == Some(ownership::RESTORE_SWITCH) {
        if let Some(file) = args[1..]
            .iter()
            .find(|a| !a.as_encoded_bytes().starts_with(b"--"))
        {
            ownership::restore(std::path::Path::new(file));
        }
        return Ok(());
    }
    // "Take ownership": the same without the window, as administrator
    if first == Some(ownership::SWITCH) {
        let (paths, elevated) = unlock::args(&args[1..]);
        if paths.is_empty() {
            unlock::nothing_found();
        } else {
            ownership::run(paths, elevated);
        }
        return Ok(());
    }

    // files / folders given on the command line (also the way a context-menu item will start it)
    let paths: Vec<PathBuf> = args
        .into_iter()
        .map(PathBuf::from)
        .filter(|p| p.exists())
        .map(|p| std::path::absolute(&p).unwrap_or(p))
        .collect();

    shell_menu::repair();

    let icon = egui::IconData {
        rgba: include_bytes!("../assets/HeMiUnlocker-64.rgba").to_vec(),
        width: 64,
        height: 64,
    };
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("HeMiUnlocker")
            .with_app_id("HeMiUnlocker")
            .with_inner_size([780.0, 600.0])
            .with_min_inner_size([560.0, 440.0])
            .with_icon(icon)
            .with_drag_and_drop(true),
        centered: true,
        ..Default::default()
    };
    eframe::run_native(
        "HeMiUnlocker",
        options,
        Box::new(move |cc| Ok(Box::new(app::HeMiUnlockerApp::new(cc, paths)))),
    )
}
