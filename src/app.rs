//! The window of HeMiUnlocker: the chosen file, the programs that hold it and what can be done with them.
//! Laid out like the settings of HeMiDock: a large title, small semibold section headers, cards with a frame, over Mica.

use crate::i18n::{count, tr};
use crate::locks::{self, AppKind, Locker, Scan};
use crate::procs::{self, Elevation};
use crate::theme::{self, Color32, Palette, fonts, glyph};
use crate::ui::{self, Btn, Tone, card, row, section, text};
use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::component::tooltip::Tooltip;
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::{Duration, Instant};

/// Problems and ideas: the Issues of the project on GitHub (no e-mail address in the public code).
const CONTACT: &str = "github.com/Hemal1k/HeMiUnlocker/issues";
const RELEASES: &str = "github.com/Hemal1k/HeMiUnlocker/releases";
const PROJECT: &str = "github.com/Hemal1k/HeMiUnlocker";

#[derive(Clone)]
struct Row {
    l: Locker,
    exe: Option<String>,
    elevation: Elevation,
    protected: bool,
    /// Worth a look (suspect.rs): a hint, not an antivirus.
    hints: Vec<String>,
}

impl Row {
    fn of(l: &Locker) -> Row {
        let exe = procs::exe_path(l.pid);
        let protected = l.kind == AppKind::Critical || procs::is_protected(l.pid, exe.as_deref());
        Row {
            hints: match &exe {
                Some(e) if !protected => crate::suspect::check(e),
                _ => Vec::new(),
            },
            protected,
            elevation: procs::elevation(l.pid),
            exe,
            l: l.clone(),
        }
    }

    fn exe_name(&self) -> Option<&str> {
        self.exe
            .as_deref()
            .map(|e| e.rsplit('\\').next().unwrap_or(e))
    }

    fn title(&self) -> String {
        if !self.l.name.trim().is_empty() {
            self.l.name.clone()
        } else {
            self.exe_name()
                .unwrap_or(tr("Unknown process", "Neznámý proces"))
                .to_string()
        }
    }
}

enum Outcome {
    Closed,
    Killed,
    ExplorerRestarted,
    NoWindow,
    Timeout,
    Failed(String),
}

enum Event {
    Scanned(u64, Scan, Vec<Row>),
    Done {
        pid: u32,
        name: String,
        outcome: Outcome,
    },
}

#[derive(Clone, Copy, PartialEq)]
enum Busy {
    Closing,
    Killing,
}

struct Toast {
    text: String,
    tone: Tone,
    until: Instant,
}

enum Confirm {
    Force(Row),
    Explorer(Row),
    CloseAll(Vec<Row>),
    /// The offer of "Take ownership" right in the new context menu of Windows 11, after the item was switched on.
    Runas,
}

#[derive(Clone)]
enum Action {
    /// The theme or the language changed.
    SetLook(crate::look::Look),
    PickFiles,
    PickFolder,
    Rescan,
    Close(Row),
    AskForce(Row),
    AskExplorer(Row),
    AskCloseAll(Vec<Row>),
    ShowInExplorer(String),
    RelaunchAsAdmin,
    DismissToast,
    ToggleMenu,
    ToggleClassic,
    ToggleRunas,
    OpenLog,
    OpenSettingsFolder,
    About(bool),
    Open(String),
    OpenLicences,
    /// HeMi Launcher, for the updates.
    Launcher,
    TakeOwnership,
    UndoOwnership,
    /// The answer of the dialog: yes or no.
    Answer(bool),
    /// A combo box of the settings opened or closed (0 the theme, 1 the language).
    Dropdown(Option<u8>),
}

pub struct HeMiUnlockerApp {
    targets: Vec<PathBuf>,
    result: Option<(Scan, Vec<Row>)>,
    scanning: bool,
    scan_id: u64,
    tx: Sender<Event>,
    rx: Receiver<Event>,
    p: Palette,
    source: theme::Source,
    theme_checked: Instant,
    icons: HashMap<String, Option<Arc<RenderImage>>>,
    busy: HashMap<u32, Busy>,
    notes: HashMap<u32, String>,
    confirm: Option<Confirm>,
    toast: Option<Toast>,
    admin: bool,
    hwnd: isize,
    /// The theme and the language chosen in the settings.
    look: crate::look::Look,
    menu_on: bool,
    /// Windows 11 with the full right-click menu of Windows 10 (for this user).
    classic_on: bool,
    /// Windows 11: the switch of "Take ownership" in the new context menu is shown.
    win11: bool,
    runas_on: bool,
    about: bool,
    /// The third-party notices open under the links of About.
    licences: bool,
    /// The combo box of the settings that is open.
    dropdown: Option<u8>,
    /// The language the texts were drawn in (another HeMi app may switch it).
    language: u8,
    focus: FocusHandle,
    _activation: Subscription,
}

impl HeMiUnlockerApp {
    pub fn new(targets: Vec<PathBuf>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let mut look = crate::look::Look::load();
        look.language = crate::i18n::start_shared(look.language);
        crate::i18n::watch_shared();
        let source = theme::read_source(look.theme);
        let p = theme::palette(&source);
        let hwnd = window_hwnd(window);
        theme::style_window(hwnd, &p);
        apply_component_theme(&p, cx);
        let (tx, rx) = channel();
        // back in the window: the user may have closed a program by hand meanwhile
        let activation = cx.observe_window_activation(window, |this: &mut Self, window, cx| {
            if window.is_window_active() && !this.scanning && this.busy.is_empty() {
                this.rescan();
                cx.notify();
            }
        });
        // the results of the threads, the language and the theme: looked at often while something runs, else seldom
        cx.spawn_in(window, async move |this, cx| {
            loop {
                let fast = this
                    .update_in(cx, |app, window, cx| app.tick(window, cx))
                    .unwrap_or(None);
                let Some(fast) = fast.or(Some(false)) else {
                    break;
                };
                let wait = if fast { 80 } else { 500 };
                cx.background_executor()
                    .timer(Duration::from_millis(wait))
                    .await;
                if this.upgrade().is_none() {
                    break;
                }
            }
        })
        .detach();
        let focus = cx.focus_handle();
        window.focus(&focus, cx);
        let mut app = HeMiUnlockerApp {
            targets: Vec::new(),
            result: None,
            scanning: false,
            scan_id: 0,
            tx,
            rx,
            p,
            source,
            theme_checked: Instant::now(),
            icons: HashMap::new(),
            busy: HashMap::new(),
            notes: HashMap::new(),
            confirm: None,
            toast: None,
            admin: procs::self_elevated(),
            hwnd,
            language: look.language,
            look,
            menu_on: crate::shell_menu::is_on(),
            classic_on: crate::shell_menu::classic_is_on(),
            win11: crate::shell_menu::is_windows_11(),
            runas_on: crate::shell_menu::runas_is_on(),
            about: false,
            licences: false,
            dropdown: None,
            focus,
            _activation: activation,
        };
        if !targets.is_empty() {
            app.set_targets(targets);
        }
        app
    }

    /// One look at what changed; Some(true) while a scan or a job runs (then the next look comes soon).
    fn tick(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> Option<bool> {
        let mut changed = self.poll();
        // another HeMi app switched the shared language: this app's setting follows it
        if self.look.language != crate::i18n::choice() {
            self.look.language = crate::i18n::choice();
            let _ = self.look.save();
        }
        if self.language != self.look.language {
            self.language = self.look.language;
            changed = true;
        }
        changed |= self.follow_theme(cx);
        if changed {
            cx.notify();
        }
        Some(self.scanning || !self.busy.is_empty() || self.toast.is_some())
    }

    fn set_targets(&mut self, targets: Vec<PathBuf>) {
        self.targets = targets;
        self.result = None;
        self.busy.clear();
        self.notes.clear();
        self.rescan();
    }

    fn rescan(&mut self) {
        if self.targets.is_empty() {
            return;
        }
        self.scan_id += 1;
        self.scanning = true;
        let (id, targets, tx) = (self.scan_id, self.targets.clone(), self.tx.clone());
        std::thread::spawn(move || {
            let scan = locks::scan(&targets);
            let rows = scan.lockers.iter().map(Row::of).collect();
            let _ = tx.send(Event::Scanned(id, scan, rows));
        });
    }

    fn work(
        &mut self,
        row: &Row,
        busy: Busy,
        job: impl FnOnce(u32, u64) -> Outcome + Send + 'static,
    ) {
        let (pid, start, name) = (row.l.pid, row.l.start_time, row.title());
        self.busy.insert(pid, busy);
        self.notes.remove(&pid);
        let tx = self.tx.clone();
        std::thread::spawn(move || {
            let outcome = job(pid, start);
            let _ = tx.send(Event::Done { pid, name, outcome });
        });
    }

    fn close(&mut self, row: &Row) {
        self.work(row, Busy::Closing, |pid, _| {
            if procs::post_close(pid) == 0 {
                Outcome::NoWindow
            } else if procs::wait_exit(pid, 8000) {
                Outcome::Closed
            } else {
                Outcome::Timeout
            }
        });
    }

    fn kill(&mut self, row: &Row) {
        self.work(row, Busy::Killing, |pid, start| {
            match procs::terminate(pid, start) {
                Ok(()) => Outcome::Killed,
                Err(e) => Outcome::Failed(e),
            }
        });
    }

    fn restart_explorer(&mut self, row: &Row) {
        self.work(
            row,
            Busy::Killing,
            |pid, start| match procs::restart_explorer(pid, start) {
                Ok(()) => Outcome::ExplorerRestarted,
                Err(e) => Outcome::Failed(e),
            },
        );
    }

    /// "Take ownership" of folders right in the new context menu of Windows 11 on or off (for this user, at once).
    fn set_runas(&mut self, on: bool) {
        match crate::shell_menu::set_runas(on) {
            Ok(()) => {
                crate::log::write(if on {
                    "Take ownership in the new menu turned on"
                } else {
                    "Take ownership in the new menu turned off"
                });
                if on {
                    self.toast(
                        tr(
                            "“Take ownership” is now right in the menu of folders.",
                            "„Převzít vlastnictví“ je teď přímo v nabídce složek.",
                        ),
                        Tone::Success,
                    );
                }
            }
            Err(e) => {
                crate::log::write(&format!("Take ownership in the new menu: {e}"));
                self.toast(e, Tone::Critical);
            }
        }
        // what Windows has now (another program may use the place meanwhile)
        self.runas_on = crate::shell_menu::runas_is_on();
    }

    fn toast(&mut self, text: impl Into<String>, tone: Tone) {
        self.toast = Some(Toast {
            text: text.into(),
            tone,
            until: Instant::now() + Duration::from_secs(6),
        });
    }

    /// The results of the threads; true when something changed.
    fn poll(&mut self) -> bool {
        let mut changed = false;
        while let Ok(ev) = self.rx.try_recv() {
            changed = true;
            match ev {
                Event::Scanned(id, scan, rows) => {
                    if id == self.scan_id {
                        self.scanning = false;
                        self.notes
                            .retain(|pid, _| rows.iter().any(|r| r.l.pid == *pid));
                        self.result = Some((scan, rows));
                    }
                }
                Event::Done { pid, name, outcome } => {
                    self.busy.remove(&pid);
                    let what = match &outcome {
                        Outcome::Closed => "closed".to_string(),
                        Outcome::Killed => "ended (force quit)".into(),
                        Outcome::ExplorerRestarted => "restarted".into(),
                        Outcome::NoWindow => "not closed: no window".into(),
                        Outcome::Timeout => "not closed yet after 8 s".into(),
                        Outcome::Failed(e) => format!("failed: {e}"),
                    };
                    crate::log::write(&format!("Window: {name} (PID {pid}) {what}"));
                    match outcome {
                        Outcome::Closed => {
                            self.toast(
                                tr("{name} closed.", "Program {name} se zavřel.")
                                    .replace("{name}", &name),
                                Tone::Success,
                            );
                            self.rescan();
                        }
                        Outcome::Killed => {
                            self.toast(
                                tr("{name} was ended.", "Program {name} byl ukončen.")
                                    .replace("{name}", &name),
                                Tone::Success,
                            );
                            self.rescan();
                        }
                        Outcome::ExplorerRestarted => {
                            self.toast(
                                tr(
                                    "File Explorer was restarted.",
                                    "Průzkumník souborů se restartoval.",
                                ),
                                Tone::Success,
                            );
                            self.rescan();
                        }
                        Outcome::NoWindow => {
                            let text = tr(
                                "The program has no window that could be closed. Use Force quit.",
                                "Program nemá okno, které by šlo zavřít. Použij Vynutit ukončení.",
                            );
                            self.notes.insert(pid, text.into());
                        }
                        Outcome::Timeout => {
                            let text = tr(
                                "The program has not closed yet – it may be asking to save. Look at its window, or use Force quit.",
                                "Program se zatím nezavřel – možná se ptá na uložení. Podívej se do jeho okna, nebo použij Vynutit ukončení.",
                            );
                            self.notes.insert(pid, text.into());
                        }
                        Outcome::Failed(e) => self.toast(e, Tone::Critical),
                    }
                }
            }
        }
        if self
            .toast
            .as_ref()
            .is_some_and(|t| Instant::now() > t.until)
        {
            self.toast = None;
            changed = true;
        }
        changed
    }

    /// Light / dark or the accent color changed (in Windows or in the settings): the new colors at once.
    fn follow_theme(&mut self, cx: &mut Context<Self>) -> bool {
        if self.theme_checked.elapsed() < Duration::from_secs(2) {
            return false;
        }
        self.theme_checked = Instant::now();
        let source = theme::read_source(self.look.theme);
        if source == self.source {
            return false;
        }
        self.source = source;
        self.p = theme::palette(&source);
        theme::style_window(self.hwnd, &self.p);
        apply_component_theme(&self.p, cx);
        true
    }

    /// The icon of a program as an image of 32 points (in the pixels of the monitor).
    fn icon(&mut self, exe: Option<&str>, scale: f32) -> Option<Arc<RenderImage>> {
        let exe = exe?;
        let px = (32.0 * scale).round() as i32;
        let key = format!("{exe}|{px}");
        self.icons
            .entry(key)
            .or_insert_with(|| {
                procs::exe_icon(exe, px).and_then(|(mut rgba, w, h)| {
                    // GPUI keeps images as BGRA
                    for p in rgba.as_chunks_mut::<4>().0 {
                        p.swap(0, 2);
                    }
                    let buf = image::RgbaImage::from_raw(w as u32, h as u32, rgba)?;
                    Some(Arc::new(RenderImage::new(smallvec::smallvec![
                        image::Frame::new(buf)
                    ])))
                })
            })
            .clone()
    }

    fn pick(&self, window: &Window, folder: bool) -> Option<Vec<PathBuf>> {
        let d = rfd::FileDialog::new().set_parent(window);
        if folder {
            d.set_title(tr("Choose a folder", "Vyber složku"))
                .pick_folder()
                .map(|f| vec![f])
        } else {
            d.set_title(tr("Choose a file", "Vyber soubor"))
                .pick_files()
        }
    }

    /// A click that does `a`.
    fn on(cx: &Context<Self>, a: Action) -> impl Fn(&ClickEvent, &mut Window, &mut App) + 'static {
        cx.listener(move |this: &mut Self, _: &ClickEvent, window, cx| {
            this.act(vec![a.clone()], window, cx)
        })
    }

    // ------------------------------------------------------------------ the window

    fn header(&self, cx: &Context<Self>) -> Div {
        let p = self.p;
        let title = if self.about {
            tr("Settings", "Nastavení")
        } else {
            "HeMiUnlocker"
        };
        row(40.0)
            .gap(px(4.0))
            .when(self.about, |d| {
                d.child(
                    Btn::new("back", "")
                        .icon(glyph::BACK)
                        .subtle()
                        .render(&p, Self::on(cx, Action::About(false))),
                )
            })
            .child(ui::title(title, p.text).flex_1())
            .when(!self.about, |d| {
                d.child(
                    Btn::new("settings", "")
                        .icon(glyph::SETTINGS)
                        .subtle()
                        .tip(tr("Settings", "Nastavení"))
                        .render(&p, Self::on(cx, Action::About(true))),
                )
            })
    }

    /// The page of the settings, as in HeMiDock: the look, File Explorer, diagnostics, About and the links.
    fn about_page(&self, cx: &Context<Self>) -> Div {
        let p = self.p;
        let on_off = (tr("On", "Zapnuto"), tr("Off", "Vypnuto"));
        let mut page = div().w_full().flex().flex_col().gap(px(4.0));
        // the same at the top of every HeMi app: theme and language
        page = page.child(section(&p, tr("Appearance", "Vzhled")));
        let looks: [(u8, &str, usize, [&str; 3]); 2] = [
            (
                0,
                tr("Theme", "Motiv"),
                self.look.theme as usize,
                [
                    tr("Automatic", "Automaticky"),
                    tr("Light", "Světlý"),
                    tr("Dark", "Tmavý"),
                ],
            ),
            (
                1,
                tr("Language", "Jazyk"),
                self.look.language as usize,
                [tr("Automatic", "Automaticky"), "English", "Čeština"],
            ),
        ];
        for (which, label, current, items) in looks {
            let open = self.dropdown == Some(which);
            let look = self.look;
            let choose = cx.listener(move |this: &mut Self, i: &usize, window, cx| {
                let mut l = look;
                if which == 0 {
                    l.theme = *i as u8;
                } else {
                    l.language = *i as u8;
                }
                this.act(vec![Action::Dropdown(None), Action::SetLook(l)], window, cx);
            });
            let close = cx.listener(|this: &mut Self, _: &MouseDownEvent, _, cx| {
                this.dropdown = None;
                cx.notify();
            });
            page = page.child(
                card(&p).child(
                    row(44.0)
                        .child(ui::line(label.to_string(), 14.0, p.text).flex_1())
                        .child(ui::dropdown(
                            if which == 0 { "theme" } else { "language" },
                            &p,
                            current,
                            &items,
                            220.0,
                            open,
                            Self::on(cx, Action::Dropdown(if open { None } else { Some(which) })),
                            close,
                            move |i, window, cx| choose(&i, window, cx),
                        )),
                ),
            );
        }
        page = page.child(div().h(px(10.0)));
        page = page.child(section(&p, tr("File Explorer", "Průzkumník souborů")));
        page = page.child(ui::toggle_row(
            "menu",
            &p,
            tr("Context menu", "Kontextová nabídka"),
            None,
            self.menu_on,
            on_off,
            Self::on(cx, Action::ToggleMenu),
        ));
        // Windows 11 only: its new menu shows the submenu under "Show more options" – "Take ownership" of folders can be
        // right in it (the verb "runas", tried 2026-11-26)
        if self.win11 {
            page = page.child(ui::toggle_row(
                "runas",
                &p,
                tr("Take ownership in the new menu", "Převzít vlastnictví v novém menu"),
                Some(tr(
                    "“Take ownership” right in the context menu of folders in Windows 11, not under “Show more options”. It uses the place of Windows' own “runas” verb – a way Microsoft does not document, so it may stop working with an update of Windows. Only for your account.",
                    "„Převzít vlastnictví“ přímo v kontextové nabídce složek ve Windows 11, ne až pod „Zobrazit další možnosti“. Využívá místo vestavěného příkazu „runas“ – Microsoft tento způsob nedokumentuje, takže s aktualizací Windows může přestat fungovat. Jen pro tvůj účet.",
                )),
                self.runas_on,
                on_off,
                Self::on(cx, Action::ToggleRunas),
            ));
            // the whole submenu right away – the full menu of Windows 10
            page = page.child(ui::toggle_row(
                "classic",
                &p,
                tr("Full menu (as in Windows 10)", "Celá nabídka (jako ve Windows 10)"),
                Some(tr(
                    "All items at once, without “Show more options” – also those of other apps. For your account; applies after the next sign-in.",
                    "Všechny položky hned, bez „Zobrazit další možnosti“ – i ty z jiných aplikací. Pro tvůj účet; projeví se po dalším přihlášení.",
                )),
                self.classic_on,
                on_off,
                Self::on(cx, Action::ToggleClassic),
            ));
        }
        page = page.child(div().h(px(10.0)));
        page = page.child(section(&p, tr("Diagnostics", "Diagnostika")));
        let mut logging = self.look;
        logging.logging = !logging.logging;
        page = page.child(ui::toggle_row(
            "logging",
            &p,
            tr("Logging", "Protokolování"),
            Some(tr(
                "Writes what HeMiUnlocker does (unlocking, ended programs, taking ownership, errors) to one log a day in the Logs folder of the settings (the last week). Never the contents of files.",
                "Zapisuje, co HeMiUnlocker dělá (odemykání, ukončené programy, převzetí vlastnictví, chyby), do jednoho protokolu za den ve složce Logs v nastavení (poslední týden). Nikdy obsah souborů.",
            )),
            self.look.logging,
            on_off,
            Self::on(cx, Action::SetLook(logging)),
        ));
        page = page.child(div().h(px(10.0)));
        page = page.child(section(&p, tr("About", "O aplikaci")));
        let value = |label: &str, value: &str| {
            card(&p).child(
                row(44.0)
                    .child(ui::line(label.to_string(), 14.0, p.text).flex_1())
                    .child(text(value.to_string(), 14.0, p.text2)),
            )
        };
        page = page.child(value(tr("Author", "Autor"), "Richard Hemala"));
        page = page.child(value(tr("Version", "Verze"), env!("CARGO_PKG_VERSION")));
        // the links side by side in one card (they wrap when the window is narrow)
        let mut links: Vec<(&str, &str, Action)> = vec![
            (
                "GitHub",
                PROJECT,
                Action::Open(format!("https://{PROJECT}")),
            ),
            (
                tr("What's new", "Co je nového"),
                RELEASES,
                Action::Open(format!("https://{RELEASES}")),
            ),
            (
                tr("Report a problem", "Nahlásit problém"),
                CONTACT,
                Action::Open(format!("https://{CONTACT}")),
            ),
            (tr("Licenses", "Licence"), "", Action::OpenLicences),
            (
                tr("Open log", "Otevřít protokol"),
                r"Logs\log-<day>.txt",
                Action::OpenLog,
            ),
            (
                tr("Open app folder", "Otevřít složku aplikace"),
                "",
                Action::OpenSettingsFolder,
            ),
        ];
        // HeMi Launcher on this PC: the updates are its job
        if crate::launcher::exe().is_some() {
            links.insert(
                2,
                (
                    "HeMi Launcher",
                    tr("Updates", "Aktualizace"),
                    Action::Launcher,
                ),
            );
        }
        page = page.child(div().h(px(10.0)));
        page = page.child(section(&p, tr("Links", "Odkazy")));
        let items = links
            .into_iter()
            .map(|(label, tip, act)| {
                let click: ui::OnClick = Box::new(Self::on(cx, act));
                (
                    SharedString::from(label.to_string()),
                    SharedString::from(tip.to_string()),
                    click,
                )
            })
            .collect();
        page = page.child(card(&p).py(px(12.0)).child(ui::button_row(&p, items)));
        if self.licences {
            // the table of the notices keeps its columns: scrolled sideways in a narrow window
            page = page.child(div().h(px(6.0))).child(
                card(&p).child(
                    div()
                        .id("licences")
                        .max_h(px(320.0))
                        .overflow_scroll()
                        .font_family("Consolas")
                        .text_size(px(11.0))
                        .text_color(p.text2)
                        .whitespace_nowrap()
                        .child(include_str!("../assets/ThirdPartyNotices.txt")),
                ),
            );
        }
        page
    }

    fn target_card(&self, cx: &Context<Self>) -> Div {
        let p = self.p;
        let g = match self.targets.as_slice() {
            [] => glyph::OPEN_FILE,
            [one] if one.is_dir() => glyph::FOLDER,
            _ => glyph::DOCUMENT,
        };
        let (title, detail) = match self.targets.as_slice() {
            [] => (
                tr("Choose a file or folder", "Vyber soubor nebo složku").to_string(),
                tr(
                    "Or drag it here from File Explorer.",
                    "Nebo ho sem přetáhni z Průzkumníka souborů.",
                )
                .to_string(),
            ),
            [one] => (
                one.file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| one.display().to_string()),
                one.parent()
                    .map(|d| d.display().to_string())
                    .unwrap_or_default(),
            ),
            many => (
                count(
                    many.len(),
                    ["{n} item", "{n} items"],
                    ["{n} položka", "{n} položky", "{n} položek"],
                ),
                many.iter()
                    .filter_map(|t| t.file_name())
                    .map(|n| n.to_string_lossy())
                    .collect::<Vec<_>>()
                    .join(", "),
            ),
        };
        let folder = tr("Folder…", "Složka…");
        let mut buttons = div()
            .flex_none()
            .flex()
            .flex_row()
            .items_center()
            .gap(px(8.0));
        if !self.targets.is_empty() {
            if let [one] = self.targets.as_slice() {
                buttons = buttons.child(
                    Btn::new("show-target", "")
                        .icon(glyph::OPEN_FOLDER)
                        .subtle()
                        .tip(tr(
                            "Show in File Explorer",
                            "Zobrazit v Průzkumníkovi souborů",
                        ))
                        .render(
                            &p,
                            Self::on(cx, Action::ShowInExplorer(one.display().to_string())),
                        ),
                );
            }
            // the last take ownership can be put back (the owners and permissions were written down)
            if crate::ownership::last_undo().is_some() {
                buttons = buttons.child(
                    Btn::new("undo-owner", "")
                        .icon(glyph::UNDO)
                        .subtle()
                        .tip(tr(
                            "Undo the last take ownership: the owners and permissions as they were (asks for administrator rights).",
                            "Vrátit poslední převzetí vlastnictví: vlastníci a oprávnění jako předtím (zeptá se na oprávnění správce).",
                        ))
                        .render(&p, Self::on(cx, Action::UndoOwnership)),
                );
            }
            buttons = buttons
                .child(
                    Btn::new("owner", "")
                        .icon(glyph::SHIELD)
                        .subtle()
                        .tip(tr(
                            "Take ownership: you become the owner and the administrators get full control (asks for administrator rights).",
                            "Převzít vlastnictví: staneš se vlastníkem a správci dostanou plný přístup (zeptá se na oprávnění správce).",
                        ))
                        .render(&p, Self::on(cx, Action::TakeOwnership)),
                )
                .child(
                    Btn::new("other-file", tr("Other file…", "Jiný soubor…"))
                        .icon(glyph::OPEN_FILE)
                        .render(&p, Self::on(cx, Action::PickFiles)),
                );
        } else {
            buttons = buttons.child(
                Btn::new("choose-file", tr("Choose file", "Vybrat soubor"))
                    .icon(glyph::OPEN_FILE)
                    .accent()
                    .render(&p, Self::on(cx, Action::PickFiles)),
            );
        }
        buttons = buttons.child(
            Btn::new("folder", folder)
                .icon(glyph::FOLDER)
                .render(&p, Self::on(cx, Action::PickFolder)),
        );
        div()
            .flex()
            .flex_col()
            .child(section(
                &p,
                if self.targets.iter().any(|t| t.is_dir()) {
                    tr("Folder", "Složka")
                } else {
                    tr("File", "Soubor")
                },
            ))
            .child(
                card(&p).child(
                    row(44.0)
                        .child(ui::glyph_box(g, 22.0, p.accent_text))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .flex()
                                .flex_col()
                                .gap(px(1.0))
                                .child(ui::line(title, 14.0, p.text))
                                .child(ui::line(detail, 12.0, p.text2)),
                        )
                        .child(buttons),
                ),
            )
    }

    fn results(&mut self, window: &Window, cx: &Context<Self>) -> Div {
        let p = self.p;
        let rows: Vec<Row> = self
            .result
            .as_ref()
            .map(|r| r.1.clone())
            .unwrap_or_default();
        let closable: Vec<Row> = rows
            .iter()
            .filter(|r| !r.protected && r.l.kind != AppKind::Explorer)
            .cloned()
            .collect();
        let mut out = div().flex_1().min_h_0().flex().flex_col().pt(px(22.0));
        out = out.child(
            row(32.0)
                .child(ui::semibold(tr("Status:", "Stav:"), 14.0, p.text))
                .when(self.scanning && self.result.is_some(), |d| {
                    d.child(ui::spinner(&p, 14.0))
                })
                .child(div().flex_1())
                .child(
                    Btn::new("refresh", tr("Refresh", "Obnovit"))
                        .icon(glyph::REFRESH)
                        .subtle()
                        .enabled(!self.scanning)
                        .render(&p, Self::on(cx, Action::Rescan)),
                )
                .when(closable.len() > 1, |d| {
                    d.child(
                        Btn::new("close-all", tr("Close all", "Zavřít vše"))
                            .icon(glyph::CLOSE)
                            .render(&p, Self::on(cx, Action::AskCloseAll(closable.clone()))),
                    )
                }),
        );
        out = out.child(div().h(px(4.0)));
        let Some((scan, _)) = &self.result else {
            return out.child(
                card(&p).child(
                    row(44.0)
                        .child(
                            div()
                                .w(px(32.0))
                                .flex()
                                .justify_center()
                                .child(ui::spinner(&p, 20.0)),
                        )
                        .child(text(
                            tr("Looking for programs…", "Hledám programy…"),
                            14.0,
                            p.text2,
                        )),
                ),
            );
        };
        let (truncated, locked_unknown, error) =
            (scan.truncated, scan.locked_unknown, scan.error.clone());
        if let Some(e) = error {
            return out.child(ui::info_bar(&p, Tone::Critical, &e));
        }
        if rows.is_empty() {
            let content = if locked_unknown {
                let hint = if self.admin {
                    tr(
                        "Probably the system, a service or a driver that Windows does not reveal.",
                        "Drží ho nejspíš systém, služba nebo ovladač, které Windows neprozradí.",
                    )
                } else {
                    tr(
                        "A program running as administrator may hold it. Try running HeMiUnlocker as administrator.",
                        "Může ho držet program spuštěný jako správce. Zkus HeMiUnlocker spustit jako správce.",
                    )
                };
                row(52.0)
                    .child(ui::glyph_box(glyph::WARNING, 22.0, p.caution))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap(px(1.0))
                            .child(ui::line(
                                tr(
                                    "The file is open, but it is not clear what holds it",
                                    "Soubor je otevřený, ale nepodařilo se zjistit čím",
                                ),
                                14.0,
                                p.text,
                            ))
                            .child(text(hint, 12.0, p.text2)),
                    )
            } else {
                let message = if self.targets.iter().any(|t| t.is_dir()) {
                    tr(
                        "No process has the folder open",
                        "Složku nemá otevřenou žádný proces",
                    )
                } else {
                    tr(
                        "No process has the file open",
                        "Soubor nemá otevřený žádný proces",
                    )
                };
                row(52.0)
                    .child(ui::glyph_box(glyph::COMPLETED, 22.0, p.success))
                    .child(text(message, 14.0, p.text))
            };
            out = out.child(card(&p).child(content));
        } else {
            let scale = window.scale_factor();
            let cards: Vec<Div> = rows.iter().map(|r| self.row(r, scale, cx)).collect();
            out = out.child(
                div()
                    .id("rows")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scrollbar()
                    .child(div().flex().flex_col().gap(px(4.0)).children(cards)),
            );
        }
        if truncated {
            out = out.child(
                text(
                    tr(
                        "The folder has more than {n} files – only the first {n} were checked.",
                        "Složka má víc než {n} souborů – zkontrolováno jen prvních {n}.",
                    )
                    .replace("{n}", &locks::MAX_FILES.to_string()),
                    12.0,
                    p.text2,
                )
                .pt(px(6.0)),
            );
        }
        out
    }

    fn row(&mut self, r: &Row, scale: f32, cx: &Context<Self>) -> Div {
        let p = self.p;
        let icon = self.icon(r.exe.as_deref(), scale);
        let busy = self.busy.get(&r.l.pid).copied();
        let note = self.notes.get(&r.l.pid).cloned();
        let pid = r.l.pid;
        let icon_el = match icon {
            Some(img_src) => div()
                .size(px(32.0))
                .flex_none()
                .child(img(img_src).size(px(32.0))),
            None => {
                let g = match r.l.kind {
                    AppKind::Service => glyph::GEAR,
                    AppKind::Console => glyph::CONSOLE,
                    AppKind::Explorer => glyph::FOLDER,
                    AppKind::Critical => glyph::SHIELD,
                    _ => glyph::APP,
                };
                ui::glyph_box(g, 24.0, p.text2)
            }
        };
        let mut detail = vec![r.l.kind.label().to_string()];
        if let Some(n) = r.exe_name() {
            detail.push(n.to_string());
        }
        detail.push(format!("PID {pid}"));
        if !r.l.service.is_empty() {
            detail.push(format!("{} {}", tr("service", "služba"), r.l.service));
        }
        match r.elevation {
            Elevation::Elevated => detail.push(tr("as administrator", "jako správce").into()),
            Elevation::Unknown if !self.admin => {
                detail.push(tr("higher rights", "vyšší práva").into())
            }
            _ => {}
        }
        let mut buttons = div()
            .flex_none()
            .flex()
            .flex_row()
            .items_center()
            .gap(px(8.0));
        if let Some(exe) = &r.exe {
            buttons = buttons.child(
                Btn::new(SharedString::from(format!("show-{pid}")), "")
                    .icon(glyph::OPEN_FOLDER)
                    .subtle()
                    .tip(tr(
                        "Show the program in File Explorer",
                        "Zobrazit program v Průzkumníkovi souborů",
                    ))
                    .render(&p, Self::on(cx, Action::ShowInExplorer(exe.clone()))),
            );
        }
        if let Some(b) = busy {
            let label = if b == Busy::Closing {
                tr("Closing…", "Zavírám…")
            } else {
                tr("Ending…", "Ukončuji…")
            };
            buttons = buttons
                .child(ui::spinner(&p, 16.0))
                .child(text(label, 14.0, p.text2));
        } else if r.protected {
            buttons = buttons
                .child(ui::glyph_el(glyph::SHIELD, 14.0, p.text3))
                .child(text(
                    tr("Protected system process", "Chráněný systémový proces"),
                    12.0,
                    p.text3,
                ));
        } else if r.l.kind == AppKind::Explorer {
            buttons = buttons.child(
                Btn::new(
                    SharedString::from(format!("restart-{pid}")),
                    tr("Restart", "Restartovat"),
                )
                .icon(glyph::RESTART)
                .tip(tr(
                    "Ends File Explorer and starts it again right away.",
                    "Ukončí Průzkumníka souborů a hned ho spustí znovu.",
                ))
                .render(&p, Self::on(cx, Action::AskExplorer(r.clone()))),
            );
        } else {
            buttons = buttons
                .child(
                    Btn::new(
                        SharedString::from(format!("force-{pid}")),
                        tr("Force quit", "Vynutit ukončení"),
                    )
                    .icon(glyph::LIGHTNING)
                    .tint(p.critical)
                    .tip(tr(
                        "Ends the program at once. Unsaved work is lost.",
                        "Ukončí program okamžitě. Neuložená práce se ztratí.",
                    ))
                    .render(&p, Self::on(cx, Action::AskForce(r.clone()))),
                )
                .child(
                    Btn::new(
                        SharedString::from(format!("close-{pid}")),
                        tr("Close", "Zavřít"),
                    )
                    .icon(glyph::CLOSE)
                    .accent()
                    .tip(tr(
                        "Asks the program to close – it may still ask to save.",
                        "Požádá program o zavření – může se ještě zeptat na uložení.",
                    ))
                    .render(&p, Self::on(cx, Action::Close(r.clone()))),
                );
        }
        let warning = |message: String, tip: Option<&'static str>| {
            div()
                .id(SharedString::from(format!("warn-{pid}-{}", message.len())))
                .pt(px(6.0))
                .pl(px(40.0))
                .flex()
                .flex_row()
                .gap(px(6.0))
                .child(ui::glyph_el(glyph::WARNING, 12.0, p.caution).pt(px(2.0)))
                .child(text(message, 12.0, p.text2).flex_1().min_w_0())
                .when_some(tip, |d, t| {
                    d.tooltip(move |window, cx| Tooltip::new(t).build(window, cx))
                })
        };
        card(&p)
            .child(
                row(44.0)
                    .child(icon_el)
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap(px(1.0))
                            .child(ui::line(r.title(), 14.0, p.text))
                            .child(ui::line(detail.join("  ·  "), 12.0, p.text2)),
                    )
                    .child(buttons),
            )
            .children(r.hints.iter().map(|h| {
                warning(
                    format!("{} {h}", tr("Worth a look:", "Stojí za pozornost:")),
                    Some(tr(
                        "A hint, not an antivirus: good programs can do this too.",
                        "Jen nápověda, ne antivirus: dělají to i dobré programy.",
                    )),
                )
            }))
            .when_some(note, |d, n| d.child(warning(n, None)))
    }

    fn empty_hint(&self) -> Div {
        let p = self.p;
        div()
            .flex_1()
            .flex()
            .flex_col()
            .items_center()
            .justify_center()
            .pb(px(40.0))
            .gap(px(2.0))
            .child(ui::glyph_el(glyph::UNLOCK, 44.0, p.text3).pb(px(10.0)))
            .child(ui::semibold(
                tr(
                    "Which program is holding my file?",
                    "Který program drží můj soubor?",
                ),
                16.0,
                p.text,
            ))
            .child(text(
                tr(
                    "Choose a file or folder and HeMiUnlocker shows what has it open.",
                    "Vyber soubor nebo složku a HeMiUnlocker ukáže, co je má otevřené.",
                ),
                13.0,
                p.text2,
            ))
    }

    fn footer(&self, cx: &Context<Self>) -> Div {
        let p = self.p;
        row(32.0)
            .px(px(28.0))
            .pt(px(8.0))
            .pb(px(16.0))
            .justify_end()
            .when(!self.admin, |d| {
                d.child(
                    Btn::new("admin", tr("Run as administrator", "Spustit jako správce"))
                        .icon(glyph::SHIELD)
                        .tip(tr(
                            "Without administrator rights, programs running as administrator cannot be ended.",
                            "Bez práv správce nepůjde ukončit programy spuštěné jako správce.",
                        ))
                        .render(&p, Self::on(cx, Action::RelaunchAsAdmin)),
                )
            })
    }

    /// While files are dragged over the window: a frame in the accent color and "Drop it here".
    fn drop_overlay(&self) -> Div {
        let p = self.p;
        div()
            .absolute()
            .inset(px(14.0))
            .invisible()
            .drag_over::<ExternalPaths>(|s, _, _, _| s.visible())
            .rounded(px(ui::CARD_RADIUS))
            .bg(p.bg.alpha(0xF0))
            .border_2()
            .border_color(p.accent)
            .flex()
            .flex_col()
            .items_center()
            .justify_center()
            .gap(px(14.0))
            .child(ui::glyph_el(glyph::OPEN_FILE, 36.0, p.accent_text))
            .child(ui::semibold(
                tr("Drop it here", "Pusť ho sem"),
                20.0,
                p.text,
            ))
    }

    fn dialog(&self, cx: &Context<Self>) -> Option<Stateful<Div>> {
        let c = self.confirm.as_ref()?;
        let p = self.p;
        let (title, message, primary) = match c {
            Confirm::Force(r) => (
                tr("Force the program to end?", "Vynutit ukončení?"),
                tr(
                    "{name} will end at once, with no chance to save. Unsaved work is lost.",
                    "{name} se ukončí okamžitě, bez možnosti uložit. Neuložená práce se ztratí.",
                )
                .replace("{name}", &r.title()),
                tr("Force quit", "Vynutit ukončení"),
            ),
            Confirm::Runas => (
                tr("“Take ownership” right in the menu?", "„Převzít vlastnictví“ přímo v nabídce?"),
                tr(
                    "In Windows 11 the HeMiUnlocker items are under “Show more options”. “Take ownership” of folders can be right in the new menu – through the place of Windows' own “runas” verb, a way Microsoft does not document (it may stop working with an update of Windows). Only for your account; “Take ownership in the new menu” in the settings turns it off again.",
                    "Ve Windows 11 jsou položky HeMiUnlockeru až pod „Zobrazit další možnosti“. „Převzít vlastnictví“ u složek může být přímo v novém menu – přes místo vestavěného příkazu „runas“, což Microsoft nedokumentuje (s aktualizací Windows to může přestat fungovat). Jen pro tvůj účet; v nastavení to vypneš přepínačem „Převzít vlastnictví v novém menu“.",
                )
                .to_string(),
                tr("Turn on", "Zapnout"),
            ),
            Confirm::Explorer(_) => (
                tr("Restart File Explorer?", "Restartovat Průzkumníka souborů?"),
                tr(
                    "Folder windows close and the taskbar disappears for a moment. File Explorer starts again right away.",
                    "Okna složek se zavřou a hlavní panel na chvíli zmizí. Průzkumník souborů se hned spustí znovu.",
                )
                .to_string(),
                tr("Restart", "Restartovat"),
            ),
            Confirm::CloseAll(rows) => (
                tr("Close all programs?", "Zavřít všechny programy?"),
                tr(
                    "HeMiUnlocker will ask {n} to close. Each may still ask to save.",
                    "HeMiUnlocker požádá o zavření {n}. Každý se ještě může zeptat na uložení.",
                )
                .replace(
                    "{n}",
                    &count(rows.len(), ["{n} program", "{n} programs"], ["{n} program", "{n} programy", "{n} programů"]),
                ),
                tr("Close all", "Zavřít vše"),
            ),
        };
        Some(
            div()
                .id("smoke")
                .absolute()
                .inset_0()
                .bg(p.smoke)
                .occlude()
                .flex()
                .items_center()
                .justify_center()
                .child(
                    div()
                        .id("dialog")
                        .w(px(440.0))
                        .max_w(relative(0.9))
                        .bg(p.dialog)
                        .border_1()
                        .border_color(p.card_stroke)
                        .rounded(px(ui::CONTROL_RADIUS))
                        .shadow_xl()
                        .flex()
                        .flex_col()
                        .child(
                            div()
                                .px(px(24.0))
                                .pt(px(22.0))
                                .pb(px(24.0))
                                .flex()
                                .flex_col()
                                .gap(px(12.0))
                                .child(ui::semibold(title, 20.0, p.text))
                                .child(text(message, 14.0, p.text)),
                        )
                        .child(
                            div()
                                .bg(p.dialog_foot)
                                .rounded_b(px(ui::CONTROL_RADIUS))
                                .p(px(24.0))
                                .flex()
                                .flex_row()
                                .gap(px(8.0))
                                .child(
                                    Btn::new("yes", primary)
                                        .accent()
                                        .render(&p, Self::on(cx, Action::Answer(true)))
                                        .flex_1(),
                                )
                                .child(
                                    Btn::new("no", tr("Cancel", "Zrušit"))
                                        .render(&p, Self::on(cx, Action::Answer(false)))
                                        .flex_1(),
                                ),
                        ),
                ),
        )
    }

    fn act(&mut self, acts: Vec<Action>, window: &mut Window, cx: &mut Context<Self>) {
        for a in acts {
            match a {
                Action::SetLook(l) => {
                    // the line about switching it off written while it is still on
                    if self.look.logging && !l.logging {
                        crate::log::switched(false);
                    }
                    // applied anyway; only keeping it for the next start failed
                    if let Err(e) = l.save() {
                        self.toast(
                            format!(
                                "{}: {e}",
                                tr(
                                    "The appearance could not be saved",
                                    "Vzhled se nepodařilo uložit"
                                )
                            ),
                            Tone::Caution,
                        );
                    }
                    crate::i18n::set(l.language);
                    crate::i18n::write_shared(l.language);
                    if l.logging && !self.look.logging {
                        crate::log::switched(true);
                    }
                    self.look = l;
                    // the new colors at once, not after the next look at the theme
                    self.theme_checked = Instant::now()
                        .checked_sub(Duration::from_secs(5))
                        .unwrap_or_else(Instant::now);
                    self.follow_theme(cx);
                }
                Action::PickFiles | Action::PickFolder => {
                    if let Some(t) = self.pick(window, matches!(a, Action::PickFolder))
                        && !t.is_empty()
                    {
                        self.set_targets(t);
                    }
                }
                Action::Rescan => self.rescan(),
                Action::Close(r) => self.close(&r),
                Action::AskForce(r) => self.confirm = Some(Confirm::Force(r)),
                Action::AskExplorer(r) => self.confirm = Some(Confirm::Explorer(r)),
                Action::AskCloseAll(rows) => self.confirm = Some(Confirm::CloseAll(rows)),
                Action::Answer(yes) => match self.confirm.take() {
                    Some(Confirm::Force(r)) if yes => self.kill(&r),
                    Some(Confirm::Explorer(r)) if yes => self.restart_explorer(&r),
                    Some(Confirm::Runas) if yes => self.set_runas(true),
                    Some(Confirm::CloseAll(rows)) if yes => {
                        for r in rows {
                            self.close(&r);
                        }
                    }
                    _ => {}
                },
                Action::ShowInExplorer(path) => procs::show_in_explorer(&path),
                Action::RelaunchAsAdmin => {
                    if procs::relaunch_elevated(None, &self.targets) {
                        window.remove_window();
                    } else {
                        self.toast(
                            tr(
                                "Running as administrator was cancelled.",
                                "Spuštění jako správce bylo zrušeno.",
                            ),
                            Tone::Caution,
                        );
                    }
                }
                Action::DismissToast => self.toast = None,
                Action::About(on) => {
                    self.about = on;
                    self.dropdown = None;
                }
                Action::Dropdown(which) => self.dropdown = which,
                Action::Open(target) => procs::shell_open(&target),
                Action::TakeOwnership => {
                    if !crate::ownership::start(&self.targets) {
                        crate::log::write(
                            "Take ownership: the start as administrator was cancelled",
                        );
                        self.toast(
                            tr(
                                "Ownership needs administrator rights.",
                                "Převzetí vlastnictví potřebuje oprávnění správce.",
                            ),
                            Tone::Caution,
                        );
                    }
                }
                Action::UndoOwnership => {
                    if !crate::ownership::start_restore() {
                        crate::log::write(
                            "Undo ownership: the start as administrator was cancelled",
                        );
                        self.toast(
                            tr(
                                "Undoing needs administrator rights.",
                                "Vrácení potřebuje oprávnění správce.",
                            ),
                            Tone::Caution,
                        );
                    }
                }
                Action::Launcher => crate::launcher::open(),
                // shown in the window (no file in %TEMP% opened by its app – also as administrator, where that folder
                // and the app of .txt files are the user's to change)
                Action::OpenLicences => self.licences = !self.licences,
                Action::ToggleMenu => match crate::shell_menu::set(!self.menu_on) {
                    Ok(()) => {
                        self.menu_on = !self.menu_on;
                        crate::log::write(if self.menu_on {
                            "Context menu item turned on"
                        } else {
                            "Context menu item turned off"
                        });
                        let message = if self.menu_on {
                            tr(
                                "The item is in the File Explorer menu (in Windows 11 under “Show more options” – or turn on “Full menu” below).",
                                "Položka je v nabídce Průzkumníka souborů (ve Windows 11 pod „Zobrazit další možnosti“ – nebo zapni níže „Celá nabídka“).",
                            )
                        } else {
                            tr(
                                "The item was removed from the File Explorer menu.",
                                "Položka byla z nabídky Průzkumníka souborů odebrána.",
                            )
                        };
                        self.toast(message, Tone::Success);
                        // Windows 11 hides it under "Show more options": "Take ownership" right in the new menu offered
                        // (nothing changes unless the user says yes)
                        self.runas_on = crate::shell_menu::runas_is_on();
                        if self.menu_on && self.win11 && !self.runas_on && self.confirm.is_none() {
                            self.confirm = Some(Confirm::Runas);
                        }
                    }
                    Err(e) => {
                        crate::log::write(&format!("Context menu item: {e}"));
                        self.toast(e, Tone::Critical);
                    }
                },
                Action::ToggleRunas => self.set_runas(!self.runas_on),
                Action::ToggleClassic => match crate::shell_menu::set_classic(!self.classic_on) {
                    Ok(()) => {
                        self.classic_on = crate::shell_menu::classic_is_on();
                        crate::log::write(if self.classic_on {
                            "Full context menu turned on"
                        } else {
                            "Full context menu turned off"
                        });
                        self.toast(
                            tr(
                                "It applies after the next sign-in.",
                                "Projeví se po dalším přihlášení.",
                            ),
                            Tone::Success,
                        );
                    }
                    Err(e) => self.toast(e, Tone::Critical),
                },
                Action::OpenLog => match crate::log::file().filter(|f| f.is_file()) {
                    // as administrator no app of the user is started with the file (the user may change which one
                    // opens .txt): shown in File Explorer instead
                    Some(f) if self.admin => procs::show_in_explorer(&f.display().to_string()),
                    Some(f) => procs::shell_open(&f.display().to_string()),
                    None => self.toast(
                        tr(
                            "There is no log yet. Turn on Logging first.",
                            "Protokol zatím neexistuje. Nejdřív zapni Protokolování.",
                        ),
                        Tone::Caution,
                    ),
                },
                Action::OpenSettingsFolder => match crate::look::dir() {
                    Some(d) => {
                        let _ = std::fs::create_dir_all(&d);
                        procs::open_folder(&d);
                    }
                    None => self.toast(
                        tr(
                            "The settings folder was not found.",
                            "Složka nastavení se nenašla.",
                        ),
                        Tone::Caution,
                    ),
                },
            }
        }
        cx.notify();
    }
}

impl Render for HeMiUnlockerApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = self.p;
        let mut main = div()
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .px(px(28.0))
            .pt(px(14.0))
            .child(self.header(cx))
            .child(div().h(px(18.0)));
        if self.about {
            // more than fits a small window: the settings scroll
            main = main.child(
                div()
                    .id("settings")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scrollbar()
                    .child(self.about_page(cx).pb(px(24.0))),
            );
        } else {
            main = main.child(self.target_card(cx));
            main = if self.targets.is_empty() {
                main.child(self.empty_hint())
            } else {
                main.child(self.results(window, cx))
            };
        }
        let toast = self.toast.as_ref().map(|t| {
            ui::toast(
                &p,
                t.tone,
                &t.text,
                64.0,
                Self::on(cx, Action::DismissToast),
            )
        });
        let dialog = self.dialog(cx);
        div()
            .id("root")
            .track_focus(&self.focus)
            .size_full()
            .relative()
            .flex()
            .flex_col()
            .font_family(fonts().body)
            .text_color(p.text)
            .when(!theme::mica(), |d| d.bg(p.bg))
            .on_key_down(
                cx.listener(|this: &mut Self, e: &KeyDownEvent, window, cx| {
                    if e.keystroke.key == "escape" {
                        if this.confirm.is_some() {
                            this.act(vec![Action::Answer(false)], window, cx);
                        } else if this.dropdown.is_some() {
                            this.act(vec![Action::Dropdown(None)], window, cx);
                        } else if this.about {
                            this.act(vec![Action::About(false)], window, cx);
                        }
                    } else if e.keystroke.key == "f5" && !this.about {
                        this.act(vec![Action::Rescan], window, cx);
                    }
                }),
            )
            // files dropped from File Explorer
            .on_drop(
                cx.listener(|this: &mut Self, paths: &ExternalPaths, window, cx| {
                    let dropped: Vec<PathBuf> = paths.paths().to_vec();
                    if !dropped.is_empty() {
                        this.about = false;
                        this.set_targets(dropped);
                        window.activate_window();
                        cx.notify();
                    }
                }),
            )
            .child(main)
            .when(!self.about, |d| d.child(self.footer(cx)))
            .children(toast)
            .child(self.drop_overlay())
            .children(dialog)
    }
}

/// The window of Windows behind the GPUI window (for the title bar and the owner of the file dialog).
fn window_hwnd(window: &Window) -> isize {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    match HasWindowHandle::window_handle(window).map(|h| h.as_raw()) {
        Ok(RawWindowHandle::Win32(w)) => w.hwnd.get(),
        _ => 0,
    }
}

/// The light or dark theme of the components (tooltips, the spinner, the scroll bars) with the palette.
fn apply_component_theme(p: &Palette, cx: &mut App) {
    use gpui_kit::component::theme::{Theme, ThemeMode};
    Theme::change(
        if p.light {
            ThemeMode::Light
        } else {
            ThemeMode::Dark
        },
        None,
        cx,
    );
}

/// Unused colors of the palette are still part of the look of the other HeMi apps.
#[allow(dead_code)]
fn _palette_colors(p: &Palette) -> [Color32; 2] {
    [p.info_bg, p.control_disabled]
}
