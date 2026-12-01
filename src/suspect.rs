//! Hints about a program that holds the file (idea from WinRust's rtaskmgr, MIT/Apache-2.0): things malware often does –
//! a name of Windows' own processes in another folder, a program file deleted while it runs, a temporary or shared folder,
//! a broken digital signature. Only a hint worth a look, not an antivirus: a match does not make a program bad, and no
//! match does not make it good. A missing signature alone is not shown – many good tools have none.

use crate::i18n::tr;
use windows_sys::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
    WTD_STATEACTION_VERIFY, WTD_UI_NONE, WinVerifyTrust,
};

/// Names of Windows' own processes that malware likes to take.
const SYSTEM_NAMES: &[&str] = &[
    "svchost.exe",
    "lsass.exe",
    "csrss.exe",
    "winlogon.exe",
    "services.exe",
    "smss.exe",
    "wininit.exe",
    "spoolsv.exe",
    "taskhostw.exe",
    "dwm.exe",
    "explorer.exe",
    "conhost.exe",
    "rundll32.exe",
];

/// The digital signature of a program file.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Sig {
    /// Valid, none, or it could not be checked: nothing to say.
    Fine,
    /// There is one, but it is broken or not trusted.
    Invalid,
}

/// What is known about the program.
pub struct Facts<'a> {
    pub exe: &'a str,
    pub exists: bool,
    pub sig: Sig,
    pub windir: &'a str,
}

/// The hints for a program, the most serious first (empty: nothing to say).
pub fn assess(f: &Facts) -> Vec<String> {
    let mut out = Vec::new();
    let e = f.exe.to_lowercase().replace('/', "\\");
    let name = e.rsplit('\\').next().unwrap_or(&e).to_string();
    let windir = format!("{}\\", f.windir.trim_end_matches('\\').to_lowercase());
    let in_windows = e.starts_with(&windir);
    if SYSTEM_NAMES.contains(&name.as_str()) && !in_windows {
        out.push(
            tr(
                "It has the name of a Windows process but does not run from the Windows folder.",
                "Má jméno procesu Windows, ale neběží ze složky Windows.",
            )
            .to_string(),
        );
    }
    if !f.exists {
        out.push(
            tr(
                "Its program file was deleted while it runs.",
                "Jeho soubor programu byl smazán, zatímco běží.",
            )
            .to_string(),
        );
    }
    let place = if e.contains("\\appdata\\local\\temp\\") || e.contains("\\windows\\temp\\") {
        Some(tr("a temporary folder", "dočasné složky"))
    } else if e.contains("\\$recycle.bin\\") {
        Some(tr("the Recycle Bin", "Koše"))
    } else if e.contains("\\users\\public\\") {
        Some(tr("the shared Public folder", "sdílené složky Veřejné"))
    } else {
        None
    };
    if let Some(p) = place {
        out.push(format!("{} {p}.", tr("It runs from", "Běží z")));
    }
    if f.sig == Sig::Invalid && !in_windows {
        out.push(
            tr(
                "Its digital signature is not valid.",
                "Jeho digitální podpis není platný.",
            )
            .to_string(),
        );
    }
    out
}

/// The hints for a running program by its path (the signature is checked offline, without the revocation lists).
pub fn check(exe: &str) -> Vec<String> {
    let windir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let exists =
        !matches!(std::fs::metadata(exe), Err(e) if e.kind() == std::io::ErrorKind::NotFound);
    let sig = if exists { verify(exe) } else { Sig::Fine };
    assess(&Facts {
        exe,
        exists,
        sig,
        windir: &windir,
    })
}

fn verify(path: &str) -> Sig {
    let wide = crate::procs::wide(path);
    // SAFETY: the structs are zeroed and sized, the path lives through both calls, and the state is closed again.
    unsafe {
        let mut file: WINTRUST_FILE_INFO = std::mem::zeroed();
        file.cbStruct = size_of::<WINTRUST_FILE_INFO>() as u32;
        file.pcwszFilePath = wide.as_ptr();
        let mut data: WINTRUST_DATA = std::mem::zeroed();
        data.cbStruct = size_of::<WINTRUST_DATA>() as u32;
        data.dwUIChoice = WTD_UI_NONE;
        data.fdwRevocationChecks = WTD_REVOKE_NONE;
        data.dwUnionChoice = WTD_CHOICE_FILE;
        data.Anonymous.pFile = &mut file;
        data.dwStateAction = WTD_STATEACTION_VERIFY;
        data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let no_window = -1isize as windows_sys::Win32::Foundation::HWND;
        let rc = WinVerifyTrust(
            no_window,
            &mut action,
            (&mut data as *mut WINTRUST_DATA).cast(),
        );
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(
            no_window,
            &mut action,
            (&mut data as *mut WINTRUST_DATA).cast(),
        );
        match rc as u32 {
            // valid; no signature; a file type without signatures; no provider for it
            0 | 0x800B_0100 | 0x800B_0003 | 0x800B_0001 => Sig::Fine,
            // only a failed check of trust or of the signature itself (TRUST_E_*, CERT_E_*, CRYPT_E_*); an error
            // reading the file (in use, no rights, a bad path) says nothing about the program
            c if c & 0xFFFF_0000 == 0x800B_0000 || c & 0xFFFF_0000 == 0x8009_0000 => Sig::Invalid,
            _ => Sig::Fine,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hints(exe: &str, exists: bool, sig: Sig) -> usize {
        assess(&Facts {
            exe,
            exists,
            sig,
            windir: r"C:\Windows",
        })
        .len()
    }

    #[test]
    fn normal_programs_have_no_hints() {
        assert_eq!(
            hints(
                r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                true,
                Sig::Fine
            ),
            0
        );
        assert_eq!(
            hints(r"C:\Windows\System32\svchost.exe", true, Sig::Fine),
            0
        );
        assert_eq!(hints(r"C:\Windows\explorer.exe", true, Sig::Fine), 0);
        assert_eq!(
            hints(r"C:\Users\me\Downloads\setup.exe", true, Sig::Fine),
            0
        );
        // Windows' own files are signed by catalog: not judged by the file
        assert_eq!(hints(r"C:\Windows\notepad.exe", true, Sig::Invalid), 0);
    }

    #[test]
    fn suspicious_programs_have_hints() {
        assert_eq!(
            hints(
                r"C:\Users\me\AppData\Local\Temp\svchost.exe",
                true,
                Sig::Fine
            ),
            2
        );
        assert_eq!(
            hints(r"C:\Windowsx\lsass.exe", true, Sig::Fine),
            1,
            "a folder that only starts like Windows"
        );
        assert_eq!(hints(r"C:\Tools\a.exe", false, Sig::Fine), 1);
        assert_eq!(hints(r"C:\Users\Public\x.exe", true, Sig::Fine), 1);
        assert_eq!(hints(r"C:\Tools\tool.exe", true, Sig::Invalid), 1);
    }

    #[test]
    fn signature_of_a_windows_file_reads() {
        let windir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        assert_eq!(verify(&format!(r"{windir}\explorer.exe")), Sig::Fine);
    }

    /// By hand: `set HEMI_EXES=<file with one exe path per line>` then `cargo test -- --ignored --nocapture running`.
    #[test]
    #[ignore]
    fn running_programs() {
        let list = std::fs::read_to_string(std::env::var("HEMI_EXES").unwrap()).unwrap();
        for exe in list
            .lines()
            .map(|l| l.trim().trim_start_matches('\u{feff}'))
            .filter(|l| !l.is_empty())
        {
            let h = check(exe);
            if !h.is_empty() {
                println!("{exe}: {h:?}");
            }
        }
        println!("checked {}", list.lines().count());
    }
}
