//! Plaintext-persistence reduction (VIEW-03). Everything here is
//! *best effort*: see docs/work/evidence/DESKTOP-03.md for what
//! each measure does and does not prove. Deleting files is not secure erasure
//! (SSD wear levelling, filesystem journals, shadow copies).

use std::fs;
use std::path::{Path, PathBuf};

const SESSION_PREFIX: &str = "bbviewer-session-";
pub const STALE_AFTER: std::time::Duration = std::time::Duration::from_secs(24 * 3600);

/// WebView2 browser arguments. Keeps wry's defaults (they are dropped when
/// custom args are set) and shrinks the HTTP disk cache and disables the GPU
/// shader disk cache. Unknown flags are ignored by Chromium; whether each one
/// takes effect on a given WebView2 runtime is NOT verified in CI.
pub const WEBVIEW2_ARGS: &str = "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection \
--disk-cache-size=1 --media-cache-size=1 --disable-gpu-shader-disk-cache --disable-background-networking";

/// Per-run WebView2 user-data folder under the user's temp dir, so nothing
/// the WebView writes outlives the session in the shared profile. Folders
/// left by crashed runs are removed once older than [`STALE_AFTER`]; younger
/// ones may belong to another running viewer instance and are left alone.
pub fn session_data_dir() -> Option<PathBuf> {
    let base = std::env::temp_dir();
    if let Ok(rd) = fs::read_dir(&base) {
        for e in rd.flatten() {
            if !e.file_name().to_string_lossy().starts_with(SESSION_PREFIX) {
                continue;
            }
            let old = e
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|age| age > STALE_AFTER);
            if old {
                let _ = fs::remove_dir_all(e.path());
            }
        }
    }
    let dir = base.join(format!("{SESSION_PREFIX}{}", crate::state::random_hex(12)));
    fs::create_dir(&dir).ok()?;
    Some(dir)
}

/// How long exit waits for WebView2's child processes to release the folder.
pub const WIPE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// Removes the per-run folder. Called on exit; it does not run on a crash or
/// kill (a later start removes leftovers older than [`STALE_AFTER`]).
///
/// On Windows the WebView2 browser/renderer processes outlive the app's exit
/// event by a moment and keep files open, so a single `remove_dir_all` fails
/// (observed on the windows-2025 runner: the folder survived a graceful
/// close). Retry until it is gone or `timeout` passes. Returns whether the
/// folder is gone.
pub fn wipe_session_dir(dir: Option<&Path>, timeout: std::time::Duration) -> bool {
    let Some(d) = dir else { return true };
    if !d
        .file_name()
        .is_some_and(|n| n.to_string_lossy().starts_with(SESSION_PREFIX))
    {
        return false;
    }
    let start = std::time::Instant::now();
    loop {
        let _ = fs::remove_dir_all(d);
        if !d.exists() {
            return true;
        }
        if start.elapsed() >= timeout {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// Process-level hardening. Windows: exclude this executable from Windows
/// Error Reporting (per-user) so WER does not collect a report/dump containing
/// process memory. Admin-configured LocalDumps or other crash handlers are not
/// affected. Returns whether the exclusion call succeeded.
#[cfg(windows)]
pub fn harden_process() -> bool {
    use windows::Win32::System::ErrorReporting::WerAddExcludedApplication;
    use windows::core::HSTRING;
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let name = exe
        .file_name()
        .map(|n| HSTRING::from(n.to_string_lossy().as_ref()));
    let Some(name) = name else { return false };
    // SAFETY: plain Win32 call with a valid wide string.
    unsafe { WerAddExcludedApplication(&name, false).is_ok() }
}

#[cfg(not(windows))]
pub fn harden_process() -> bool {
    false
}

/// Unix: RLIMIT_CORE = 0 (soft and hard) so a crash never writes a core file holding
/// plaintext; Linux additionally clears the dumpable flag (also blocks same-user ptrace
/// under the default Yama policy). Windows: no-op (see [`harden_process`] for WER).
/// Returns whether the limit is now 0.
#[cfg(unix)]
pub fn disable_core_dumps() -> bool {
    let lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: plain syscalls with valid pointers.
    unsafe {
        #[cfg(target_os = "linux")]
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        libc::setrlimit(libc::RLIMIT_CORE, &lim) == 0
    }
}

#[cfg(not(unix))]
pub fn disable_core_dumps() -> bool {
    false
}

/// WebView2 settings that Tauri does not expose: no default context menu, no
/// browser accelerator keys (Ctrl+P print, Ctrl+S save, F12, Ctrl+F …) in
/// release, no status bar, no host objects, no password/autofill storage.
#[cfg(windows)]
pub fn harden_webview<R: tauri::Runtime>(w: &tauri::WebviewWindow<R>) {
    let _ = w.with_webview(|pw| {
        use webview2_com::Microsoft::Web::WebView2::Win32::{
            ICoreWebView2Settings3, ICoreWebView2Settings4,
        };
        use windows::core::Interface;
        // SAFETY: COM calls on the live controller owned by this webview.
        unsafe {
            let Ok(core) = pw.controller().CoreWebView2() else {
                return;
            };
            let Ok(s) = core.Settings() else { return };
            let _ = s.SetAreDefaultContextMenusEnabled(false);
            let _ = s.SetIsStatusBarEnabled(false);
            let _ = s.SetAreHostObjectsAllowed(false);
            let _ = s.SetAreDevToolsEnabled(cfg!(debug_assertions));
            if let Ok(s3) = s.cast::<ICoreWebView2Settings3>() {
                let _ = s3.SetAreBrowserAcceleratorKeysEnabled(cfg!(debug_assertions));
            }
            if let Ok(s4) = s.cast::<ICoreWebView2Settings4>() {
                let _ = s4.SetIsPasswordAutosaveEnabled(false);
                let _ = s4.SetIsGeneralAutofillEnabled(false);
            }
        }
    });
}

#[cfg(not(windows))]
pub fn harden_webview<R: tauri::Runtime>(_w: &tauri::WebviewWindow<R>) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_dir_is_created_and_wiped() {
        let d = session_data_dir().expect("dir");
        assert!(d.is_dir());
        fs::write(d.join("cache.bin"), b"x").unwrap();
        assert!(wipe_session_dir(Some(&d), WIPE_TIMEOUT));
        assert!(!d.exists());
    }

    #[test]
    fn wipe_refuses_foreign_dirs() {
        let d = std::env::temp_dir().join(format!("not-ours-{}", crate::state::random_hex(6)));
        fs::create_dir(&d).unwrap();
        assert!(!wipe_session_dir(Some(&d), WIPE_TIMEOUT));
        assert!(d.exists());
        fs::remove_dir(&d).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn core_dumps_are_disabled() {
        // Raise the soft limit first so the test proves the call changed it.
        // SAFETY: plain syscalls with valid pointers.
        unsafe {
            let mut l = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            libc::getrlimit(libc::RLIMIT_CORE, &mut l);
            l.rlim_cur = l.rlim_max;
            libc::setrlimit(libc::RLIMIT_CORE, &l);
        }
        assert!(disable_core_dumps());
        // SAFETY: as above.
        let l = unsafe {
            let mut l = libc::rlimit {
                rlim_cur: 1,
                rlim_max: 1,
            };
            libc::getrlimit(libc::RLIMIT_CORE, &mut l);
            l
        };
        assert_eq!((l.rlim_cur, l.rlim_max), (0, 0));
    }

    #[test]
    fn webview2_args_keep_wry_defaults() {
        assert!(WEBVIEW2_ARGS.contains("msWebOOUI,msPdfOOUI,msSmartScreenProtection"));
        assert!(WEBVIEW2_ARGS.contains("--disable-gpu-shader-disk-cache"));
    }
}
