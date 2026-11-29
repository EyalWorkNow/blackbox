//! DESKTOP-03 forensic check (test tool, never bundled).
//!
//! Searches the places where the viewer, its WebView or the OS could leave
//! plaintext after a session for a unique marker string that only exists
//! inside the test document's plaintext. Exit 0 = no hit, 1 = marker found
//! (or, with --after-exit, a per-run session folder was left behind),
//! 2 = usage error.
//!
//!   forensic_scan --marker <s> [--identifier dev.blackbox.viewer]
//!                 [--extra-dir <dir>]... [--after-exit] [--list-session]
//!
//! The marker is searched as UTF-8 bytes and as UTF-16LE. Symlinks are not
//! followed; files larger than MAX_FILE are skipped and counted.
//!
//! Limits (documented in docs/work/evidence/DESKTOP-03.md): this reads files
//! through the filesystem only. It does not see freed disk blocks, the
//! pagefile/swap, hibernation files, shadow copies or process memory.

use std::path::{Path, PathBuf};

const MAX_FILE: u64 = 256 * 1024 * 1024;
const MAX_DEPTH: usize = 24;
const SESSION_PREFIX: &str = "bbviewer-session-";

#[derive(Default)]
struct Stats {
    files: u64,
    bytes: u64,
    skipped_large: u64,
    unreadable: u64,
    hits: Vec<PathBuf>,
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

fn scan(dir: &Path, needles: &[Vec<u8>], depth: usize, st: &mut Stats) {
    if depth > MAX_DEPTH {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let Ok(ft) = e.file_type() else { continue };
        let p = e.path();
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            scan(&p, needles, depth + 1, st);
        } else if ft.is_file() {
            let len = e.metadata().map(|m| m.len()).unwrap_or(0);
            if len > MAX_FILE {
                st.skipped_large += 1;
                continue;
            }
            match std::fs::read(&p) {
                Ok(b) => {
                    st.files += 1;
                    st.bytes += b.len() as u64;
                    if needles.iter().any(|n| contains(&b, n)) {
                        st.hits.push(p);
                    }
                }
                // Locked files (e.g. a running WebView2's databases on Windows).
                Err(_) => st.unreadable += 1,
            }
        }
    }
}

fn env_dir(k: &str) -> Option<PathBuf> {
    std::env::var_os(k).map(PathBuf::from)
}

/// Where the viewer, Tauri, the WebView and the OS crash handler write.
fn candidate_dirs(id: &str) -> Vec<PathBuf> {
    let mut v = vec![std::env::temp_dir()];
    if cfg!(windows) {
        for k in ["APPDATA", "LOCALAPPDATA"] {
            if let Some(b) = env_dir(k) {
                v.push(b.join(id)); // Tauri app dirs; default WebView2 profile is <LOCALAPPDATA>\<id>\EBWebView
            }
        }
        if let Some(b) = env_dir("LOCALAPPDATA") {
            v.push(b.join("CrashDumps"));
            v.push(b.join("Microsoft").join("Windows").join("WER"));
        }
    } else if cfg!(target_os = "macos") {
        if let Some(h) = env_dir("HOME") {
            let lib = h.join("Library");
            for sub in [
                "Application Support",
                "Caches",
                "WebKit",
                "HTTPStorages",
                "Saved Application State",
            ] {
                v.push(lib.join(sub).join(id));
            }
            v.push(lib.join("Logs").join("DiagnosticReports"));
        }
    } else if let Some(h) = env_dir("HOME") {
        for sub in [".local/share", ".cache", ".config"] {
            v.push(h.join(sub).join(id));
        }
    }
    v
}

fn session_dirs() -> Vec<PathBuf> {
    std::fs::read_dir(std::env::temp_dir())
        .map(|rd| {
            rd.flatten()
                .filter(|e| e.file_name().to_string_lossy().starts_with(SESSION_PREFIX))
                .map(|e| e.path())
                .collect()
        })
        .unwrap_or_default()
}

fn usage() -> ! {
    eprintln!(
        "usage: forensic_scan --marker <s> [--identifier <id>] [--extra-dir <dir>]... [--after-exit] [--list-session]"
    );
    std::process::exit(2)
}

fn main() {
    let mut marker = None;
    let mut id = "dev.blackbox.viewer".to_string();
    let mut extra = Vec::new();
    let mut after_exit = false;
    let mut list_session = false;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--marker" => marker = Some(args.next().unwrap_or_else(|| usage())),
            "--identifier" => id = args.next().unwrap_or_else(|| usage()),
            "--extra-dir" => extra.push(PathBuf::from(args.next().unwrap_or_else(|| usage()))),
            "--after-exit" => after_exit = true,
            "--list-session" => list_session = true,
            _ => usage(),
        }
    }
    let Some(marker) = marker.filter(|m| m.len() >= 16) else {
        eprintln!("marker must be at least 16 bytes");
        usage()
    };
    let utf16: Vec<u8> = marker.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let needles = vec![marker.clone().into_bytes(), utf16];

    let mut dirs = candidate_dirs(&id);
    dirs.extend(extra);
    let mut st = Stats::default();
    for d in &dirs {
        let present = d.is_dir();
        println!(
            "scan {} [{}]",
            d.display(),
            if present { "present" } else { "absent" }
        );
        if present {
            scan(d, &needles, 0, &mut st);
        }
    }
    st.hits.sort();
    st.hits.dedup();
    let leftovers = session_dirs();
    for s in &leftovers {
        println!("session folder present: {}", s.display());
        if list_session {
            list(s, 0);
        }
    }
    println!(
        "files read: {}, bytes: {}, unreadable (locked): {}, skipped >256MiB: {}",
        st.files, st.bytes, st.unreadable, st.skipped_large
    );
    for h in &st.hits {
        println!("MARKER FOUND: {}", h.display());
    }
    let mut fail = !st.hits.is_empty();
    if after_exit && !leftovers.is_empty() {
        println!("FAIL: per-run session folder(s) left after exit");
        fail = true;
    }
    println!("result: {}", if fail { "FAIL" } else { "CLEAN" });
    std::process::exit(i32::from(fail));
}

fn list(d: &Path, depth: usize) {
    if depth > 3 {
        return;
    }
    if let Ok(rd) = std::fs::read_dir(d) {
        for e in rd.flatten() {
            let p = e.path();
            println!(
                "  {}{}",
                "  ".repeat(depth),
                p.file_name().unwrap_or_default().to_string_lossy()
            );
            if p.is_dir() {
                list(&p, depth + 1);
            }
        }
    }
}
