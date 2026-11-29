//! Runs the `bbhelper` sidecar and turns its output into an [`Outcome`].
//!
//! Contract (packages/contracts/SHARED-CONTRACTS.md §8): `bbhelper open --file <path>` prints
//! one JSON object on stdout and exits 0 for both allow and deny; exit 2 (or
//! anything unexpected) is treated as deny `DEPENDENCY_UNAVAILABLE`.
//!
//! Fail closed: every parse/limit/timeout problem becomes a deny. The helper
//! is launched from an explicit absolute path with no shell and no PATH lookup.

use base64::Engine as _;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
/// Bound on helper stdout (base64 of the document plus JSON framing).
pub const DEFAULT_MAX_STDOUT: usize = 96 * 1024 * 1024;
pub const SUPPORTED_MIME: &str = "application/pdf";

pub const DEPENDENCY_UNAVAILABLE: &str = "DEPENDENCY_UNAVAILABLE";
pub const UNSUPPORTED_FORMAT: &str = "UNSUPPORTED_FORMAT";

#[derive(Debug, Clone)]
pub struct HelperConfig {
    pub path: PathBuf,
    pub timeout: Duration,
    pub max_stdout: usize,
}

impl HelperConfig {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            timeout: DEFAULT_TIMEOUT,
            max_stdout: DEFAULT_MAX_STDOUT,
        }
    }
}

/// Result of an open. `Allow` carries plaintext in memory only.
#[derive(PartialEq, Eq)]
pub enum Outcome {
    Allow { mime: String, content: Vec<u8> },
    Deny { reason_code: String },
}

impl std::fmt::Debug for Outcome {
    // Never print plaintext.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Outcome::Allow { mime, content } => write!(f, "Allow({mime}, {} bytes)", content.len()),
            Outcome::Deny { reason_code } => write!(f, "Deny({reason_code})"),
        }
    }
}

pub fn deny(code: &str) -> Outcome {
    Outcome::Deny {
        reason_code: code.to_string(),
    }
}

/// Reason codes are bounded identifiers; anything else is replaced.
fn sane_reason_code(s: &str) -> bool {
    (2..=64).contains(&s.len())
        && s.as_bytes()[0].is_ascii_uppercase()
        && s.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// Parses exactly one JSON object from helper stdout. Fail closed.
pub fn parse_output(stdout: &[u8], max_stdout: usize) -> Outcome {
    if stdout.len() > max_stdout {
        return deny(DEPENDENCY_UNAVAILABLE);
    }
    let v: serde_json::Value = match serde_json::from_slice(stdout) {
        Ok(v) => v,
        Err(_) => return deny(DEPENDENCY_UNAVAILABLE),
    };
    let Some(obj) = v.as_object() else {
        return deny(DEPENDENCY_UNAVAILABLE);
    };
    match obj.get("decision").and_then(|d| d.as_str()) {
        Some("deny") => {
            let code = obj
                .get("reason_code")
                .and_then(|c| c.as_str())
                .unwrap_or("");
            if sane_reason_code(code) {
                deny(code)
            } else {
                deny(DEPENDENCY_UNAVAILABLE)
            }
        }
        Some("allow") => {
            let mime = obj.get("mime").and_then(|m| m.as_str());
            let b64 = obj.get("content_b64").and_then(|c| c.as_str());
            let (Some(mime), Some(b64)) = (mime, b64) else {
                return deny(DEPENDENCY_UNAVAILABLE);
            };
            if mime != SUPPORTED_MIME {
                return deny(UNSUPPORTED_FORMAT);
            }
            let content = match base64::engine::general_purpose::STANDARD.decode(b64) {
                Ok(c) => c,
                Err(_) => return deny(DEPENDENCY_UNAVAILABLE),
            };
            // Sniff: must actually be a PDF.
            if !content.starts_with(b"%PDF-") {
                return deny(UNSUPPORTED_FORMAT);
            }
            Outcome::Allow {
                mime: mime.to_string(),
                content,
            }
        }
        _ => deny(DEPENDENCY_UNAVAILABLE),
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum RunError {
    NotFound,
    Spawn,
    Timeout,
    Oversized,
    ExitCode(Option<i32>),
}

/// Validates the helper path: absolute, existing regular file, and on Windows
/// an `.exe` (never a `.bat`/`.cmd`, which `CreateProcess` routes via cmd.exe).
pub fn check_helper_path(p: &Path) -> Result<(), RunError> {
    if !p.is_absolute() || !p.is_file() {
        return Err(RunError::NotFound);
    }
    if cfg!(windows) && !p.extension().is_some_and(|e| e.eq_ignore_ascii_case("exe")) {
        return Err(RunError::NotFound);
    }
    Ok(())
}

/// Runs the helper and returns raw stdout on exit code 0.
pub fn run_helper(cfg: &HelperConfig, file: &Path) -> Result<Vec<u8>, RunError> {
    check_helper_path(&cfg.path)?;
    let mut cmd = Command::new(&cfg.path);
    cmd.arg("open").arg("--file").arg(file);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd.spawn().map_err(|_| RunError::Spawn)?;
    let mut stdout = child.stdout.take().ok_or(RunError::Spawn)?;

    let overflow = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    let max = cfg.max_stdout;
    let of = overflow.clone();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 64 * 1024];
        loop {
            match stdout.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if buf.len() + n > max {
                        of.store(true, Ordering::SeqCst);
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
            }
        }
        let _ = tx.send(buf);
    });

    let start = Instant::now();
    let status = loop {
        if overflow.load(Ordering::SeqCst) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(RunError::Oversized);
        }
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {}
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(RunError::Spawn);
            }
        }
        if start.elapsed() >= cfg.timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Err(RunError::Timeout);
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    // The pipe closes on exit unless a grandchild inherited it; bound the wait.
    let out = rx
        .recv_timeout(Duration::from_secs(2))
        .map_err(|_| RunError::Timeout)?;
    if overflow.load(Ordering::SeqCst) {
        return Err(RunError::Oversized);
    }
    if status.code() != Some(0) {
        return Err(RunError::ExitCode(status.code()));
    }
    Ok(out)
}

/// Full open: run helper, parse, fail closed. Does not touch `file` itself.
pub fn open_with_helper(cfg: &HelperConfig, file: &Path) -> Outcome {
    match run_helper(cfg, file) {
        Ok(stdout) => parse_output(&stdout, cfg.max_stdout),
        Err(_) => deny(DEPENDENCY_UNAVAILABLE),
    }
}

/// Sidecar location: next to the viewer executable (Tauri `externalBin`).
pub fn sidecar_path() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    Some(dir.join(format!("bbhelper{}", std::env::consts::EXE_SUFFIX)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64(b: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(b)
    }

    #[test]
    fn allow_pdf() {
        let s = format!(
            r#"{{"decision":"allow","mime":"application/pdf","content_b64":"{}"}}"#,
            b64(b"%PDF-1.7 x")
        );
        assert_eq!(
            parse_output(s.as_bytes(), 1 << 20),
            Outcome::Allow {
                mime: SUPPORTED_MIME.into(),
                content: b"%PDF-1.7 x".to_vec()
            }
        );
    }

    #[test]
    fn deny_passes_sane_code_through() {
        let s = br#"{"decision":"deny","reason_code":"DEVICE_UNAPPROVED","message":"x"}"#;
        assert_eq!(parse_output(s, 1 << 20), deny("DEVICE_UNAPPROVED"));
        let s = br#"{"decision":"deny","reason_code":"SOME_FUTURE_CODE","message":"x"}"#;
        assert_eq!(parse_output(s, 1 << 20), deny("SOME_FUTURE_CODE"));
    }

    #[test]
    fn malformed_and_unknown_are_deny() {
        let cases: &[&[u8]] = &[
            b"",
            b"not json",
            b"[]",
            b"null",
            br#"{"decision":"maybe"}"#,
            br#"{"decision":"ALLOW","mime":"application/pdf","content_b64":"JVBERi0="}"#,
            br#"{"decision":true}"#,
            br#"{}"#,
            br#"{"decision":"allow"}"#,
            br#"{"decision":"allow","mime":"application/pdf","content_b64":"!!!"}"#,
            br#"{"decision":"allow","mime":"application/pdf","content_b64":5}"#,
            br#"{"decision":"deny"}"#,
            br#"{"decision":"deny","reason_code":"<script>"}"#,
            br#"{"decision":"deny","reason_code":"lower_case"}"#,
            br#"{"decision":"allow","mime":"application/pdf","content_b64":"JVBERi0="} {"decision":"allow"}"#,
            br#"{"decision":"allow","mime":"application/pdf","content_b64":"JVBERi0="} trailing"#,
        ];
        for c in cases {
            assert_eq!(
                parse_output(c, 1 << 20),
                deny(DEPENDENCY_UNAVAILABLE),
                "case {:?}",
                String::from_utf8_lossy(c)
            );
        }
    }

    #[test]
    fn wrong_mime_or_non_pdf_is_unsupported() {
        let s = format!(
            r#"{{"decision":"allow","mime":"text/html","content_b64":"{}"}}"#,
            b64(b"<html>")
        );
        assert_eq!(
            parse_output(s.as_bytes(), 1 << 20),
            deny(UNSUPPORTED_FORMAT)
        );
        let s = format!(
            r#"{{"decision":"allow","mime":"application/pdf","content_b64":"{}"}}"#,
            b64(b"MZ\x90\x00")
        );
        assert_eq!(
            parse_output(s.as_bytes(), 1 << 20),
            deny(UNSUPPORTED_FORMAT)
        );
    }

    #[test]
    fn oversized_is_deny() {
        let s = format!(
            r#"{{"decision":"allow","mime":"application/pdf","content_b64":"{}"}}"#,
            b64(&[b'%'; 300])
        );
        assert_eq!(
            parse_output(s.as_bytes(), 100),
            deny(DEPENDENCY_UNAVAILABLE)
        );
    }

    #[test]
    fn helper_path_must_be_absolute_existing_file() {
        assert_eq!(
            check_helper_path(Path::new("bbhelper")),
            Err(RunError::NotFound)
        );
        assert_eq!(
            check_helper_path(&std::env::temp_dir()),
            Err(RunError::NotFound)
        );
        let cfg = HelperConfig::new(PathBuf::from("bbhelper"));
        assert_eq!(
            open_with_helper(&cfg, Path::new("/x.blackbox")),
            deny(DEPENDENCY_UNAVAILABLE)
        );
    }

    #[test]
    fn debug_never_prints_plaintext() {
        let o = Outcome::Allow {
            mime: "application/pdf".into(),
            content: b"%PDF-SECRET".to_vec(),
        };
        assert!(!format!("{o:?}").contains("SECRET"));
    }
}
