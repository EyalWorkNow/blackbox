//! Runs the `bbhelper` sidecar and turns its output into an [`Outcome`].
//!
//! Contract (packages/contracts/SHARED-CONTRACTS.md §8): `bbhelper open --file <path>` prints
//! one JSON object on stdout and exits 0 for both allow and deny; exit 2 (or
//! anything unexpected) is treated as deny `DEPENDENCY_UNAVAILABLE`.
//!
//! Fail closed: every parse/limit/timeout problem becomes a deny. The helper
//! is launched from an explicit absolute path with no shell and no PATH lookup.

use crate::session::{LoginPolicy, SessionStore, sanitize_session, valid_login_url};
use base64::Engine as _;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

/// Covers an interactive browser login (the helper itself gives up after 5 minutes).
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(330);
/// Longest helper stderr line that is inspected for a login URL.
const MAX_STDERR_LINE: usize = 16 * 1024;
const LOGIN_PREFIX: &[u8] = b"BB_LOGIN_URL ";
/// Bound on helper stdout (base64 of the document plus JSON framing).
pub const DEFAULT_MAX_STDOUT: usize = 96 * 1024 * 1024;
pub const SUPPORTED_MIME: &str = "application/pdf";

pub const DEPENDENCY_UNAVAILABLE: &str = "DEPENDENCY_UNAVAILABLE";
pub const UNSUPPORTED_FORMAT: &str = "UNSUPPORTED_FORMAT";
pub const AUTH_REQUIRED: &str = "AUTH_REQUIRED";

#[derive(Clone)]
pub struct HelperConfig {
    pub path: PathBuf,
    pub timeout: Duration,
    pub max_stdout: usize,
    /// Login session cache (OS keystore). `None`: the helper logs in on every open.
    pub session: Option<Arc<dyn SessionStore>>,
    /// Which login URLs may be opened in the system browser. `None`: none are.
    pub login: Option<LoginPolicy>,
}

impl std::fmt::Debug for HelperConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HelperConfig")
            .field("path", &self.path)
            .field("timeout", &self.timeout)
            .field("session", &self.session.is_some())
            .field("login", &self.login)
            .finish()
    }
}

impl HelperConfig {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            timeout: DEFAULT_TIMEOUT,
            max_stdout: DEFAULT_MAX_STDOUT,
            session: None,
            login: None,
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
    parse_full(stdout, max_stdout).0
}

/// Like [`parse_output`], also returning a well-formed login session if the helper
/// handed one back. The base64 copy of the plaintext is zeroed after decoding.
pub fn parse_full(stdout: &[u8], max_stdout: usize) -> (Outcome, Option<Zeroizing<String>>) {
    if stdout.len() > max_stdout {
        return (deny(DEPENDENCY_UNAVAILABLE), None);
    }
    let mut v: serde_json::Value = match serde_json::from_slice(stdout) {
        Ok(v) => v,
        Err(_) => return (deny(DEPENDENCY_UNAVAILABLE), None),
    };
    let Some(obj) = v.as_object_mut() else {
        return (deny(DEPENDENCY_UNAVAILABLE), None);
    };
    let session = obj.remove("session").and_then(|s| sanitize_session(&s));
    let b64 = match obj.remove("content_b64") {
        Some(serde_json::Value::String(s)) => Some(Zeroizing::new(s)),
        Some(_) => return (deny(DEPENDENCY_UNAVAILABLE), session),
        None => None,
    };
    (decide(obj, b64.as_deref().map(String::as_str)), session)
}

fn decide(obj: &serde_json::Map<String, serde_json::Value>, b64: Option<&str>) -> Outcome {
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
                let mut content = content;
                content.zeroize();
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
    if cfg.session.is_some() {
        cmd.arg("--session-stdin");
    }
    cmd.stdin(if cfg.session.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(if cfg.login.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd.spawn().map_err(|_| RunError::Spawn)?;
    let mut stdout = child.stdout.take().ok_or(RunError::Spawn)?;
    if let (Some(store), Some(mut stdin)) = (cfg.session.clone(), child.stdin.take()) {
        // Cached session (or nothing) on stdin, then EOF.
        std::thread::spawn(move || {
            if let Some(s) = store.load() {
                let _ = stdin.write_all(s.as_bytes());
            }
        });
    }
    if let (Some(policy), Some(stderr)) = (cfg.login.clone(), child.stderr.take()) {
        std::thread::spawn(move || watch_stderr(stderr, &policy));
    }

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

/// Reads helper stderr and opens at most one login URL that passes the policy. Every
/// other line is discarded unread by anyone (it is never logged).
fn watch_stderr(mut r: impl Read, policy: &LoginPolicy) {
    let mut line: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    let mut too_long = false;
    let mut opened = false;
    let mut chunk = [0u8; 4096];
    loop {
        let n = match r.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        for &b in &chunk[..n] {
            if b == b'\n' {
                if !too_long && !opened {
                    opened = try_open_login(&line, policy);
                }
                line.clear();
                too_long = false;
            } else if line.len() < MAX_STDERR_LINE {
                line.push(b);
            } else {
                too_long = true;
            }
        }
    }
}

fn try_open_login(line: &[u8], policy: &LoginPolicy) -> bool {
    let Some(rest) = line.strip_prefix(LOGIN_PREFIX) else {
        return false;
    };
    let Ok(u) = std::str::from_utf8(rest) else {
        return false;
    };
    let u = u.trim_end_matches('\r');
    valid_login_url(u, &policy.auth_endpoint) && (policy.opener)(u)
}

/// Full open: run helper, parse, fail closed. Does not touch `file` itself.
/// A session the helper hands back is stored; a session the server no longer accepts
/// (`AUTH_REQUIRED`) is cleared.
pub fn open_with_helper(cfg: &HelperConfig, file: &Path) -> Outcome {
    let stdout = match run_helper(cfg, file) {
        Ok(s) => Zeroizing::new(s),
        Err(_) => return deny(DEPENDENCY_UNAVAILABLE),
    };
    let (outcome, session) = parse_full(&stdout, cfg.max_stdout);
    if let Some(store) = &cfg.session {
        if let Some(s) = session {
            store.save(&s);
        } else if matches!(&outcome, Outcome::Deny { reason_code } if reason_code == AUTH_REQUIRED)
        {
            store.clear();
        }
    }
    outcome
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
