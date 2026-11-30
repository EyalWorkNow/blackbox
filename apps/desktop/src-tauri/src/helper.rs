//! Runs the `bbhelper` sidecar and turns its output into an [`Outcome`].
//!
//! Contract (packages/contracts/SHARED-CONTRACTS.md §8): `bbhelper open --file <path>` prints
//! one JSON object on stdout and exits 0 for both allow and deny; exit 2 (or
//! anything unexpected) is treated as deny `DEPENDENCY_UNAVAILABLE`.
//!
//! Fail closed: every parse/limit/timeout problem becomes a deny. The helper
//! is launched from an explicit absolute path with no shell and no PATH lookup.

use crate::session::{
    DeviceKeyStore, KeyStatus, LoginPolicy, SessionStore, sanitize_session, valid_login_url,
};
use base64::Engine as _;
use std::ffi::OsString;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

/// Budget for an open that needs no interactive login (key release + decrypt).
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);
/// Extra budget counted from the moment a login URL is opened: the helper waits up to
/// 5 minutes for the browser, then still needs the key release + decrypt.
pub const DEFAULT_LOGIN_BUDGET: Duration = Duration::from_secs(300 + 60);
/// Longest helper stderr line that is inspected for a login URL.
const MAX_STDERR_LINE: usize = 16 * 1024;
const LOGIN_PREFIX: &[u8] = b"BB_LOGIN_URL ";
/// Environment variable carrying the per-run nonce the helper must echo in its login line.
pub const LOGIN_NONCE_ENV: &str = "BB_LOGIN_NONCE";
/// Bound on helper stdout (base64 of the document plus JSON framing).
pub const DEFAULT_MAX_STDOUT: usize = 96 * 1024 * 1024;
pub const SUPPORTED_MIME: &str = "application/pdf";

pub const DEPENDENCY_UNAVAILABLE: &str = "DEPENDENCY_UNAVAILABLE";
pub const UNSUPPORTED_FORMAT: &str = "UNSUPPORTED_FORMAT";
pub const AUTH_REQUIRED: &str = "AUTH_REQUIRED";
/// The cached session was rejected by the server and the new sign-in did not complete.
pub const SESSION_EXPIRED: &str = "SESSION_EXPIRED";
/// The keystore holds a device-key entry that is not a valid key (never replaced silently).
pub const DEVICE_KEY_CORRUPT: &str = "DEVICE_KEY_CORRUPT";
/// The OS keystore cannot be used: no device key can be kept, so nothing is attempted.
pub const DEVICE_KEY_UNAVAILABLE: &str = "DEVICE_KEY_UNAVAILABLE";

/// A device-key condition that stops an open/enrollment before the helper runs.
fn device_key_problem(cfg: &HelperConfig) -> Option<&'static str> {
    match cfg.device.as_ref().map(|d| d.status()) {
        Some(KeyStatus::Corrupt) => Some(DEVICE_KEY_CORRUPT),
        Some(KeyStatus::Unavailable) => Some(DEVICE_KEY_UNAVAILABLE),
        _ => None,
    }
}

/// Starts over with a new device key: deletes the stored device key and session (the
/// next helper run logs in with a fresh key, which must be enrolled and approved).
pub fn rotate_device_key(cfg: &HelperConfig) {
    sign_out(cfg);
    if let Some(d) = &cfg.device {
        d.clear();
    }
}

#[derive(Clone)]
pub struct HelperConfig {
    pub path: PathBuf,
    pub timeout: Duration,
    /// Deadline extension after a login URL was opened (see [`DEFAULT_LOGIN_BUDGET`]).
    pub login_budget: Duration,
    pub max_stdout: usize,
    /// Login session cache (OS keystore). `None`: the helper logs in on every open.
    pub session: Option<Arc<dyn SessionStore>>,
    /// Bumped by [`sign_out`]; an open that started before a sign-out never stores the
    /// session it gets back.
    pub session_epoch: Arc<AtomicU64>,
    /// Which login URLs may be opened in the system browser. `None`: none are.
    pub login: Option<LoginPolicy>,
    /// The enrolled device key (OS keystore). `None`: the helper makes a new key per login.
    pub device: Option<Arc<dyn DeviceKeyStore>>,
    /// Extra environment for the helper (the app's connection settings). Empty: inherited.
    pub env: Vec<(String, String)>,
}

impl std::fmt::Debug for HelperConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HelperConfig")
            .field("path", &self.path)
            .field("timeout", &self.timeout)
            .field("session", &self.session.is_some())
            .field("device", &self.device.is_some())
            .field("login", &self.login)
            .finish()
    }
}

impl HelperConfig {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            timeout: DEFAULT_TIMEOUT,
            login_budget: DEFAULT_LOGIN_BUDGET,
            max_stdout: DEFAULT_MAX_STDOUT,
            session: None,
            session_epoch: Arc::new(AtomicU64::new(0)),
            login: None,
            device: None,
            env: Vec::new(),
        }
    }
}

/// Who and which device an allowed open is for: stamped into the visible watermark.
/// Bounded labels from the helper (signed-in user name, device key thumbprint prefix);
/// empty when the helper did not supply a well-formed value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Label {
    pub user: String,
    pub device: String,
}

/// Result of an open. `Allow` carries plaintext in memory only.
#[derive(PartialEq, Eq)]
pub enum Outcome {
    Allow {
        mime: String,
        content: Vec<u8>,
        label: Label,
    },
    Deny {
        reason_code: String,
    },
}

impl std::fmt::Debug for Outcome {
    // Never print plaintext.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Outcome::Allow { mime, content, .. } => {
                write!(f, "Allow({mime}, {} bytes)", content.len())
            }
            Outcome::Deny { reason_code } => write!(f, "Deny({reason_code})"),
        }
    }
}

pub fn deny(code: &str) -> Outcome {
    Outcome::Deny {
        reason_code: code.to_string(),
    }
}

/// Watermark/device labels: 1..=64 chars of `[A-Za-z0-9._@+-]`.
pub fn sane_label(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'@' | b'+' | b'-'))
}

fn label_of(v: Option<&serde_json::Value>) -> Label {
    let get = |k: &str| {
        v.and_then(|o| o.get(k))
            .and_then(|x| x.as_str())
            .filter(|x| sane_label(x))
            .unwrap_or("")
            .to_string()
    };
    Label {
        user: get("user"),
        device: get("device"),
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
    parse_full(stdout, max_stdout).outcome
}

/// Everything the viewer takes from one helper result.
pub struct Parsed {
    pub outcome: Outcome,
    /// A well-formed session handed back after a fresh login.
    pub session: Option<Zeroizing<String>>,
    /// The helper reused the cached session and the server rejected it.
    pub session_rejected: bool,
}

/// Like [`parse_output`], also returning the session fields. The base64 copy of the
/// plaintext is zeroed after decoding (its final buffer; see the leakage doc).
pub fn parse_full(stdout: &[u8], max_stdout: usize) -> Parsed {
    let fail = |session_rejected| Parsed {
        outcome: deny(DEPENDENCY_UNAVAILABLE),
        session: None,
        session_rejected,
    };
    if stdout.len() > max_stdout {
        return fail(false);
    }
    let mut v: serde_json::Value = match serde_json::from_slice(stdout) {
        Ok(v) => v,
        Err(_) => return fail(false),
    };
    let Some(obj) = v.as_object_mut() else {
        return fail(false);
    };
    let session = obj.remove("session").and_then(|s| sanitize_session(&s));
    let session_rejected = obj.remove("session_rejected") == Some(serde_json::Value::Bool(true));
    let b64 = match obj.remove("content_b64") {
        Some(serde_json::Value::String(s)) => Some(Zeroizing::new(s)),
        Some(_) => return fail(session_rejected),
        None => None,
    };
    Parsed {
        outcome: decide(obj, b64.as_deref().map(String::as_str)),
        session,
        session_rejected,
    }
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
                label: label_of(obj.get("viewer")),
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

/// What the helper gets on stdin: the cached session, else only the device key, else nothing.
fn helper_input(cfg: &HelperConfig) -> Option<Zeroizing<String>> {
    if let Some(s) = cfg.session.as_ref().and_then(|s| s.load()) {
        return Some(s);
    }
    let k = cfg.device.as_ref().and_then(|d| d.load())?;
    Some(Zeroizing::new(format!("{{\"dpop_jwk\":{}}}", k.as_str())))
}

/// Runs `bbhelper open --file <file>` and returns raw stdout on exit code 0.
pub fn run_helper(cfg: &HelperConfig, file: &Path) -> Result<Vec<u8>, RunError> {
    run_helper_args(cfg, &["open".into(), "--file".into(), file.into()])
}

/// Runs the helper with `args` (+ `--session-stdin` when a keystore is configured).
pub fn run_helper_args(cfg: &HelperConfig, args: &[OsString]) -> Result<Vec<u8>, RunError> {
    check_helper_path(&cfg.path)?;
    let mut cmd = Command::new(&cfg.path);
    cmd.args(args);
    cmd.envs(cfg.env.iter().map(|(k, v)| (k.as_str(), v.as_str())));
    let stdin_used = cfg.session.is_some() || cfg.device.is_some();
    if stdin_used {
        cmd.arg("--session-stdin");
    }
    cmd.stdin(if stdin_used {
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
    // Per-run nonce: only a login line echoing it is considered (watch_stderr).
    let nonce = crate::state::random_hex(16);
    if cfg.login.is_some() {
        cmd.env(LOGIN_NONCE_ENV, &nonce);
    } else {
        cmd.env_remove(LOGIN_NONCE_ENV);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let start = Instant::now();
    let mut child = cmd.spawn().map_err(|_| RunError::Spawn)?;
    let mut stdout = child.stdout.take().ok_or(RunError::Spawn)?;
    if let Some(mut stdin) = child.stdin.take() {
        // Cached session, or only the device key, or nothing on stdin; then EOF.
        let input = helper_input(cfg);
        std::thread::spawn(move || {
            if let Some(s) = input {
                let _ = stdin.write_all(s.as_bytes());
            }
        });
    }
    // Milliseconds after `start` at which a login URL was opened (0 = none yet).
    let login_at = Arc::new(AtomicU64::new(0));
    let stderr_done = match (cfg.login.clone(), child.stderr.take()) {
        (Some(policy), Some(stderr)) => {
            let (dtx, drx) = mpsc::channel::<()>();
            let la = login_at.clone();
            std::thread::spawn(move || {
                watch_stderr(stderr, &policy, &nonce, || {
                    la.store(start.elapsed().as_millis().max(1) as u64, Ordering::SeqCst)
                });
                let _ = dtx.send(());
            });
            Some(drx)
        }
        _ => None,
    };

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
        let la = login_at.load(Ordering::SeqCst);
        let deadline = if la == 0 {
            cfg.timeout
        } else {
            cfg.timeout
                .max(Duration::from_millis(la) + cfg.login_budget)
        };
        if start.elapsed() >= deadline {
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
    // Finish handling stderr (a pending login URL) before returning.
    if let Some(d) = stderr_done {
        let _ = d.recv_timeout(Duration::from_secs(2));
    }
    if status.code() != Some(0) {
        return Err(RunError::ExitCode(status.code()));
    }
    Ok(out)
}

/// Reads helper stderr and opens at most one login URL: the line must be exactly
/// `BB_LOGIN_URL <this run's nonce> <url>` and the URL must pass the policy. Every other
/// line is discarded unread by anyone (it is never logged).
fn watch_stderr(mut r: impl Read, policy: &LoginPolicy, nonce: &str, on_open: impl Fn()) {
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
                    opened = try_open_login(&line, policy, nonce);
                    if opened {
                        on_open();
                    }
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

fn try_open_login(line: &[u8], policy: &LoginPolicy, nonce: &str) -> bool {
    let Some(rest) = line.strip_prefix(LOGIN_PREFIX) else {
        return false;
    };
    let Ok(rest) = std::str::from_utf8(rest) else {
        return false;
    };
    let rest = rest.trim_end_matches('\r');
    let Some((n, u)) = rest.split_once(' ') else {
        return false;
    };
    crate::state::ct_eq(n.as_bytes(), nonce.as_bytes())
        && valid_login_url(u, policy)
        && (policy.opener)(u)
}

/// Full open: run helper, parse, fail closed. Does not touch `file` itself.
/// Session cache: a session the server rejected (`session_rejected`, or the open ended in
/// `AUTH_REQUIRED`) is deleted; a session handed back after a fresh login is stored. A
/// store failure is reported with one fixed, non-sensitive line.
pub fn open_with_helper(cfg: &HelperConfig, file: &Path) -> Outcome {
    open_args(cfg, &["open".into(), "--file".into(), file.into()])
}

/// Opens the latest version of a Data Pool asset: the helper downloads the container into
/// its memory (DPoP-bound request), validates it like a local file and decrypts it.
pub fn open_remote_with_helper(cfg: &HelperConfig, tenant: &str, asset: &str) -> Outcome {
    if !valid_uuid(tenant) || !valid_uuid(asset) {
        return deny(DEPENDENCY_UNAVAILABLE);
    }
    open_args(
        cfg,
        &[
            "open".into(),
            "--tenant".into(),
            tenant.into(),
            "--asset".into(),
            asset.into(),
        ],
    )
}

fn open_args(cfg: &HelperConfig, args: &[OsString]) -> Outcome {
    if let Some(code) = device_key_problem(cfg) {
        return deny(code);
    }
    let epoch = cfg.session_epoch.load(Ordering::SeqCst);
    let stdout = match run_helper_args(cfg, args) {
        Ok(s) => Zeroizing::new(s),
        Err(_) => return deny(DEPENDENCY_UNAVAILABLE),
    };
    let p = parse_full(&stdout, cfg.max_stdout);
    let auth_required =
        matches!(&p.outcome, Outcome::Deny { reason_code } if reason_code == AUTH_REQUIRED);
    keep_session(cfg, epoch, p.session, p.session_rejected, auth_required);
    if auth_required && p.session_rejected {
        return deny(SESSION_EXPIRED);
    }
    p.outcome
}

/// Lowercase canonical UUID.
pub fn valid_uuid(t: &str) -> bool {
    t.len() == 36
        && t.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_digit() || (b'a'..=b'f').contains(&b),
        })
}

/// One asset of the Data Pool catalog (names are display labels only).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CatalogAsset {
    pub id: String,
    pub name: String,
    pub classification: String,
    /// The server's `can_open` when it sends one (false greys out Open).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub can_open: Option<bool>,
}

/// A tenant where the user may upload (owner/admin), with its active assets.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CatalogTenant {
    pub tenant_id: String,
    pub tenant_slug: String,
    pub role: String,
    pub assets: Vec<CatalogAsset>,
    /// This company's documents could not be listed (contract code; "" when listed).
    pub notice: String,
}

const CLASSES: [&str; 4] = ["public", "internal", "confidential", "restricted"];

fn display_label(s: &str) -> bool {
    (1..=200).contains(&s.chars().count())
        && s.chars().all(|c| {
            c.is_alphanumeric()
                || matches!(
                    c,
                    ' ' | '.' | '_' | '(' | ')' | '+' | ',' | '\'' | '&' | '-'
                )
        })
}

/// Runs a Data Pool helper command (`catalog`, `upload`), handling the session like an open,
/// and returns the result object, or a denial code.
fn data_pool(
    cfg: &HelperConfig,
    args: &[OsString],
) -> Result<serde_json::Map<String, serde_json::Value>, String> {
    if let Some(code) = device_key_problem(cfg) {
        return Err(code.into());
    }
    let epoch = cfg.session_epoch.load(Ordering::SeqCst);
    let Ok(stdout) = run_helper_args(cfg, args).map(Zeroizing::new) else {
        return Err(DEPENDENCY_UNAVAILABLE.into());
    };
    if stdout.len() > 4 * 1024 * 1024 {
        return Err(DEPENDENCY_UNAVAILABLE.into());
    }
    let Ok(serde_json::Value::Object(mut obj)) =
        serde_json::from_slice::<serde_json::Value>(&stdout)
    else {
        return Err(DEPENDENCY_UNAVAILABLE.into());
    };
    let session = obj.remove("session").and_then(|s| sanitize_session(&s));
    let rejected = obj.remove("session_rejected") == Some(serde_json::Value::Bool(true));
    let reason = obj
        .get("reason_code")
        .and_then(|c| c.as_str())
        .map(str::to_string);
    let deny_code = match obj.get("result").and_then(|r| r.as_str()) {
        Some("deny") => Some(
            reason
                .filter(|c| sane_reason_code(c))
                .unwrap_or_else(|| DEPENDENCY_UNAVAILABLE.into()),
        ),
        Some("ok" | "uploaded") => None,
        _ => Some(DEPENDENCY_UNAVAILABLE.into()),
    };
    let auth_required = deny_code.as_deref() == Some(AUTH_REQUIRED);
    keep_session(cfg, epoch, session, rejected, auth_required);
    match deny_code {
        Some(c) if c == AUTH_REQUIRED && rejected => Err(SESSION_EXPIRED.into()),
        Some(c) => Err(c),
        None => Ok(obj),
    }
}

/// A vetted private CA certificate (`bbhelper ca-check`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaInfo {
    pub sha256: String,
    pub subject: String,
}

/// Runs `bbhelper ca-check --file <path>` (no network, no configuration needed).
pub fn ca_check(helper: &Path, ca: &Path) -> Result<CaInfo, String> {
    let mut cfg = HelperConfig::new(helper.to_path_buf());
    cfg.timeout = Duration::from_secs(10);
    let out = run_helper_args(&cfg, &["ca-check".into(), "--file".into(), ca.into()])
        .map_err(|_| "ca_file".to_string())?;
    let v: serde_json::Value = serde_json::from_slice(&out).map_err(|_| "ca_file".to_string())?;
    let sha = v.get("sha256").and_then(|x| x.as_str()).unwrap_or("");
    let subject = v.get("subject").and_then(|x| x.as_str()).unwrap_or("");
    if v.get("ok") == Some(&serde_json::Value::Bool(true))
        && sha.len() == 64
        && sha.bytes().all(|b| b.is_ascii_hexdigit())
        && !subject.is_empty()
        && subject.len() <= 512
        && !subject.chars().any(char::is_control)
    {
        Ok(CaInfo {
            sha256: sha.to_string(),
            subject: subject.to_string(),
        })
    } else {
        Err(v
            .get("reason")
            .and_then(|r| r.as_str())
            .filter(|r| r.len() < 200 && !r.chars().any(char::is_control))
            .unwrap_or("not an acceptable CA certificate")
            .to_string())
    }
}

/// Tenants of the user and the active assets each lets it see, strictly re-validated.
/// Documents per company in the catalog (the helper pages up to 50 x 100).
pub const MAX_CATALOG_ASSETS: usize = 5000;

pub fn catalog_with_helper(cfg: &HelperConfig) -> Result<Vec<CatalogTenant>, String> {
    Ok(parse_catalog(&data_pool(cfg, &["catalog".into()])?))
}

fn parse_catalog(obj: &serde_json::Map<String, serde_json::Value>) -> Vec<CatalogTenant> {
    let mut out = Vec::new();
    for t in obj
        .get("tenants")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .take(50)
    {
        let s = |k: &str| t.get(k).and_then(|v| v.as_str()).unwrap_or("");
        if !valid_uuid(s("tenant_id"))
            || !matches!(
                s("role"),
                "owner" | "admin" | "member" | "auditor" | "guest"
            )
        {
            continue;
        }
        let mut assets = Vec::new();
        let listed = t.get("assets").and_then(|v| v.as_array());
        // The helper lists at most MAX_CATALOG_ASSETS per company (then CATALOG_TRUNCATED).
        let cut = listed.is_some_and(|l| l.len() > MAX_CATALOG_ASSETS);
        for a in listed.into_iter().flatten().take(MAX_CATALOG_ASSETS) {
            let g = |k: &str| a.get(k).and_then(|v| v.as_str()).unwrap_or("");
            if valid_uuid(g("id")) && CLASSES.contains(&g("classification")) {
                assets.push(CatalogAsset {
                    id: g("id").into(),
                    name: if display_label(g("name")) {
                        g("name").into()
                    } else {
                        "(unnamed)".into()
                    },
                    classification: g("classification").into(),
                    can_open: a.get("can_open").and_then(|v| v.as_bool()),
                });
            }
        }
        out.push(CatalogTenant {
            tenant_id: s("tenant_id").into(),
            tenant_slug: if display_label(s("tenant_slug")) {
                s("tenant_slug").into()
            } else {
                String::new()
            },
            role: s("role").into(),
            assets,
            notice: Some(s("notice"))
                .filter(|n| sane_reason_code(n))
                .or(cut.then_some("CATALOG_TRUNCATED"))
                .unwrap_or("")
                .to_string(),
        });
    }
    out
}

/// Encrypts `file` (PDF) in the helper and uploads the ciphertext as a new version.
pub fn upload_with_helper(
    cfg: &HelperConfig,
    tenant: &str,
    asset: &str,
    file: &Path,
) -> Result<i64, String> {
    if !valid_uuid(tenant) || !valid_uuid(asset) {
        return Err(DEPENDENCY_UNAVAILABLE.into());
    }
    let obj = data_pool(
        cfg,
        &[
            "upload".into(),
            "--tenant".into(),
            tenant.into(),
            "--asset".into(),
            asset.into(),
            "--file".into(),
            file.into(),
        ],
    )?;
    match (
        obj.get("result").and_then(|v| v.as_str()),
        obj.get("version_seq").and_then(|v| v.as_i64()),
    ) {
        (Some("uploaded"), Some(v)) if v > 0 => Ok(v),
        _ => Err(DEPENDENCY_UNAVAILABLE.into()),
    }
}

/// Session/device-key bookkeeping after a helper run. A session the server rejected (or an
/// AUTH_REQUIRED end) is deleted; a returned session is stored unless a sign-out happened
/// meanwhile; the first DPoP key the helper ever returns becomes the device key.
fn keep_session(
    cfg: &HelperConfig,
    epoch: u64,
    session: Option<Zeroizing<String>>,
    rejected: bool,
    auth_required: bool,
) {
    let Some(s) = session else {
        if let Some(store) = &cfg.session
            && (rejected || auth_required)
        {
            store.clear();
        }
        return;
    };
    // Only a MISSING device key is filled from the session; a corrupt or unreadable
    // entry is left alone (the user gets DEVICE_KEY_CORRUPT and can rotate explicitly).
    if let Some(dev) = &cfg.device
        && dev.status() == KeyStatus::Missing
        && let Ok(v) = serde_json::from_str::<serde_json::Value>(&s)
        && !dev.save(&v["dpop_jwk"])
    {
        eprintln!("bbviewer: device key store unavailable");
    }
    if let Some(store) = &cfg.session {
        if rejected || auth_required {
            store.clear();
        }
        // A sign-out happened while this run went on: drop the returned session.
        let signed_out = cfg.session_epoch.load(Ordering::SeqCst) != epoch;
        if !signed_out && !store.save(&s) {
            eprintln!("bbviewer: session cache unavailable; next open will ask to sign in");
        }
    }
}

/// Result of a device enrollment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Enrollment {
    /// Registered; `state` is the control plane's device state (normally `pending`).
    /// `device_id`: the control-plane device UUID the administrator approves.
    Enrolled {
        state: String,
        device: String,
        device_id: String,
        /// Tenant the key was enrolled in (recorded for a later rotation warning).
        tenant: String,
    },
    Deny {
        reason_code: String,
    },
}

/// Runs `bbhelper enroll --file <file>`: registers this device's key in the file's tenant.
pub fn enroll_with_helper(cfg: &HelperConfig, file: &Path) -> Enrollment {
    let fail = |c: &str| Enrollment::Deny {
        reason_code: c.to_string(),
    };
    if let Some(code) = device_key_problem(cfg) {
        return fail(code);
    }
    let epoch = cfg.session_epoch.load(Ordering::SeqCst);
    let Ok(stdout) =
        run_helper_args(cfg, &["enroll".into(), "--file".into(), file.into()]).map(Zeroizing::new)
    else {
        return fail(DEPENDENCY_UNAVAILABLE);
    };
    if stdout.len() > 64 * 1024 {
        return fail(DEPENDENCY_UNAVAILABLE);
    }
    let Ok(mut v) = serde_json::from_slice::<serde_json::Value>(&stdout) else {
        return fail(DEPENDENCY_UNAVAILABLE);
    };
    let Some(obj) = v.as_object_mut() else {
        return fail(DEPENDENCY_UNAVAILABLE);
    };
    let session = obj.remove("session").and_then(|s| sanitize_session(&s));
    let rejected = obj.remove("session_rejected") == Some(serde_json::Value::Bool(true));
    let str_of = |k: &str| obj.get(k).and_then(|x| x.as_str()).unwrap_or("");
    let out = match str_of("result") {
        "enrolled" if sane_label(str_of("state")) => Enrollment::Enrolled {
            state: str_of("state").to_string(),
            device: Some(str_of("device"))
                .filter(|d| sane_label(d))
                .unwrap_or("")
                .to_string(),
            device_id: Some(str_of("device_id"))
                .filter(|d| d.len() == 36 && sane_label(d))
                .unwrap_or("")
                .to_string(),
            tenant: Some(str_of("tenant"))
                .filter(|d| d.len() == 36 && sane_label(d))
                .unwrap_or("")
                .to_string(),
        },
        "deny" if sane_reason_code(str_of("reason_code")) => fail(str_of("reason_code")),
        _ => fail(DEPENDENCY_UNAVAILABLE),
    };
    let auth_required =
        matches!(&out, Enrollment::Deny { reason_code } if reason_code == AUTH_REQUIRED);
    keep_session(cfg, epoch, session, rejected, auth_required);
    if let (Enrollment::Enrolled { tenant, .. }, Some(dev)) = (&out, &cfg.device)
        && !tenant.is_empty()
    {
        dev.add_tenant(tenant);
    }
    out
}

/// Deletes the cached session and invalidates any open still in flight, so a session it
/// returns later is not stored.
pub fn sign_out(cfg: &HelperConfig) {
    cfg.session_epoch.fetch_add(1, Ordering::SeqCst);
    if let Some(store) = &cfg.session {
        store.clear();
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

    #[test]
    fn catalog_keeps_up_to_the_helper_cap_and_flags_more() {
        let asset = |i: usize| serde_json::json!({"id": format!("a0a0a0a0-0000-4000-8000-{i:012}"), "name": "d", "classification": "internal"});
        let obj = |n: usize| {
            let v = serde_json::json!({"tenants": [{"tenant_id": "a1a1a1a1-0000-4000-8000-00000000000a", "role": "member",
                "assets": (0..n).map(asset).collect::<Vec<_>>()}]});
            v.as_object().unwrap().clone()
        };
        let t = parse_catalog(&obj(MAX_CATALOG_ASSETS));
        assert_eq!(
            t[0].assets.len(),
            MAX_CATALOG_ASSETS,
            "documents past the first page must stay openable"
        );
        assert!(t[0].notice.is_empty());
        let t = parse_catalog(&obj(MAX_CATALOG_ASSETS + 1));
        assert_eq!(t[0].assets.len(), MAX_CATALOG_ASSETS);
        assert_eq!(t[0].notice, "CATALOG_TRUNCATED");
    }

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
                content: b"%PDF-1.7 x".to_vec(),
                label: Label::default(),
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
            label: Label::default(),
        };
        assert!(!format!("{o:?}").contains("SECRET"));
    }

    #[test]
    fn watermark_labels_are_bounded() {
        let s = format!(
            r#"{{"decision":"allow","mime":"application/pdf","content_b64":"{}","viewer":{{"user":"alice@example.test","device":"AbC-_123xyz"}}}}"#,
            b64(b"%PDF-1.7 x")
        );
        let Outcome::Allow { label, .. } = parse_output(s.as_bytes(), 1 << 20) else {
            panic!()
        };
        assert_eq!(label.user, "alice@example.test");
        assert_eq!(label.device, "AbC-_123xyz");
        for bad in [r#""<img>""#, r#""a b""#, "5", r#""""#] {
            let long = format!("\"{}\"", "a".repeat(65));
            for b in [bad, long.as_str()] {
                let s = format!(
                    r#"{{"decision":"allow","mime":"application/pdf","content_b64":"{}","viewer":{{"user":{b},"device":{b}}}}}"#,
                    b64(b"%PDF-1.7 x")
                );
                let Outcome::Allow { label, .. } = parse_output(s.as_bytes(), 1 << 20) else {
                    panic!()
                };
                assert_eq!(label, Label::default(), "{b}");
            }
        }
    }
}
