//! BLACKBOX desktop viewer (DESKTOP-01..04, VIEW-01/03/04, WATER-01).
//!
//! Trust split: this process validates paths, runs the `bbhelper` sidecar and
//! shows its decision. All cryptography and authorization live in the helper.
//! The WebView gets four commands only (see capabilities/default.json) and
//! never supplies a filesystem path.

pub mod capture;
pub mod helper;
pub mod ipc;
pub mod path;
pub mod persistence;
pub mod session;
pub mod state;

use helper::{HelperConfig, Outcome};
use state::AppState;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tauri::{
    AppHandle, Builder, Emitter, Manager, Runtime, WebviewUrl, WebviewWindowBuilder, WindowEvent,
};

pub const INVALID_PATH: &str = "INVALID_PATH";
pub const STATE_EVENT: &str = "bb://state";
/// The only window the capability grants IPC to.
pub const MAIN_WINDOW: &str = "main";

/// Writes one fixed-vocabulary event line to stderr (never paths, tokens or
/// content). The release build has no console; CI redirects stderr to prove
/// the real WebView reached the commands (scripts/forensic-session.sh).
fn event(msg: &str) {
    eprintln!("bbviewer: {msg}");
}

/// Native file picker. Injected so tests never open a real dialog.
pub type Picker = fn() -> Option<PathBuf>;

/// Shared native state. The WebView can only reach it through the four
/// commands below.
pub struct Ctx {
    pub state: AppState,
    helper: Option<HelperConfig>,
    picker: Picker,
    /// Last validated file path (native side only; never sent to the WebView). Device
    /// enrollment uses its tenant.
    last_path: std::sync::Mutex<Option<PathBuf>>,
}

impl Ctx {
    pub fn new(helper: Option<HelperConfig>, picker: Picker) -> Arc<Self> {
        Arc::new(Self {
            state: AppState::default(),
            helper,
            picker,
            last_path: std::sync::Mutex::new(None),
        })
    }

    fn last_path(&self) -> Option<PathBuf> {
        self.last_path
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}

/// Real picker: native dialog, filtered to `.blackbox`.
pub fn native_picker() -> Option<PathBuf> {
    rfd::FileDialog::new()
        .add_filter("BLACKBOX file", &[path::EXTENSION])
        .set_title("Open BLACKBOX file")
        .pick_file()
}

/// Full open pipeline (pure apart from running the helper): validate, run the
/// helper, fail closed. The container is never opened for writing here.
pub fn open_pipeline(helper: Option<&HelperConfig>, raw: &Path) -> Outcome {
    let canonical = match path::validate_os_path(raw) {
        Ok(p) => p,
        Err(_) => return helper::deny(INVALID_PATH),
    };
    match helper {
        Some(cfg) => helper::open_with_helper(cfg, &canonical),
        None => helper::deny(helper::DEPENDENCY_UNAVAILABLE),
    }
}

fn start_open<R: Runtime>(app: &AppHandle<R>, raw: PathBuf) {
    let ctx = app.state::<Arc<Ctx>>().inner().clone();
    let Some(generation) = ctx.state.begin_open() else {
        let _ = app.emit_to(MAIN_WINDOW, STATE_EVENT, ());
        return;
    };
    let _ = app.emit_to(MAIN_WINDOW, STATE_EVENT, ());
    let app = app.clone();
    std::thread::spawn(move || {
        if let Ok(p) = path::validate_os_path(&raw) {
            *ctx.last_path.lock().unwrap_or_else(|p| p.into_inner()) = Some(p);
        }
        let outcome = open_pipeline(ctx.helper.as_ref(), &raw);
        match &outcome {
            Outcome::Allow { .. } => event("open allow"),
            Outcome::Deny { reason_code } => event(&format!("open deny {reason_code}")),
        }
        if ctx.state.finish_open(generation, outcome) {
            let _ = app.emit_to(MAIN_WINDOW, STATE_EVENT, ());
        }
    });
}

// Every command takes the raw request and validates its body strictly
// (ipc.rs); any malformed request gets the fixed error INVALID_REQUEST.

#[tauri::command]
fn get_state(
    ctx: tauri::State<'_, Arc<Ctx>>,
    request: tauri::ipc::Request<'_>,
) -> Result<state::ViewStateDto, String> {
    ipc::no_args(request.body())?;
    event("get_state");
    Ok(ctx.state.snapshot())
}

#[tauri::command]
fn take_document(
    ctx: tauri::State<'_, Arc<Ctx>>,
    request: tauri::ipc::Request<'_>,
) -> Result<tauri::ipc::Response, String> {
    let token = ipc::take_document_args(request.body())?;
    match ctx.state.take_document(&token) {
        Some(doc) => {
            event("take_document served");
            Ok(tauri::ipc::Response::new(doc))
        }
        None => {
            event("take_document unavailable");
            Err("unavailable".to_string())
        }
    }
}

#[tauri::command]
fn pick_file<R: Runtime>(
    app: AppHandle<R>,
    ctx: tauri::State<'_, Arc<Ctx>>,
    request: tauri::ipc::Request<'_>,
) -> Result<(), String> {
    ipc::no_args(request.body())?;
    // Native dialog on a worker thread; the WebView never sees the path.
    let picker = ctx.picker;
    std::thread::spawn(move || {
        if let Some(p) = picker() {
            start_open(&app, p);
        }
    });
    Ok(())
}

/// Deletes the cached login session from the OS keystore. The next open asks the user
/// to sign in again in the system browser (the IdP's own browser SSO session is not
/// ended by this; see docs/security/desktop-plaintext-leakage.md).
#[tauri::command]
fn sign_out(
    ctx: tauri::State<'_, Arc<Ctx>>,
    request: tauri::ipc::Request<'_>,
) -> Result<(), String> {
    ipc::no_args(request.body())?;
    if let Some(h) = ctx.helper.as_ref() {
        helper::sign_out(h);
    }
    event("sign_out");
    Ok(())
}

/// What "enroll" means for the view the user is looking at.
#[derive(Debug, PartialEq, Eq)]
pub enum EnrollStep {
    /// Enroll the current key.
    Enroll,
    /// Ask first: a rotation would replace a key enrolled in these tenants.
    Confirm(Vec<String>),
    /// Delete the key (and session) and enroll a new one.
    Rotate,
}

/// After a revoked device or a damaged key, enrolling means a NEW key; if the old key is
/// enrolled in tenants, the user confirms first (a new key needs approval in each).
pub fn enroll_step(view: &state::View, tenants: Vec<String>) -> EnrollStep {
    match view {
        state::View::ConfirmRotate { .. } => EnrollStep::Rotate,
        state::View::Denied { reason_code }
            if reason_code == "DEVICE_REVOKED" || reason_code == helper::DEVICE_KEY_CORRUPT =>
        {
            if tenants.is_empty() {
                EnrollStep::Rotate
            } else {
                EnrollStep::Confirm(tenants)
            }
        }
        _ => EnrollStep::Enroll,
    }
}

/// Registers this device's key with the control plane in the tenant of the last opened
/// file (`bbhelper enroll`). The result (normally "pending" until an administrator
/// approves the device) becomes the view state. No arguments: the WebView supplies no path.
#[tauri::command]
fn enroll_device<R: Runtime>(
    app: AppHandle<R>,
    ctx: tauri::State<'_, Arc<Ctx>>,
    request: tauri::ipc::Request<'_>,
) -> Result<(), String> {
    ipc::no_args(request.body())?;
    let ctx = ctx.inner().clone();
    // Rotation is decided natively from the state the user is looking at: after a revoked
    // device or a corrupt key entry, "enroll" means start over with a NEW device key (which
    // needs a new approval). Otherwise the existing key is enrolled.
    // If the key was enrolled in tenants, the user first sees which ones the rotation
    // affects (a new key must be approved again in each) and confirms with a second click.
    let tenants = ctx
        .helper
        .as_ref()
        .and_then(|h| h.device.as_ref())
        .map(|d| d.tenants())
        .unwrap_or_default();
    match enroll_step(&ctx.state.snapshot().view, tenants) {
        EnrollStep::Confirm(tenants) => {
            ctx.state.confirm_rotate(tenants);
            let _ = app.emit_to(MAIN_WINDOW, STATE_EVENT, ());
            return Ok(());
        }
        EnrollStep::Rotate => {
            if let Some(h) = ctx.helper.as_ref() {
                helper::rotate_device_key(h);
                event("device key rotated");
            }
        }
        EnrollStep::Enroll => {}
    }
    let Some(generation) = ctx.state.begin_open() else {
        let _ = app.emit_to(MAIN_WINDOW, STATE_EVENT, ());
        return Ok(());
    };
    let _ = app.emit_to(MAIN_WINDOW, STATE_EVENT, ());
    std::thread::spawn(move || {
        let result = match (ctx.helper.as_ref(), ctx.last_path()) {
            (Some(h), Some(p)) => helper::enroll_with_helper(h, &p),
            (None, _) => helper::Enrollment::Deny {
                reason_code: helper::DEPENDENCY_UNAVAILABLE.into(),
            },
            (_, None) => helper::Enrollment::Deny {
                reason_code: INVALID_PATH.into(),
            },
        };
        match &result {
            helper::Enrollment::Enrolled { state, .. } => event(&format!("enroll {state}")),
            helper::Enrollment::Deny { reason_code } => {
                event(&format!("enroll deny {reason_code}"))
            }
        }
        if ctx.state.finish_enroll(generation, result) {
            let _ = app.emit_to(MAIN_WINDOW, STATE_EVENT, ());
        }
    });
    Ok(())
}

/// Registers state and the command allowlist on any runtime (the real one in
/// `run`, Tauri's mock runtime in tests/ipc_acl.rs).
pub fn configure<R: Runtime>(builder: Builder<R>, ctx: Arc<Ctx>) -> Builder<R> {
    builder.manage(ctx).invoke_handler(tauri::generate_handler![
        get_state,
        take_document,
        pick_file,
        sign_out,
        enroll_device
    ])
}

/// Only the bundled app origin may load in the WebView.
pub fn is_local_url(u: &tauri::Url) -> bool {
    match (u.scheme(), u.host_str()) {
        ("tauri", Some("localhost")) => true,
        ("http" | "https", Some("tauri.localhost")) => true,
        ("http", Some("127.0.0.1")) if cfg!(debug_assertions) => u.port() == Some(5173),
        _ => false,
    }
}

/// Helper configuration for the real app. The helper reads its IdP/KAS settings from the
/// environment it inherits (BB_AUTH_ENDPOINT, BB_CLIENT_ID, ...); the viewer uses the same
/// two values to scope the login-URL policy and the keystore entry.
pub fn helper_config_from_env(path: PathBuf) -> HelperConfig {
    let mut cfg = HelperConfig::new(path);
    let ep = std::env::var("BB_AUTH_ENDPOINT").unwrap_or_default();
    let client = std::env::var("BB_CLIENT_ID").unwrap_or_default();
    if !ep.is_empty() && !client.is_empty() {
        cfg.login = Some(session::LoginPolicy {
            auth_endpoint: ep.clone(),
            client_id: client.clone(),
            opener: session::system_browser(),
        });
        if !session::KeyringStore::available() {
            // No keystore: refuse (DEVICE_KEY_UNAVAILABLE) instead of logging in with a
            // throw-away key on every open.
            cfg.device = Some(Arc::new(session::UnavailableKeyStore));
        } else {
            cfg.session = Some(Arc::new(session::KeyringStore::new(
                session::KeyringStore::SERVICE,
                &ep,
                &client,
            )));
            cfg.device = Some(Arc::new(session::KeyringDeviceKey::new(
                session::KeyringDeviceKey::SERVICE,
                &ep,
                &client,
            )));
        }
    }
    cfg
}

/// Fixed text printed for any panic. The payload and location are never printed: a panic
/// message can carry document bytes, paths or tokens that were in a formatted value.
pub const PANIC_TEXT: &str =
    "bbviewer: internal error; the viewer stopped (no details are recorded)";

/// Replaces the default panic hook (which prints the payload) with one that prints only
/// [`PANIC_TEXT`] and, when `dialog` is set, shows it in a native message box. Release
/// builds then abort (`panic = "abort"`): no unwinding, no core file (RLIMIT_CORE 0).
pub fn install_panic_hook(dialog: bool) {
    std::panic::set_hook(Box::new(move |_info| {
        eprintln!("{PANIC_TEXT}");
        if dialog {
            let _ = rfd::MessageDialog::new()
                .set_title("BLACKBOX Viewer")
                .set_description("The viewer hit an internal error and stopped. Nothing was saved.")
                .set_level(rfd::MessageLevel::Error)
                .show();
        }
    }));
}

/// Windows/Linux: a second launch (e.g. double-clicking another .blackbox file) hands its
/// argv to the running instance, which opens the file and focuses its window; the second
/// process exits. macOS needs nothing: LaunchServices keeps one instance per app.
fn single_instance(b: Builder<tauri::Wry>) -> Builder<tauri::Wry> {
    #[cfg(any(windows, target_os = "linux"))]
    {
        b.plugin(tauri_plugin_single_instance::init(|app, argv, _cwd| {
            if let Some(w) = app.get_webview_window(MAIN_WINDOW) {
                let _ = w.unminimize();
                let _ = w.set_focus();
            }
            if let Some(a) = path::file_args(argv, 1).into_iter().next() {
                start_open(app, PathBuf::from(a));
            }
        }))
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        b
    }
}

/// Converts a file URL from the OS "open with" event (macOS) into a path.
pub fn opened_url_path(u: &tauri::Url) -> Option<PathBuf> {
    (u.scheme() == "file")
        .then(|| u.to_file_path().ok())
        .flatten()
}

pub fn run() {
    install_panic_hook(true);
    persistence::disable_core_dumps();
    let helper_cfg = helper::sidecar_path()
        .filter(|p| helper::check_helper_path(p).is_ok())
        .map(helper_config_from_env);
    let ctx = Ctx::new(helper_cfg, native_picker);
    let session_dir = persistence::session_data_dir();

    let app = configure(single_instance(tauri::Builder::default()), ctx)
        .setup({
            let session_dir = session_dir.clone();
            move |app| {
                persistence::harden_process();
                let mut b = WebviewWindowBuilder::new(
                    app,
                    MAIN_WINDOW,
                    WebviewUrl::App("index.html".into()),
                )
                .title("BLACKBOX Viewer")
                .inner_size(1000.0, 760.0)
                .min_inner_size(480.0, 360.0)
                .devtools(cfg!(debug_assertions))
                .incognito(true)
                .general_autofill_enabled(false)
                .browser_extensions_enabled(false)
                .on_navigation(is_local_url)
                .on_new_window(|_, _| tauri::webview::NewWindowResponse::Deny)
                .on_download(|_, _| false);
                if let Some(dir) = &session_dir {
                    b = b.data_directory(dir.clone());
                }
                #[cfg(windows)]
                {
                    b = b.additional_browser_args(persistence::WEBVIEW2_ARGS);
                }
                let window = b.build()?;

                #[cfg(windows)]
                let status = {
                    use capture::CaptureProtection;
                    match window.hwnd() {
                        Ok(h) => capture::WindowsCaptureProtection::new(h).apply(),
                        Err(_) => capture::CaptureStatus::Failed,
                    }
                };
                #[cfg(target_os = "macos")]
                let status = {
                    use capture::CaptureProtection;
                    match window.ns_window() {
                        Ok(w) => capture::MacCaptureProtection::new(w).apply(),
                        Err(_) => capture::CaptureStatus::Failed,
                    }
                };
                #[cfg(not(any(windows, target_os = "macos")))]
                let status = {
                    use capture::CaptureProtection;
                    capture::NoopCaptureProtection.apply()
                };
                event(&format!(
                    "capture {}",
                    serde_json::to_string(&status)
                        .unwrap_or_default()
                        .trim_matches('"')
                ));
                app.state::<Arc<Ctx>>().state.set_capture(status);
                persistence::harden_webview(&window);

                let handle = app.handle().clone();
                window.on_window_event(move |e| {
                    if let WindowEvent::DragDrop(tauri::DragDropEvent::Drop { paths, .. }) = e {
                        // One file per drop; extra files are ignored.
                        if let Some(p) = paths.first() {
                            start_open(&handle, p.clone());
                        }
                    }
                });

                for a in path::file_args(std::env::args(), 1) {
                    start_open(app.handle(), PathBuf::from(a));
                }
                Ok(())
            }
        })
        .build(tauri::generate_context!())
        .expect("failed to build BLACKBOX viewer");

    // run_return: the event loop and the WebView2 controller are torn down
    // before we wipe, so the browser processes can release the per-run folder.
    // macOS delivers "open with" / double-click on a .blackbox file to the RUNNING app as an
    // Opened event (also at launch), not as argv. Windows/Linux pass the path in argv; a
    // second launch is forwarded to this instance by the single-instance plugin.
    let code = app.run_return(|_h, _e| {
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        if let tauri::RunEvent::Opened { urls } = _e
            && let Some(p) = urls.iter().find_map(opened_url_path)
        {
            start_open(_h, p);
        }
    });
    if persistence::wipe_session_dir(session_dir.as_deref(), persistence::WIPE_TIMEOUT) {
        event("session wipe ok");
    } else {
        event("session wipe failed");
    }
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_app_origin_is_navigable() {
        let ok = [
            "tauri://localhost/index.html",
            "http://tauri.localhost/",
            "https://tauri.localhost/x",
        ];
        let bad = [
            "https://example.com/",
            "http://tauri.localhost.evil.com/",
            "file:///C:/x.html",
            "data:text/html,x",
            "javascript:alert(1)",
            "http://127.0.0.1:8080/",
        ];
        for u in ok {
            assert!(is_local_url(&tauri::Url::parse(u).unwrap()), "{u}");
        }
        for u in bad {
            assert!(!is_local_url(&tauri::Url::parse(u).unwrap()), "{u}");
        }
    }

    #[test]
    fn pipeline_without_helper_denies() {
        let d = std::env::temp_dir().join(format!("bbpipe-{}", state::random_hex(8)));
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("x.blackbox");
        std::fs::write(&f, b"c").unwrap();
        assert_eq!(
            open_pipeline(None, &f),
            helper::deny(helper::DEPENDENCY_UNAVAILABLE)
        );
        assert_eq!(
            open_pipeline(None, Path::new("relative.blackbox")),
            helper::deny(INVALID_PATH)
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn rotation_is_confirmed_when_other_tenants_use_the_key() {
        let revoked = state::View::Denied {
            reason_code: "DEVICE_REVOKED".into(),
        };
        let t = vec!["a1a1a1a1-0000-4000-8000-00000000000a".to_string()];
        assert_eq!(
            enroll_step(&revoked, t.clone()),
            EnrollStep::Confirm(t.clone())
        );
        assert_eq!(enroll_step(&revoked, vec![]), EnrollStep::Rotate);
        assert_eq!(
            enroll_step(
                &state::View::ConfirmRotate { tenants: t.clone() },
                t.clone()
            ),
            EnrollStep::Rotate
        );
        let not_enrolled = state::View::Denied {
            reason_code: "DEVICE_NOT_ENROLLED".into(),
        };
        assert_eq!(enroll_step(&not_enrolled, t), EnrollStep::Enroll);
    }

    #[test]
    fn open_with_urls_become_paths() {
        let base = if cfg!(windows) {
            "file:///C:/d/"
        } else {
            "file:///d/"
        };
        let u = tauri::Url::parse(&format!("{base}x%20y.blackbox")).unwrap();
        let p = opened_url_path(&u).unwrap();
        assert!(p.ends_with("x y.blackbox"), "{p:?}");
        for bad in ["https://example.test/x.blackbox", "data:text/plain,x"] {
            assert!(
                opened_url_path(&tauri::Url::parse(bad).unwrap()).is_none(),
                "{bad}"
            );
        }
    }
}
