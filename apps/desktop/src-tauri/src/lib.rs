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
}

impl Ctx {
    pub fn new(helper: Option<HelperConfig>, picker: Picker) -> Arc<Self> {
        Arc::new(Self {
            state: AppState::default(),
            helper,
            picker,
        })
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
    if let Some(store) = ctx.helper.as_ref().and_then(|h| h.session.as_ref()) {
        store.clear();
    }
    event("sign_out");
    Ok(())
}

/// Registers state and the command allowlist on any runtime (the real one in
/// `run`, Tauri's mock runtime in tests/ipc_acl.rs).
pub fn configure<R: Runtime>(builder: Builder<R>, ctx: Arc<Ctx>) -> Builder<R> {
    builder.manage(ctx).invoke_handler(tauri::generate_handler![
        get_state,
        take_document,
        pick_file,
        sign_out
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
        if session::KeyringStore::available() {
            cfg.session = Some(Arc::new(session::KeyringStore::new(
                session::KeyringStore::SERVICE,
                &ep,
                &client,
            )));
        }
    }
    cfg
}

pub fn run() {
    persistence::disable_core_dumps();
    let helper_cfg = helper::sidecar_path()
        .filter(|p| helper::check_helper_path(p).is_ok())
        .map(helper_config_from_env);
    let ctx = Ctx::new(helper_cfg, native_picker);
    let session_dir = persistence::session_data_dir();

    let app = configure(tauri::Builder::default(), ctx)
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
                #[cfg(not(windows))]
                let status = {
                    use capture::CaptureProtection;
                    capture::NoopCaptureProtection.apply()
                };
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
    let code = app.run_return(|_, _| {});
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
}
