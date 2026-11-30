//! DESKTOP-01: untrusted web content cannot call privileged native commands.
//!
//! These tests drive Tauri's own IPC entry point (`Webview::on_message`, the
//! function the WebView's IPC protocol handler calls) on the mock runtime, with
//! the app's real compiled ACL (`generate_context!` embeds
//! capabilities/default.json and the app manifest from build.rs) and the app's
//! real command handlers (`blackbox_viewer_lib::configure`). They exercise:
//!   - origin checks (local app origin vs remote / file / data / dev-port URLs),
//!   - window-label checks (only `main` is granted),
//!   - the per-launch invoke key (injected into the main frame only, so a
//!     same-origin iframe or foreign script without it gets no response),
//!   - unknown app commands and core plugin commands not in the allowlist,
//!   - malformed arguments on every granted command.
//!
//! What they do NOT exercise: the WebView engine itself (that it sends a
//! truthful Origin header per frame, that CSP blocks frames). That part is the
//! WebView2/WKWebView's job and is covered only by config tests + upstream.

use blackbox_viewer_lib::session::SessionStore;
use blackbox_viewer_lib::{Ctx, MAIN_WINDOW, configure};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::Duration;
use tauri::ipc::{CallbackFn, InvokeBody, InvokeResponseBody};
use tauri::test::{INVOKE_KEY, MockRuntime, get_ipc_response, mock_builder};
use tauri::webview::InvokeRequest;
use tauri::{App, WebviewUrl, WebviewWindow, WebviewWindowBuilder};

const T: &str = "a1a1a1a1-0000-4000-8000-00000000000a";
const A: &str = "c3c3c3c3-0000-4000-8000-00000000000c";

/// Counts how often the native picker ran (i.e. `pick_file` really executed).
static PICKS: AtomicUsize = AtomicUsize::new(0);
fn counting_picker() -> Option<std::path::PathBuf> {
    PICKS.fetch_add(1, Ordering::SeqCst);
    None
}
/// Picker for tests where `pick_file` must never execute (own counter, so
/// tests running in parallel do not interfere).
static FORBIDDEN_PICKS: AtomicUsize = AtomicUsize::new(0);
fn forbidden_picker() -> Option<std::path::PathBuf> {
    FORBIDDEN_PICKS.fetch_add(1, Ordering::SeqCst);
    None
}

fn app() -> App<MockRuntime> {
    app_with(counting_picker)
}

fn app_with(picker: blackbox_viewer_lib::Picker) -> App<MockRuntime> {
    // No helper: any open would deny DEPENDENCY_UNAVAILABLE.
    build(Ctx::new(None, picker))
}

// The only generate_context! call: on macOS it embeds Info.plist, so a second
// expansion in this binary would define the embedded symbol twice.
fn build(ctx: std::sync::Arc<Ctx>) -> App<MockRuntime> {
    configure(mock_builder(), ctx)
        .build(tauri::generate_context!())
        .expect("mock app")
}

fn window(app: &App<MockRuntime>, label: &str) -> WebviewWindow<MockRuntime> {
    WebviewWindowBuilder::new(app, label, WebviewUrl::App("index.html".into()))
        .build()
        .expect("window")
}

/// The origin the app's own page has in a release build on this platform.
fn local_origin() -> &'static str {
    if cfg!(windows) {
        "http://tauri.localhost"
    } else {
        "tauri://localhost"
    }
}

fn req(cmd: &str, url: &str, body: Value, key: &str) -> InvokeRequest {
    InvokeRequest {
        cmd: cmd.into(),
        callback: CallbackFn(0),
        error: CallbackFn(1),
        url: url.parse().unwrap(),
        body: InvokeBody::Json(body),
        headers: Default::default(),
        invoke_key: key.into(),
    }
}

fn call(
    w: &WebviewWindow<MockRuntime>,
    cmd: &str,
    url: &str,
    body: Value,
) -> Result<InvokeResponseBody, Value> {
    get_ipc_response(w, req(cmd, url, body, INVOKE_KEY))
}

fn json_ok(r: Result<InvokeResponseBody, Value>) -> Value {
    r.expect("expected success").deserialize::<Value>().unwrap()
}

fn assert_acl_denied(r: Result<InvokeResponseBody, Value>, what: &str) {
    match r {
        Ok(_) => panic!("{what}: command was allowed"),
        Err(e) => {
            let s = e.to_string();
            println!("{what}: rejected: {s}");
            // Debug builds explain the ACL refusal; release builds say "not allowed by ACL".
            assert!(
                s.contains("not allowed") || s.contains("not found"),
                "{what}: unexpected rejection {s}"
            );
        }
    }
}

#[test]
fn local_main_window_can_call_the_three_commands() {
    let app = app();
    let w = window(&app, MAIN_WINDOW);
    let st = json_ok(call(&w, "get_state", local_origin(), json!({})));
    assert_eq!(st["status"], "idle");
    assert_eq!(st["capture"], "unsupported");

    // Granted, well-formed, but no document is waiting: fixed error, no data.
    let r = call(
        &w,
        "take_document",
        local_origin(),
        json!({"token": "0".repeat(32)}),
    );
    assert_eq!(r.unwrap_err(), json!("unavailable"));

    let before = PICKS.load(Ordering::SeqCst);
    assert!(call(&w, "pick_file", local_origin(), json!({})).is_ok());
    // The picker runs on a worker thread.
    for _ in 0..200 {
        if PICKS.load(Ordering::SeqCst) > before {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        PICKS.load(Ordering::SeqCst) > before,
        "pick_file did not run"
    );
}

#[test]
fn remote_and_foreign_origins_cannot_call_any_command() {
    let app = app_with(forbidden_picker);
    let w = window(&app, MAIN_WINDOW);
    let origins = [
        "https://evil.example/",
        "http://evil.example/index.html",
        "https://tauri.localhost.evil.example/",
        "http://localhost/",
        "http://127.0.0.1:8080/",
        "file:///C:/Users/Public/x.html",
        "file:///tmp/x.html",
        "data:text/html,<script>1</script>",
        "blob:https://evil.example/0b4f",
    ];
    for o in origins {
        for (cmd, body) in [
            ("get_state", json!({})),
            ("take_document", json!({"token": "0".repeat(32)})),
            ("pick_file", json!({})),
            ("sign_out", json!({})),
            ("enroll_device", json!({})),
            ("load_catalog", json!({})),
            ("get_settings", json!({})),
            ("pick_ca_file", json!({})),
            ("upload_document", json!({"tenant_id": T, "asset_id": A})),
            ("open_remote", json!({"tenant_id": T, "asset_id": A})),
        ] {
            assert_acl_denied(call(&w, cmd, o, body), &format!("{cmd} from {o}"));
        }
    }
}

#[test]
fn other_windows_get_no_ipc() {
    let app = app_with(forbidden_picker);
    let _main = window(&app, MAIN_WINDOW);
    let other = window(&app, "popup");
    for cmd in [
        "get_state",
        "take_document",
        "pick_file",
        "sign_out",
        "enroll_device",
        "load_catalog",
        "get_settings",
        "pick_ca_file",
    ] {
        assert_acl_denied(
            call(&other, cmd, local_origin(), json!({})),
            &format!("{cmd} from window 'popup'"),
        );
    }
}

#[test]
fn unknown_and_plugin_commands_are_rejected() {
    let app = app_with(forbidden_picker);
    let w = window(&app, MAIN_WINDOW);
    let cmds = [
        "read_file",
        "open",
        "eval",
        "GET_STATE",
        "get_state ",
        "take_document\u{0}",
        "plugin:fs|read_file",
        "plugin:shell|open",
        "plugin:http|fetch",
        "plugin:dialog|open",
        "plugin:event|emit",
        "plugin:event|emit_to",
        "plugin:app|version",
        "plugin:window|close",
        "plugin:window|set_content_protected",
        "plugin:webview|create_webview_window",
        "plugin:webview|internal_toggle_devtools",
        "plugin:path|resolve_directory",
        "plugin:resources|close",
        "plugin:menu|new",
        "plugin:tray|new",
        "plugin:image|from_path",
        "plugin:opener|open_url",
    ];
    for c in cmds {
        assert_acl_denied(call(&w, c, local_origin(), json!({})), c);
    }
}

#[test]
fn malformed_arguments_are_rejected_with_fixed_error() {
    let app = app_with(forbidden_picker);
    let w = window(&app, MAIN_WINDOW);
    let invalid = json!("INVALID_REQUEST");

    for body in [
        json!({"x": 1}),
        json!(null),
        json!([]),
        json!("s"),
        json!({"pad": "a".repeat(300)}),
    ] {
        assert_eq!(
            call(&w, "get_state", local_origin(), body.clone()).unwrap_err(),
            invalid,
            "get_state {body}"
        );
        assert_eq!(
            call(&w, "pick_file", local_origin(), body.clone()).unwrap_err(),
            invalid,
            "pick_file {body}"
        );
        assert_eq!(
            call(&w, "sign_out", local_origin(), body.clone()).unwrap_err(),
            invalid,
            "sign_out {body}"
        );
    }
    for body in [
        json!({}),
        json!({"token": 1}),
        json!({"token": null}),
        json!({"token": "ZZ"}),
        json!({"token": "0".repeat(32), "path": "C:\\Windows\\win.ini"}),
        json!({"token": "../../../../etc/passwd"}),
        json!({"token": "A".repeat(32)}),
        json!({"token": "0".repeat(100_000)}),
    ] {
        assert_eq!(
            call(&w, "take_document", local_origin(), body.clone()).unwrap_err(),
            invalid,
            "take_document {body}"
        );
    }
    // Raw (binary) bodies are never accepted.
    let mut r = req("take_document", local_origin(), json!({}), INVOKE_KEY);
    r.body = InvokeBody::Raw(b"{\"token\":\"00000000000000000000000000000000\"}".to_vec());
    assert_eq!(get_ipc_response(&w, r).unwrap_err(), invalid);
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(
        FORBIDDEN_PICKS.load(Ordering::SeqCst),
        0,
        "a malformed pick_file must not run"
    );
}

/// A frame without the per-launch invoke key (any iframe, since Tauri injects
/// the key into the main frame only) gets no response at all, and the command
/// does not run, even with a local origin and a granted command.
#[test]
fn requests_without_the_invoke_key_are_dropped() {
    let app = app_with(forbidden_picker);
    let w = window(&app, MAIN_WINDOW);

    for key in ["", "wrong", "__TAURI_INVOKE_KEY__"] {
        for cmd in [
            "get_state",
            "pick_file",
            "sign_out",
            "enroll_device",
            "load_catalog",
        ] {
            let (tx, rx) = mpsc::channel();
            w.as_ref().clone().on_message(
                req(cmd, local_origin(), json!({}), key),
                Box::new(move |_, _, resp, _, _| {
                    let _ = tx.send(matches!(resp, tauri::ipc::InvokeResponse::Ok(_)));
                }),
            );
            // Dropped means: no response within the window.
            if let Ok(ok) = rx.recv_timeout(Duration::from_millis(300)) {
                panic!("{cmd} with key {key:?} got a response (ok={ok})");
            }
        }
    }
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(
        FORBIDDEN_PICKS.load(Ordering::SeqCst),
        0,
        "keyless pick_file must not run"
    );
}

/// Session store that records clears (sign_out must reach the OS keystore entry).
#[derive(Default)]
struct RecStore {
    value: std::sync::Mutex<Option<String>>,
}
impl SessionStore for RecStore {
    fn load(&self) -> Option<zeroize::Zeroizing<String>> {
        self.value
            .lock()
            .unwrap()
            .clone()
            .map(zeroize::Zeroizing::new)
    }
    fn save(&self, s: &str) -> bool {
        *self.value.lock().unwrap() = Some(s.into());
        true
    }
    fn clear(&self) {
        *self.value.lock().unwrap() = None;
    }
}

#[test]
fn sign_out_deletes_the_cached_session() {
    let store = std::sync::Arc::new(RecStore::default());
    store.save("cached");
    let mut cfg =
        blackbox_viewer_lib::helper::HelperConfig::new(std::path::PathBuf::from("/nonexistent"));
    cfg.session = Some(store.clone());
    let app = build(Ctx::new(Some(cfg), forbidden_picker));
    let w = window(&app, MAIN_WINDOW);
    // Malformed request: refused, session kept.
    assert!(call(&w, "sign_out", local_origin(), json!({"x": 1})).is_err());
    assert!(store.load().is_some());
    // Foreign origin: ACL refuses, session kept.
    assert_acl_denied(
        call(&w, "sign_out", "https://evil.example", json!({})),
        "sign_out remote",
    );
    assert!(store.load().is_some());
    assert!(call(&w, "sign_out", local_origin(), json!({})).is_ok());
    assert!(
        store.load().is_none(),
        "sign_out must clear the keystore entry"
    );
}

/// PDF picker that must never run for an asset outside the catalog.
static PDF_PICKS: AtomicUsize = AtomicUsize::new(0);
fn pdf_picker() -> Option<std::path::PathBuf> {
    PDF_PICKS.fetch_add(1, Ordering::SeqCst);
    None
}

/// Upload and Data Pool open accept only (tenant, asset) pairs from the catalog the native
/// side loaded; with no catalog every id is refused before any dialog or helper run, and
/// the WebView can never pass a path or settings it was not given.
#[test]
fn data_pool_commands_need_catalog_entries_and_exact_args() {
    let app = build(Ctx::with_config(
        None,
        forbidden_picker,
        pdf_picker,
        None,
        None,
    ));
    let w = window(&app, MAIN_WINDOW);
    for cmd in ["upload_document", "open_remote"] {
        let e = call(
            &w,
            cmd,
            local_origin(),
            json!({"tenant_id": T, "asset_id": A}),
        )
        .unwrap_err();
        assert_eq!(e, json!("INVALID_REQUEST"), "{cmd} outside the catalog");
        for bad in [
            json!({"tenant_id": T, "asset_id": A, "path": "/etc/passwd"}),
            json!({"tenant_id": T}),
            json!({"tenant_id": "x", "asset_id": A}),
        ] {
            assert_eq!(
                call(&w, cmd, local_origin(), bad.clone()).unwrap_err(),
                json!("INVALID_REQUEST"),
                "{cmd} {bad}"
            );
        }
    }
    assert_eq!(
        PDF_PICKS.load(Ordering::SeqCst),
        0,
        "PDF picker ran for a refused request"
    );
    // Settings: unconfigured view; a save without a CA bundle and with a smuggled path is refused.
    let v = json_ok(call(&w, "get_settings", local_origin(), json!({})));
    assert_eq!(v["configured"], false);
    let s = json!({"control_url": "https://a", "gateway_url": "https://b", "auth_endpoint": "https://c/x",
        "token_endpoint": "https://c/y", "client_id": "bb-desktop", "ca_file": "/tmp/evil.pem"});
    assert_eq!(
        call(&w, "save_settings", local_origin(), s).unwrap_err(),
        json!("INVALID_REQUEST")
    );
    let s = json!({"control_url": "https://a", "gateway_url": "https://b", "auth_endpoint": "https://c/x",
        "token_endpoint": "https://c/y", "client_id": "bb-desktop"});
    assert!(
        call(&w, "save_settings", local_origin(), s).is_err(),
        "saved without a CA bundle"
    );
}

fn fake_helper() -> std::path::PathBuf {
    let profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .parent()
        .unwrap()
        .join(profile)
        .join("examples")
        .join(format!("fake_bbhelper{}", std::env::consts::EXE_SUFFIX))
}
fn good_ca() -> Option<std::path::PathBuf> {
    Some(std::env::temp_dir().join("good-ca.pem"))
}
fn bundle_ca() -> Option<std::path::PathBuf> {
    Some(std::env::temp_dir().join("bundle.pem"))
}
static CONFIRMS: AtomicUsize = AtomicUsize::new(0);
fn decline(_: &str, text: &str) -> bool {
    assert!(
        text.contains("https://new-control.test") && text.contains("SHA-256"),
        "{text}"
    );
    CONFIRMS.fetch_add(1, Ordering::SeqCst);
    false
}

/// Settings changes: the CA is vetted by the helper (a bundle is refused with its reason),
/// and nothing is saved unless the user confirms in a NATIVE dialog.
#[test]
fn settings_need_a_vetted_ca_and_native_confirmation() {
    let dir = std::env::temp_dir().join(format!(
        "bbset-{}",
        blackbox_viewer_lib::state::random_hex(6)
    ));
    let mk = |ca: blackbox_viewer_lib::Picker| {
        Ctx::with_native(
            None,
            blackbox_viewer_lib::Native {
                picker: forbidden_picker,
                pdf_picker,
                ca_picker: ca,
                confirm: decline,
                helper_path: Some(fake_helper()),
                restart_on_save: false,
            },
            Some(dir.clone()),
            None,
        )
    };
    let app = build(mk(bundle_ca));
    let w = window(&app, MAIN_WINDOW);
    let e = call(&w, "pick_ca_file", local_origin(), json!({})).unwrap_err();
    assert!(e.to_string().contains("exactly one certificate"), "{e}");
    drop(w);
    drop(app);

    std::fs::write(good_ca().unwrap(), b"-----BEGIN CERTIFICATE-----\n").unwrap();
    let app = build(mk(good_ca));
    let w = window(&app, MAIN_WINDOW);
    let shown = json_ok(call(&w, "pick_ca_file", local_origin(), json!({})));
    assert!(
        shown.as_str().unwrap().contains(&"ab".repeat(32)),
        "{shown}"
    );
    let s = json!({"control_url": "https://new-control.test", "gateway_url": "https://gw.test", "auth_endpoint": "https://idp.test/auth",
        "token_endpoint": "https://idp.test/token", "client_id": "bb-desktop"});
    let e = call(&w, "save_settings", local_origin(), s).unwrap_err();
    assert_eq!(e, json!("not_confirmed"));
    assert_eq!(
        CONFIRMS.load(Ordering::SeqCst),
        1,
        "the native confirmation was not shown"
    );
    assert!(
        !dir.join("settings.json").exists(),
        "settings saved without confirmation"
    );
}

static PDF_PICKS2: AtomicUsize = AtomicUsize::new(0);
fn pdf_picker2() -> Option<std::path::PathBuf> {
    PDF_PICKS2.fetch_add(1, Ordering::SeqCst);
    None
}

/// A member/guest entry of the catalog can be opened but not uploaded to: the native side
/// refuses the upload before the PDF dialog, whatever the WebView sends.
#[test]
fn upload_is_refused_for_view_only_catalog_entries() {
    let mut h = blackbox_viewer_lib::helper::HelperConfig::new(fake_helper());
    h.timeout = Duration::from_secs(5);
    let app = build(Ctx::with_config(
        Some(h),
        forbidden_picker,
        pdf_picker2,
        None,
        None,
    ));
    let w = window(&app, MAIN_WINDOW);
    assert!(call(&w, "load_catalog", local_origin(), json!({})).is_ok());
    let mut loaded = false;
    for _ in 0..100 {
        if json_ok(call(&w, "get_state", local_origin(), json!({})))["status"] == "catalog" {
            loaded = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(loaded, "catalog not loaded");
    let member = json!({"tenant_id": "b2b2b2b2-0000-4000-8000-00000000000b", "asset_id": "e7e7e7e7-0000-4000-8000-00000000000e"});
    assert_eq!(
        call(&w, "upload_document", local_origin(), member.clone()).unwrap_err(),
        json!("INVALID_REQUEST")
    );
    assert!(
        call(&w, "open_remote", local_origin(), member).is_ok(),
        "a member may open"
    );
    let admin = json!({"tenant_id": T, "asset_id": A});
    assert!(
        call(&w, "upload_document", local_origin(), admin).is_ok(),
        "an admin may upload"
    );
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(
        PDF_PICKS2.load(Ordering::SeqCst),
        1,
        "only the admin upload reached the PDF dialog"
    );
}
