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
pub mod settings;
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
    /// Picker for the PDF to upload (native dialog; injected in tests).
    pdf_picker: Picker,
    /// Picker for the CA bundle in the settings screen.
    ca_picker: Picker,
    /// Native yes/no confirmation (settings changes); injected in tests.
    confirm: Confirm,
    /// The sidecar, also usable before the app is configured (CA check).
    helper_path: Option<PathBuf>,
    restart_on_save: bool,
    /// Where `settings.json` lives (None: settings cannot be saved).
    settings_dir: Option<PathBuf>,
    /// The connection settings in force (None: not configured yet).
    settings: Option<settings::Settings>,
    /// CA certificate picked in the settings screen and vetted, not saved yet (native only).
    pending_ca: std::sync::Mutex<Option<(PathBuf, helper::CaInfo)>>,
    /// One settings confirmation at a time, with a growing pause after each refusal.
    save_gate: std::sync::Mutex<SaveGate>,
    /// The last catalog shown: uploads and Data Pool opens are limited to its entries.
    catalog: std::sync::Mutex<Vec<helper::CatalogTenant>>,
}

impl Ctx {
    pub fn new(helper: Option<HelperConfig>, picker: Picker) -> Arc<Self> {
        Self::with_config(helper, picker, native_pdf_picker, None, None)
    }

    pub fn with_config(
        helper: Option<HelperConfig>,
        picker: Picker,
        pdf_picker: Picker,
        settings_dir: Option<PathBuf>,
        settings: Option<settings::Settings>,
    ) -> Arc<Self> {
        Self::with_native(
            helper,
            Native {
                picker,
                pdf_picker,
                ca_picker: native_ca_picker,
                confirm: native_confirm,
                helper_path: None,
                restart_on_save: true,
            },
            settings_dir,
            settings,
        )
    }

    pub fn with_native(
        helper: Option<HelperConfig>,
        n: Native,
        settings_dir: Option<PathBuf>,
        settings: Option<settings::Settings>,
    ) -> Arc<Self> {
        let helper_path = n
            .helper_path
            .or_else(|| helper.as_ref().map(|h| h.path.clone()));
        Arc::new(Self {
            state: AppState::default(),
            helper,
            picker: n.picker,
            last_path: std::sync::Mutex::new(None),
            pdf_picker: n.pdf_picker,
            ca_picker: n.ca_picker,
            confirm: n.confirm,
            helper_path,
            restart_on_save: n.restart_on_save,
            settings_dir,
            settings,
            pending_ca: std::sync::Mutex::new(None),
            catalog: std::sync::Mutex::new(Vec::new()),
            save_gate: std::sync::Mutex::new(SaveGate::default()),
        })
    }

    /// Whether (tenant, asset) is an entry of the last catalog the user saw; `upload`
    /// additionally requires the owner/admin role there (the server decides either way).
    fn in_catalog(&self, tenant: &str, asset: &str, upload: bool) -> bool {
        self.catalog
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .any(|t| {
                t.tenant_id == tenant
                    && (!upload || matches!(t.role.as_str(), "owner" | "admin"))
                    && t.assets.iter().any(|a| a.id == asset)
            })
    }

    fn last_path(&self) -> Option<PathBuf> {
        self.last_path
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}

/// Rate limit for the settings confirmation: refused while a dialog is open, and after a
/// declined dialog for 2^n seconds (n = consecutive refusals, at most 64 s), so a
/// compromised WebView cannot flood the user with dialogs until one is clicked through.
#[derive(Debug, Default)]
pub struct SaveGate {
    open: bool,
    declines: u32,
    last: Option<std::time::Instant>,
}

impl SaveGate {
    pub fn try_begin(&mut self, now: std::time::Instant) -> Result<(), &'static str> {
        if self.open {
            return Err("busy");
        }
        if let (Some(t), d) = (self.last, self.declines)
            && d > 0
            && now.saturating_duration_since(t) < std::time::Duration::from_secs(1 << d.min(6))
        {
            return Err("rate_limited");
        }
        self.open = true;
        Ok(())
    }

    pub fn finish(&mut self, now: std::time::Instant, accepted: bool) {
        self.open = false;
        if accepted {
            self.declines = 0;
        } else {
            self.declines = self.declines.saturating_add(1);
        }
        self.last = Some(now);
    }
}

/// Native yes/no question (title, text); true only for an explicit "yes".
pub type Confirm = fn(&str, &str) -> bool;

/// Pickers and dialogs the native side uses (real ones in the app, stand-ins in tests).
pub struct Native {
    pub picker: Picker,
    pub pdf_picker: Picker,
    pub ca_picker: Picker,
    pub confirm: Confirm,
    pub helper_path: Option<PathBuf>,
    /// Restart the app after saving settings (false only in tests).
    pub restart_on_save: bool,
}

/// Native confirmation dialog (macOS: NSAlert; Windows: MessageBox; Linux: GTK).
pub fn native_confirm(title: &str, text: &str) -> bool {
    rfd::MessageDialog::new()
        .set_title(title)
        .set_description(text)
        .set_level(rfd::MessageLevel::Warning)
        .set_buttons(rfd::MessageButtons::YesNo)
        .show()
        == rfd::MessageDialogResult::Yes
}

/// PDF picker for uploads (native dialog).
pub fn native_pdf_picker() -> Option<PathBuf> {
    rfd::FileDialog::new()
        .add_filter("PDF document", &["pdf"])
        .set_title("Choose a PDF to protect and upload")
        .pick_file()
}

/// CA bundle picker for the settings screen.
pub fn native_ca_picker() -> Option<PathBuf> {
    rfd::FileDialog::new()
        .add_filter("CA certificate (PEM)", &["pem", "crt", "cer"])
        .set_title("Choose the BLACKBOX CA certificate")
        .pick_file()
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

/// Runs a Data Pool step on a worker thread and publishes its view.
fn spawn_step<R: Runtime>(
    app: AppHandle<R>,
    ctx: Arc<Ctx>,
    step: impl FnOnce(&Ctx) -> state::View + Send + 'static,
) {
    let Some(generation) = ctx.state.begin_open() else {
        let _ = app.emit_to(MAIN_WINDOW, STATE_EVENT, ());
        return;
    };
    let _ = app.emit_to(MAIN_WINDOW, STATE_EVENT, ());
    std::thread::spawn(move || {
        let view = step(&ctx);
        if ctx.state.finish_view(generation, view) {
            let _ = app.emit_to(MAIN_WINDOW, STATE_EVENT, ());
        }
    });
}

fn denied(code: &str) -> state::View {
    state::View::Denied {
        reason_code: code.to_string(),
    }
}

/// Signs in if needed and lists the tenants the user administers with their documents.
#[tauri::command]
fn load_catalog<R: Runtime>(
    app: AppHandle<R>,
    ctx: tauri::State<'_, Arc<Ctx>>,
    request: tauri::ipc::Request<'_>,
) -> Result<(), String> {
    ipc::no_args(request.body())?;
    spawn_step(app, ctx.inner().clone(), |ctx| {
        let Some(h) = ctx.helper.as_ref() else {
            return denied(helper::DEPENDENCY_UNAVAILABLE);
        };
        match helper::catalog_with_helper(h) {
            Ok(tenants) => {
                *ctx.catalog.lock().unwrap_or_else(|p| p.into_inner()) = tenants.clone();
                event(&format!("catalog {} tenant(s)", tenants.len()));
                state::View::Catalog { tenants }
            }
            Err(code) => denied(&code),
        }
    });
    Ok(())
}

/// Picks a PDF (native dialog; the path never reaches the WebView), encrypts it in the
/// helper and uploads the ciphertext as a new version of a catalog asset.
#[tauri::command]
fn upload_document<R: Runtime>(
    app: AppHandle<R>,
    ctx: tauri::State<'_, Arc<Ctx>>,
    request: tauri::ipc::Request<'_>,
) -> Result<(), String> {
    let (tenant, asset) = ipc::asset_args(request.body())?;
    if !ctx.in_catalog(&tenant, &asset, true) {
        return Err(ipc::INVALID_REQUEST.into());
    }
    let picker = ctx.pdf_picker;
    let ctx = ctx.inner().clone();
    std::thread::spawn(move || {
        let Some(file) = picker() else { return };
        spawn_step(app, ctx, move |ctx| {
            let Some(h) = ctx.helper.as_ref() else {
                return denied(helper::DEPENDENCY_UNAVAILABLE);
            };
            // A regular local file the user picked; the helper checks it is a PDF.
            if !file.is_absolute() || !file.is_file() {
                return denied(INVALID_PATH);
            }
            match helper::upload_with_helper(h, &tenant, &asset, &file) {
                Ok(v) => {
                    event("upload ok");
                    state::View::Uploaded {
                        asset_id: asset,
                        version_seq: v,
                    }
                }
                Err(code) => {
                    event(&format!("upload deny {code}"));
                    denied(&code)
                }
            }
        });
    });
    Ok(())
}

/// Opens the latest version of a catalog asset from the Data Pool.
#[tauri::command]
fn open_remote<R: Runtime>(
    app: AppHandle<R>,
    ctx: tauri::State<'_, Arc<Ctx>>,
    request: tauri::ipc::Request<'_>,
) -> Result<(), String> {
    let (tenant, asset) = ipc::asset_args(request.body())?;
    if !ctx.in_catalog(&tenant, &asset, false) {
        return Err(ipc::INVALID_REQUEST.into());
    }
    let ctx = ctx.inner().clone();
    let Some(generation) = ctx.state.begin_open() else {
        let _ = app.emit_to(MAIN_WINDOW, STATE_EVENT, ());
        return Ok(());
    };
    let _ = app.emit_to(MAIN_WINDOW, STATE_EVENT, ());
    std::thread::spawn(move || {
        let outcome = match ctx.helper.as_ref() {
            Some(h) => helper::open_remote_with_helper(h, &tenant, &asset),
            None => helper::deny(helper::DEPENDENCY_UNAVAILABLE),
        };
        match &outcome {
            Outcome::Allow { .. } => event("open remote allow"),
            Outcome::Deny { reason_code } => event(&format!("open remote deny {reason_code}")),
        }
        if ctx.state.finish_open(generation, outcome) {
            let _ = app.emit_to(MAIN_WINDOW, STATE_EVENT, ());
        }
    });
    Ok(())
}

/// Public connection settings for the settings screen (the CA path is shown by file name).
#[derive(serde::Serialize)]
struct SettingsView {
    configured: bool,
    control_url: String,
    gateway_url: String,
    auth_endpoint: String,
    token_endpoint: String,
    client_id: String,
    ca_file_name: String,
}

#[tauri::command]
fn get_settings(
    ctx: tauri::State<'_, Arc<Ctx>>,
    request: tauri::ipc::Request<'_>,
) -> Result<SettingsView, String> {
    ipc::no_args(request.body())?;
    let s = ctx.settings.clone();
    let pending = ctx
        .pending_ca
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone()
        .map(|(p, _)| p);
    let ca = pending.or_else(|| s.as_ref().map(|s| s.ca_file.clone()));
    let name = ca
        .as_ref()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    Ok(match s {
        Some(s) => SettingsView {
            configured: ctx.helper.is_some(),
            control_url: s.control_url,
            gateway_url: s.gateway_url,
            auth_endpoint: s.auth_endpoint,
            token_endpoint: s.token_endpoint,
            client_id: s.client_id,
            ca_file_name: name,
        },
        None => SettingsView {
            configured: false,
            control_url: String::new(),
            gateway_url: String::new(),
            auth_endpoint: String::new(),
            token_endpoint: String::new(),
            client_id: String::new(),
            ca_file_name: name,
        },
    })
}

/// Native CA picker. The file is vetted by the helper (exactly one self-signed CA that the
/// OS does not trust: a private deployment CA); returns its name and SHA-256 fingerprint.
#[tauri::command]
fn pick_ca_file(
    ctx: tauri::State<'_, Arc<Ctx>>,
    request: tauri::ipc::Request<'_>,
) -> Result<String, String> {
    ipc::no_args(request.body())?;
    let Some(p) = (ctx.ca_picker)() else {
        return Ok(String::new());
    };
    let hp = ctx
        .helper_path
        .clone()
        .ok_or_else(|| "helper".to_string())?;
    let info = helper::ca_check(&hp, &p)?;
    let name = p
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let shown = format!("{name} (SHA-256 {})", info.sha256);
    *ctx.pending_ca.lock().unwrap_or_else(|p| p.into_inner()) = Some((p, info));
    Ok(shown)
}

/// Text of the native confirmation for a settings change: every endpoint (changed ones as
/// old → new) and the CA certificate's subject and fingerprint.
pub fn settings_change_text(
    old: Option<&settings::Settings>,
    new: &settings::Settings,
    ca: &helper::CaInfo,
) -> String {
    let mut t = String::from("BLACKBOX will connect to:\n");
    let rows = [
        (
            "Control API",
            old.map(|o| o.control_url.clone()),
            &new.control_url,
        ),
        (
            "Key gateway",
            old.map(|o| o.gateway_url.clone()),
            &new.gateway_url,
        ),
        (
            "Sign-in (authorize)",
            old.map(|o| o.auth_endpoint.clone()),
            &new.auth_endpoint,
        ),
        (
            "Sign-in (token)",
            old.map(|o| o.token_endpoint.clone()),
            &new.token_endpoint,
        ),
        (
            "Client id",
            old.map(|o| o.client_id.clone()),
            &new.client_id,
        ),
    ];
    for (label, was, now) in rows {
        match was {
            Some(w) if w != *now => t.push_str(&format!("\n{label}: {w} → {now}")),
            _ => t.push_str(&format!("\n{label}: {now}")),
        }
    }
    t.push_str(&format!(
        "\n\nTrusted CA: {}\nSHA-256: {}\n\nOnly continue if your administrator gave you exactly these values.",
        ca.subject, ca.sha256
    ));
    t
}

/// Validates and stores the connection settings, then restarts the app so every part
/// (helper environment, keystore scope, login policy) uses them.
#[tauri::command]
fn save_settings<R: Runtime>(
    app: AppHandle<R>,
    ctx: tauri::State<'_, Arc<Ctx>>,
    request: tauri::ipc::Request<'_>,
) -> Result<(), String> {
    let [
        control_url,
        gateway_url,
        auth_endpoint,
        token_endpoint,
        client_id,
    ] = ipc::settings_args(request.body())?;
    let ca_file = ctx
        .pending_ca
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone()
        .map(|(p, _)| p)
        .or_else(|| ctx.settings.as_ref().map(|s| s.ca_file.clone()))
        .ok_or_else(|| "ca_file".to_string())?;
    // The CA is (re)vetted at save time, whichever file it is.
    let hp = ctx
        .helper_path
        .clone()
        .ok_or_else(|| "helper".to_string())?;
    let ca = helper::ca_check(&hp, &ca_file).map_err(|_| "ca_file".to_string())?;
    let s = settings::Settings {
        control_url,
        gateway_url,
        auth_endpoint,
        token_endpoint,
        client_id,
        ca_file,
        ca_sha256: ca.sha256.clone(),
    };
    s.validate().map_err(|f| f.to_string())?;
    // A changed endpoint or CA moves where tokens, device-key proofs and documents go: the
    // user confirms in a NATIVE dialog the WebView can neither draw nor click.
    let text = settings_change_text(ctx.settings.as_ref(), &s, &ca);
    let now = std::time::Instant::now;
    ctx.save_gate
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .try_begin(now())
        .map_err(str::to_string)?;
    let accepted = (ctx.confirm)("Confirm BLACKBOX connection settings", &text);
    ctx.save_gate
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .finish(now(), accepted);
    if !accepted {
        event("settings change declined");
        return Err("not_confirmed".to_string());
    }
    let dir = ctx
        .settings_dir
        .clone()
        .ok_or_else(|| "settings".to_string())?;
    s.save(&dir).map_err(|f| f.to_string())?;
    event("settings saved");
    if ctx.restart_on_save {
        app.restart()
    }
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
        enroll_device,
        load_catalog,
        upload_document,
        open_remote,
        get_settings,
        pick_ca_file,
        save_settings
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

/// The helper in use: a complete `BB_*` environment (development, CI) wins, then vetted
/// saved settings; with neither the app is unconfigured and never runs the helper (every
/// open fails closed and the settings screen comes first).
pub fn select_helper_config(
    sidecar: Option<PathBuf>,
    env_complete: bool,
    saved: Option<&settings::Settings>,
    audit: Option<&Path>,
) -> Option<HelperConfig> {
    let p = sidecar?;
    match (env_complete, saved) {
        (true, _) => Some(helper_config_from_env(p)),
        (false, Some(s)) => Some(helper_config(p, Some(s), audit)),
        (false, None) => None,
    }
}

/// Helper configuration for the real app. The helper reads its IdP/KAS settings from the
/// environment it inherits (BB_AUTH_ENDPOINT, BB_CLIENT_ID, ...); the viewer uses the same
/// two values to scope the login-URL policy and the keystore entry.
pub fn helper_config_from_env(path: PathBuf) -> HelperConfig {
    helper_config(path, None, None)
}

/// Helper configuration from the app's settings (or, when `s` is None, the inherited
/// `BB_*` environment). `audit_log` is where the helper appends its JSONL audit events.
pub fn helper_config(
    path: PathBuf,
    s: Option<&settings::Settings>,
    audit_log: Option<&Path>,
) -> HelperConfig {
    let mut cfg = HelperConfig::new(path);
    if let (Some(s), Some(a)) = (s, audit_log) {
        cfg.env = s.helper_env(a);
    }
    let ep = s
        .map(|s| s.auth_endpoint.clone())
        .unwrap_or_else(|| std::env::var("BB_AUTH_ENDPOINT").unwrap_or_default());
    let client = s
        .map(|s| s.client_id.clone())
        .unwrap_or_else(|| std::env::var("BB_CLIENT_ID").unwrap_or_default());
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
    // Connection settings: a complete BB_* environment (development) or settings.json in
    // the app's config directory (installed app; first-run screen). Without either, the
    // viewer starts on the settings screen and every open fails closed.
    let config_dir = settings::config_dir();
    let env_settings = settings::Settings::from_env();
    // Saved settings count only if their CA still passes ca-check with the confirmed
    // fingerprint (re-vetted on every start).
    let sidecar = helper::sidecar_path().filter(|p| helper::check_helper_path(p).is_ok());
    let saved = match (config_dir.as_deref(), sidecar.as_deref()) {
        (Some(d), Some(hp)) => {
            settings::Settings::load_vetted(d, |ca| helper::ca_check(hp, ca).map(|i| i.sha256))
        }
        _ => None,
    };
    let audit = config_dir.as_ref().map(|d| d.join("client-audit.jsonl"));
    let helper_cfg = select_helper_config(
        helper::sidecar_path().filter(|p| helper::check_helper_path(p).is_ok()),
        env_settings.is_some(),
        saved.as_ref(),
        audit.as_deref(),
    );
    let ctx = Ctx::with_native(
        helper_cfg,
        Native {
            picker: native_picker,
            pdf_picker: native_pdf_picker,
            ca_picker: native_ca_picker,
            confirm: native_confirm,
            helper_path: helper::sidecar_path().filter(|p| helper::check_helper_path(p).is_ok()),
            restart_on_save: true,
        },
        config_dir,
        env_settings.or(saved),
    );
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
    fn settings_confirmation_shows_old_to_new_and_the_ca_fingerprint() {
        let old = settings::Settings {
            control_url: "https://control.test".into(),
            gateway_url: "https://gw.test".into(),
            auth_endpoint: "https://idp.test/auth".into(),
            token_endpoint: "https://idp.test/token".into(),
            client_id: "bb-desktop".into(),
            ca_file: PathBuf::from("/ca.pem"),
            ca_sha256: String::new(),
        };
        let new = settings::Settings {
            gateway_url: "https://evil.test".into(),
            ..old.clone()
        };
        let ca = helper::CaInfo {
            sha256: "ab".repeat(32),
            subject: "CN=bb dev CA".into(),
        };
        let t = settings_change_text(Some(&old), &new, &ca);
        assert!(
            t.contains("Key gateway: https://gw.test → https://evil.test"),
            "{t}"
        );
        assert!(t.contains("Control API: https://control.test"));
        assert!(t.contains(&"ab".repeat(32)) && t.contains("CN=bb dev CA"));
    }

    #[test]
    fn settings_dialogs_are_one_at_a_time_and_back_off() {
        use std::time::{Duration, Instant};
        let t0 = Instant::now();
        let mut g = SaveGate::default();
        g.try_begin(t0).unwrap();
        assert_eq!(
            g.try_begin(t0),
            Err("busy"),
            "second dialog while one is open"
        );
        g.finish(t0, false);
        assert_eq!(
            g.try_begin(t0 + Duration::from_secs(1)),
            Err("rate_limited")
        );
        g.try_begin(t0 + Duration::from_secs(2)).unwrap();
        g.finish(t0 + Duration::from_secs(2), false);
        assert_eq!(
            g.try_begin(t0 + Duration::from_secs(5)),
            Err("rate_limited"),
            "pause grows"
        );
        g.try_begin(t0 + Duration::from_secs(6)).unwrap();
        g.finish(t0 + Duration::from_secs(6), true);
        g.try_begin(t0 + Duration::from_secs(6)).unwrap();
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
