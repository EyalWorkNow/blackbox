//! DESKTOP-PRODUCT: device key handling, enrollment, distinct denial codes and crash
//! output, through the real helper-process plumbing (examples/fake_bbhelper.rs).

use blackbox_viewer_lib::helper::{self, Enrollment, HelperConfig, Outcome};
use blackbox_viewer_lib::open_pipeline;
use blackbox_viewer_lib::session::{DeviceKeyStore, KeyStatus, SessionStore, sanitize_device_key};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use zeroize::Zeroizing;

fn example(name: &str) -> PathBuf {
    let profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    let p = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .parent()
        .unwrap()
        .join(profile)
        .join("examples")
        .join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
    assert!(p.is_file(), "example not built at {}", p.display());
    p
}

#[derive(Default)]
struct Mem(Mutex<Option<String>>);
impl SessionStore for Mem {
    fn load(&self) -> Option<Zeroizing<String>> {
        self.0.lock().unwrap().clone().map(Zeroizing::new)
    }
    fn save(&self, s: &str) -> bool {
        *self.0.lock().unwrap() = Some(s.to_string());
        true
    }
    fn clear(&self) {
        *self.0.lock().unwrap() = None;
    }
}
#[derive(Default)]
struct MemKey(Mutex<Option<String>>, Mutex<Vec<String>>);
impl DeviceKeyStore for MemKey {
    fn load(&self) -> Option<Zeroizing<String>> {
        self.0.lock().unwrap().clone().map(Zeroizing::new)
    }
    fn save(&self, v: &serde_json::Value) -> bool {
        let Some(s) = sanitize_device_key(v) else {
            return false;
        };
        *self.0.lock().unwrap() = Some(s.to_string());
        true
    }
    fn clear(&self) {
        *self.0.lock().unwrap() = None;
    }
    fn tenants(&self) -> Vec<String> {
        self.1.lock().unwrap().clone()
    }
    fn add_tenant(&self, t: &str) {
        self.1.lock().unwrap().push(t.to_string());
    }
    fn status(&self) -> KeyStatus {
        match self.0.lock().unwrap().as_deref() {
            None => KeyStatus::Missing,
            Some("CORRUPT") => KeyStatus::Corrupt,
            Some(_) => KeyStatus::Present,
        }
    }
}

fn container(mode: &str) -> (PathBuf, PathBuf) {
    let d = std::env::temp_dir().join(format!(
        "bbdev-{}",
        blackbox_viewer_lib::state::random_hex(8)
    ));
    std::fs::create_dir_all(&d).unwrap();
    let f = d.join("x.blackbox");
    std::fs::write(&f, format!("{mode}\n")).unwrap();
    (d, f)
}

fn cfg(session: Arc<Mem>, device: Arc<MemKey>) -> HelperConfig {
    HelperConfig {
        timeout: Duration::from_secs(5),
        session: Some(session),
        device: Some(device),
        ..HelperConfig::new(example("fake_bbhelper"))
    }
}

fn label_device(o: &Outcome) -> String {
    match o {
        Outcome::Allow { label, .. } => label.device.clone(),
        Outcome::Deny { reason_code } => format!("deny {reason_code}"),
    }
}

/// The first key the helper returns becomes the device key; after the session is gone
/// (sign-out, expiry, reuse cap) the same key is sent again, so a re-login keeps the
/// enrolled device instead of creating a new, unapproved one.
#[test]
fn device_key_outlives_the_session_and_is_reused_for_login() {
    let (d, f) = container("MODE:devicekey");
    let (s, k) = (Arc::new(Mem::default()), Arc::new(MemKey::default()));
    let c = cfg(s.clone(), k.clone());
    assert_eq!(label_device(&open_pipeline(Some(&c), &f)), "newkey");
    let first = k.load().expect("device key stored from the first session");
    assert!(first.contains(r#""d":"nnn"#));
    helper::sign_out(&c);
    assert!(
        s.load().is_none() && k.load().is_some(),
        "sign-out keeps the device key"
    );
    assert_eq!(
        label_device(&open_pipeline(Some(&c), &f)),
        "fromstdin",
        "helper must receive the device key when no session is cached"
    );
    assert_eq!(
        k.load().unwrap().as_str(),
        first.as_str(),
        "device key unchanged"
    );
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn watermark_labels_reach_the_outcome() {
    let (d, f) = container("MODE:devicekey");
    let c = cfg(Arc::default(), Arc::default());
    let Outcome::Allow { label, .. } = open_pipeline(Some(&c), &f) else {
        panic!("allow expected")
    };
    assert_eq!(label.user, "alice");
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn rejected_session_without_new_sign_in_is_session_expired() {
    let (d, f) = container("MODE:expired");
    let s = Arc::new(Mem::default());
    s.save(r#"{"dpop_jwk":{"kty":"EC","d":"k"},"access_token":"t","expires_at":4102444800}"#);
    let c = cfg(s.clone(), Arc::default());
    assert_eq!(
        open_pipeline(Some(&c), &f),
        helper::deny(helper::SESSION_EXPIRED)
    );
    assert!(s.load().is_none(), "rejected session deleted");
    // Without a cached session the same answer is a plain sign-in request.
    let (d2, f2) = container("MODE:authreq");
    assert_eq!(open_pipeline(Some(&c), &f2), helper::deny("AUTH_REQUIRED"));
    std::fs::remove_dir_all(&d).unwrap();
    std::fs::remove_dir_all(&d2).unwrap();
}

#[test]
fn enrollment_results_are_parsed_strictly() {
    let c = cfg(Arc::default(), Arc::default());
    let (d, f) = container("MODE:enroll");
    assert_eq!(
        helper::enroll_with_helper(&c, &f),
        Enrollment::Enrolled {
            state: "pending".into(),
            device: "AbCd1234".into(),
            device_id: "d4d4d4d4-0000-4000-8000-00000000000d".into(),
            tenant: "a1a1a1a1-0000-4000-8000-00000000000a".into(),
        }
    );
    let (d2, f2) = container("MODE:other");
    assert_eq!(
        helper::enroll_with_helper(&c, &f2),
        Enrollment::Deny {
            reason_code: "DEVICE_LIMIT".into()
        }
    );
    let missing = HelperConfig::new(PathBuf::from("bbhelper"));
    assert_eq!(
        helper::enroll_with_helper(&missing, &f),
        Enrollment::Deny {
            reason_code: helper::DEPENDENCY_UNAVAILABLE.into()
        }
    );
    std::fs::remove_dir_all(&d).unwrap();
    std::fs::remove_dir_all(&d2).unwrap();
}

/// A panic prints one fixed line: never the payload (which may hold document text, a
/// path or a token), never a backtrace.
#[test]
fn panic_output_carries_no_payload() {
    let marker = "BBPANICMARKER-3f9a";
    let out = std::process::Command::new(example("panic_probe"))
        .env("BB_PANIC_MARKER", marker)
        .env("RUST_BACKTRACE", "1")
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!out.status.success());
    assert!(
        err.contains(blackbox_viewer_lib::PANIC_TEXT),
        "stderr: {err}"
    );
    assert!(
        !err.contains(marker) && !stdout.contains(marker),
        "panic payload leaked: {err}"
    );
    assert!(!err.contains("panic_probe.rs"), "location leaked: {err}");
}

/// A damaged device-key entry is reported (DEVICE_KEY_CORRUPT), never replaced by a key
/// from a returned session, and only an explicit rotation clears it.
#[test]
fn corrupt_device_key_is_reported_not_replaced() {
    let (d, f) = container("MODE:devicekey");
    let (s, k) = (Arc::new(Mem::default()), Arc::new(MemKey::default()));
    *k.0.lock().unwrap() = Some("CORRUPT".into());
    let c = cfg(s.clone(), k.clone());
    assert_eq!(
        open_pipeline(Some(&c), &f),
        helper::deny(helper::DEVICE_KEY_CORRUPT)
    );
    assert_eq!(
        helper::enroll_with_helper(&c, &f),
        Enrollment::Deny {
            reason_code: helper::DEVICE_KEY_CORRUPT.into()
        }
    );
    assert_eq!(
        k.0.lock().unwrap().as_deref(),
        Some("CORRUPT"),
        "entry untouched"
    );
    helper::rotate_device_key(&c);
    assert_eq!(k.status(), KeyStatus::Missing);
    assert_eq!(label_device(&open_pipeline(Some(&c), &f)), "newkey");
    assert_eq!(
        k.status(),
        KeyStatus::Present,
        "the new key is stored after rotation"
    );
    std::fs::remove_dir_all(&d).unwrap();
}

/// No usable OS keystore: refuse (DEVICE_KEY_UNAVAILABLE) instead of creating a session
/// with a throw-away key; the enrolled tenant is recorded for a later rotation warning.
#[test]
fn unavailable_keystore_refuses_and_enrollment_records_the_tenant() {
    let (d, f) = container("MODE:devicekey");
    let mut c = cfg(Arc::default(), Arc::default());
    c.device = Some(Arc::new(blackbox_viewer_lib::session::UnavailableKeyStore));
    assert_eq!(
        open_pipeline(Some(&c), &f),
        helper::deny(helper::DEVICE_KEY_UNAVAILABLE)
    );
    let (s, k) = (Arc::new(Mem::default()), Arc::new(MemKey::default()));
    let c = cfg(s.clone(), k.clone());
    let (d2, f2) = container("MODE:enroll");
    assert!(matches!(
        helper::enroll_with_helper(&c, &f2),
        Enrollment::Enrolled { .. }
    ));
    assert_eq!(
        *k.1.lock().unwrap(),
        vec!["a1a1a1a1-0000-4000-8000-00000000000a".to_string()]
    );
    std::fs::remove_dir_all(&d).unwrap();
    std::fs::remove_dir_all(&d2).unwrap();
}

/// Data Pool: the catalog is re-validated natively (bad ids, unknown classifications and
/// non-admin tenants are dropped), uploads pass tenant/asset/file to the helper and report
/// the version, and a Data Pool open goes through the same allow/deny pipeline.
#[test]
fn data_pool_catalog_upload_and_remote_open() {
    let c = cfg(Arc::default(), Arc::default());
    let tenants = helper::catalog_with_helper(&c).unwrap();
    // Every role is listed (members/guests open; owners/admins also upload).
    assert_eq!(tenants.len(), 3);
    assert_eq!(tenants[1].role, "member");
    // The server's can_open passes through (false greys out Open); absent stays absent.
    assert_eq!(tenants[1].assets[0].can_open, Some(false));
    assert_eq!(tenants[0].assets[0].can_open, None);
    // One company that could not be listed carries a notice; the others are unaffected.
    assert_eq!(tenants[2].notice, "DEPENDENCY_UNAVAILABLE");
    assert!(tenants[0].notice.is_empty() && tenants[2].assets.is_empty());
    assert_eq!(tenants[0].tenant_slug, "acme");
    assert_eq!(tenants[0].assets.len(), 1);
    assert_eq!(
        tenants[0].assets[0].id,
        "c3c3c3c3-0000-4000-8000-00000000000c"
    );
    let (d, f) = container("%PDF-1.4");
    let (t, a) = (
        "a1a1a1a1-0000-4000-8000-00000000000a",
        "c3c3c3c3-0000-4000-8000-00000000000c",
    );
    assert_eq!(helper::upload_with_helper(&c, t, a, &f), Ok(7));
    let (d2, f2) = container("MZ");
    assert_eq!(
        helper::upload_with_helper(&c, t, a, &f2),
        Err("UNSUPPORTED_FORMAT".to_string())
    );
    assert!(
        helper::upload_with_helper(&c, "x", a, &f).is_err(),
        "ids are checked before the helper runs"
    );
    assert!(matches!(
        helper::open_remote_with_helper(&c, t, a),
        Outcome::Allow { .. }
    ));
    std::fs::remove_dir_all(&d).unwrap();
    std::fs::remove_dir_all(&d2).unwrap();
}

/// The real app runs the helper only when it is configured: a complete BB_* environment
/// (development/CI, e.g. the DESKTOP-03 forensic run) or vetted saved settings. An
/// unconfigured app never invokes it.
#[test]
fn helper_runs_only_when_configured() {
    let p = std::path::PathBuf::from("/opt/bb/bbhelper");
    assert!(blackbox_viewer_lib::select_helper_config(Some(p.clone()), true, None, None).is_some());
    assert!(
        blackbox_viewer_lib::select_helper_config(Some(p.clone()), false, None, None).is_none()
    );
    assert!(blackbox_viewer_lib::select_helper_config(None, true, None, None).is_none());
}
