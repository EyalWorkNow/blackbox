//! Login-URL policy and session cache through the real helper-process plumbing
//! (examples/fake_bbhelper.rs as the helper; an in-memory store and a recording opener).

use blackbox_viewer_lib::helper::{self, HelperConfig, Outcome};
use blackbox_viewer_lib::open_pipeline;
use blackbox_viewer_lib::session::{LoginPolicy, SessionStore};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use zeroize::Zeroizing;

const EP: &str = "https://idp.example.test:8443/auth/realms/blackbox/protocol/openid-connect/auth";

fn fake_helper() -> PathBuf {
    // Examples land in <target-dir>/<profile>/examples; CARGO_TARGET_TMPDIR is <target-dir>/tmp.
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
        .join(format!("fake_bbhelper{}", std::env::consts::EXE_SUFFIX));
    assert!(p.is_file(), "fake helper not built at {}", p.display());
    p
}

#[derive(Default)]
struct MemStore {
    value: Mutex<Option<String>>,
    loads: Mutex<u32>,
    clears: Mutex<u32>,
}
impl SessionStore for MemStore {
    fn load(&self) -> Option<Zeroizing<String>> {
        *self.loads.lock().unwrap() += 1;
        self.value.lock().unwrap().clone().map(Zeroizing::new)
    }
    fn save(&self, s: &str) -> bool {
        *self.value.lock().unwrap() = Some(s.to_string());
        true
    }
    fn clear(&self) {
        *self.clears.lock().unwrap() += 1;
        *self.value.lock().unwrap() = None;
    }
}

fn container(name: &str, mode: &str) -> (PathBuf, PathBuf) {
    let d = std::env::temp_dir().join(format!(
        "bblogin-{}",
        blackbox_viewer_lib::state::random_hex(8)
    ));
    std::fs::create_dir_all(&d).unwrap();
    let f = d.join(name);
    std::fs::write(&f, format!("{mode}\n")).unwrap();
    (d, f)
}

fn cfg() -> HelperConfig {
    HelperConfig {
        timeout: Duration::from_secs(5),
        ..HelperConfig::new(fake_helper())
    }
}

fn allowed(o: &Outcome) -> bool {
    matches!(o, Outcome::Allow { .. })
}

fn recording_login() -> (LoginPolicy, Arc<Mutex<Vec<String>>>) {
    // SAFETY: tests in this binary that read the variable all set the same value.
    unsafe { std::env::set_var("BBFAKE_AUTH_EP", EP) };
    let opened: Arc<Mutex<Vec<String>>> = Arc::default();
    let rec = opened.clone();
    let p = LoginPolicy {
        auth_endpoint: EP.to_string(),
        client_id: "c".to_string(),
        opener: Arc::new(move |u: &str| {
            rec.lock().unwrap().push(u.to_string());
            true
        }),
    };
    (p, opened)
}

#[test]
fn only_the_nonce_framed_valid_login_url_is_opened_once() {
    let (p, opened) = recording_login();
    let c = HelperConfig {
        login: Some(p),
        ..cfg()
    };
    let (d, f) = container("login.blackbox", "MODE:login");
    assert!(allowed(&open_pipeline(Some(&c), &f)));
    // No sleep: run_helper returns only after the stderr watcher finished.
    let v = opened.lock().unwrap().clone();
    assert_eq!(v.len(), 1, "exactly one URL opened: {v:?}");
    assert!(v[0].starts_with(EP), "{v:?}");
    assert!(
        !v[0].contains("decoy") && !v[0].contains("nonce=second"),
        "{v:?}"
    );
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn login_extends_the_deadline_beyond_the_base_timeout() {
    let (p, opened) = recording_login();
    // Base budget 1 s; the "browser login" takes 1.5 s after the URL was opened.
    let c = HelperConfig {
        timeout: Duration::from_secs(1),
        login_budget: Duration::from_secs(4),
        login: Some(p.clone()),
        ..cfg()
    };
    let (d, f) = container("slow.blackbox", "MODE:loginslow");
    assert!(allowed(&open_pipeline(Some(&c), &f)));
    assert_eq!(opened.lock().unwrap().len(), 1);
    // Without a login line the base timeout still applies.
    let no_login = HelperConfig {
        timeout: Duration::from_millis(500),
        ..cfg()
    };
    let (d2, f2) = container("sleep.blackbox", "MODE:sleep");
    assert_eq!(
        helper::run_helper(&no_login, &f2),
        Err(helper::RunError::Timeout)
    );
    for d in [d, d2] {
        std::fs::remove_dir_all(&d).unwrap();
    }
}

#[test]
fn rejected_session_is_cleared_even_when_the_open_fails_otherwise() {
    let store = Arc::new(MemStore::default());
    store.save("cached");
    let c = HelperConfig {
        session: Some(store.clone()),
        ..cfg()
    };
    let (d, f) = container("r.blackbox", "MODE:rejected");
    assert_eq!(
        open_pipeline(Some(&c), &f),
        helper::deny(helper::DEPENDENCY_UNAVAILABLE)
    );
    assert!(store.value.lock().unwrap().is_none());
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn without_login_policy_nothing_is_opened_and_stderr_is_not_read() {
    let (d, f) = container("login.blackbox", "MODE:login");
    assert!(allowed(&open_pipeline(Some(&cfg()), &f)));
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn session_is_stored_reused_and_cleared_on_auth_required() {
    let store = Arc::new(MemStore::default());
    let c = HelperConfig {
        session: Some(store.clone()),
        ..cfg()
    };
    let (d, f) = container("s.blackbox", "MODE:session");
    // 1st open: no session yet -> helper logs in and hands one back -> stored.
    assert!(allowed(&open_pipeline(Some(&c), &f)));
    let saved = store.value.lock().unwrap().clone().expect("session stored");
    assert!(saved.contains("fresh-token"));
    // 2nd open: the stored session reaches the helper on stdin (fake hands none back).
    assert!(allowed(&open_pipeline(Some(&c), &f)));
    assert_eq!(store.value.lock().unwrap().as_deref(), Some(saved.as_str()));
    assert_eq!(*store.loads.lock().unwrap(), 2);
    // Server says the session is no longer good -> cleared.
    let (d2, f2) = container("a.blackbox", "MODE:authreq");
    assert_eq!(
        open_pipeline(Some(&c), &f2),
        helper::deny(helper::AUTH_REQUIRED)
    );
    assert!(store.value.lock().unwrap().is_none());
    // Other denials keep the session.
    store.save(&saved);
    let (d3, f3) = container("x.blackbox", "MODE:deny:ACCESS_DENIED");
    assert_eq!(open_pipeline(Some(&c), &f3), helper::deny("ACCESS_DENIED"));
    assert!(store.value.lock().unwrap().is_some());
    for d in [d, d2, d3] {
        std::fs::remove_dir_all(&d).unwrap();
    }
}

#[test]
fn malformed_session_from_helper_is_not_stored() {
    let out = br#"{"decision":"allow","mime":"application/pdf","content_b64":"JVBERi0=","session":{"access_token":"t"}}"#;
    let p = helper::parse_full(out, 1 << 20);
    assert!(allowed(&p.outcome));
    assert!(p.session.is_none() && !p.session_rejected);
}

#[test]
fn session_returned_after_sign_out_is_not_stored() {
    let store = Arc::new(MemStore::default());
    let c = HelperConfig {
        session: Some(store.clone()),
        ..cfg()
    };
    let (d, f) = container("late.blackbox", "MODE:sessionslow");
    let c2 = c.clone();
    let t = std::thread::spawn(move || open_pipeline(Some(&c2), &f));
    std::thread::sleep(Duration::from_millis(300)); // the open is in flight
    helper::sign_out(&c);
    assert!(allowed(&t.join().unwrap()));
    assert!(
        store.value.lock().unwrap().is_none(),
        "a session from an open that started before sign-out was stored"
    );
    // Control: without a sign-out the same open stores its session.
    let (d2, f2) = container("late2.blackbox", "MODE:sessionslow");
    assert!(allowed(&open_pipeline(Some(&c), &f2)));
    assert!(
        store
            .value
            .lock()
            .unwrap()
            .as_deref()
            .is_some_and(|s| s.contains("late-token"))
    );
    for d in [d, d2] {
        std::fs::remove_dir_all(&d).unwrap();
    }
}
