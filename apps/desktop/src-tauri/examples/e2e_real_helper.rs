//! Real end-to-end check of the desktop decrypt path (TEST TOOL, never bundled).
//! Driven by apps/desktop/scripts/e2e-real.sh against the local OpenTDF stack.
//!
//! viewer open pipeline (this crate) -> REAL bbhelper (Go, OpenTDF SDK) -> OIDC
//! authorization code + PKCE (loopback redirect) -> KAS rewrap via the BLACKBOX gateway
//! -> plaintext over the helper's stdout pipe into this process's memory.
//! DESKTOP-PRODUCT: device key (keystore) -> enroll -> admin approve/revoke (ledger),
//! OFFLINE (gateway container stopped), ACCESS_REVOKED, every denial code has UI copy.
//!
//! What is real: helper process, login-URL policy, OS keystore (macOS Keychain via the
//! `keyring` crate), Keycloak, gateway, control-plane decision, revocation ledger, KAS.
//! What stands in for a human: the "system browser" is bbent-browser, which submits
//! the user's password to the real Keycloak login form at the URL the viewer would have
//! opened. The WebView rendering step is not part of this run.
//!
//! Prints one PASS/FAIL line per check; exits 1 on the first failure.

use blackbox_viewer_lib::helper::Enrollment;
use blackbox_viewer_lib::helper::{HelperConfig, Outcome};
use blackbox_viewer_lib::open_pipeline;
use blackbox_viewer_lib::session::{
    DeviceKeyStore, KeyringDeviceKey, KeyringStore, LoginPolicy, SessionStore,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn env(k: &str) -> String {
    std::env::var(k).unwrap_or_else(|_| {
        println!("FAIL precondition: {k} not set (run via scripts/e2e-real.sh)");
        std::process::exit(1)
    })
}

fn check(id: &str, ok: bool, msg: &str) {
    println!("    {} [{id}] {msg}", if ok { "PASS" } else { "FAIL" });
    if !ok {
        std::process::exit(1);
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

/// Every file under `dir` containing any needle (symlinks not followed).
fn scan(dir: &Path, needles: &[Vec<u8>], hits: &mut Vec<PathBuf>, files: &mut u64) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let Ok(ft) = e.file_type() else { continue };
        let p = e.path();
        if ft.is_dir() {
            scan(&p, needles, hits, files);
        } else if ft.is_file() {
            *files += 1;
            if let Ok(b) = std::fs::read(&p)
                && needles.iter().any(|n| contains(&b, n))
            {
                hits.push(p);
            }
        }
    }
}

struct User {
    name: &'static str,
    store: Arc<KeyringStore>,
    device: Arc<KeyringDeviceKey>,
    logins: Arc<AtomicU32>,
    cfg: HelperConfig,
}

fn user(name: &'static str, password: String, service: &str) -> User {
    let ep = env("BB_AUTH_ENDPOINT");
    let client = env("BB_CLIENT_ID");
    let browser = env("BB_E2E_BROWSER");
    let store = Arc::new(KeyringStore::new(service, &ep, &format!("{client}/{name}")));
    let device = Arc::new(KeyringDeviceKey::new(
        &format!("{service}.device"),
        &ep,
        &format!("{client}/{name}"),
    ));
    let client = client.clone();
    store.clear();
    device.clear();
    let logins = Arc::new(AtomicU32::new(0));
    let l = logins.clone();
    let opener = Arc::new(move |u: &str| {
        l.fetch_add(1, Ordering::SeqCst);
        // Async like a real browser: the helper keeps waiting on its loopback listener.
        Command::new(&browser)
            .arg(u)
            .env("BB_E2E_USER", name)
            .env("BB_E2E_PASSWORD", &password)
            .spawn()
            .is_ok()
    });
    let cfg = HelperConfig {
        timeout: Duration::from_secs(120),
        session: Some(store.clone()),
        device: Some(device.clone()),
        login: Some(LoginPolicy {
            auth_endpoint: ep,
            client_id: client,
            opener,
        }),
        ..HelperConfig::new(PathBuf::from(env("BB_E2E_HELPER")))
    };
    User {
        name,
        store,
        device,
        logins,
        cfg,
    }
}

/// Runs one open while a background thread keeps scanning `watch` for the marker.
fn open_watched(
    u: &User,
    file: &Path,
    watch: &Path,
    marker: &[u8],
) -> (Outcome, Vec<PathBuf>, u64) {
    let stop = Arc::new(AtomicBool::new(false));
    let hits = Arc::new(Mutex::new(Vec::new()));
    let passes = Arc::new(AtomicU32::new(0));
    let (s, h, p, w, m) = (
        stop.clone(),
        hits.clone(),
        passes.clone(),
        watch.to_path_buf(),
        vec![marker.to_vec()],
    );
    let t = std::thread::spawn(move || {
        while !s.load(Ordering::SeqCst) {
            let mut found = Vec::new();
            let mut files = 0;
            scan(&w, &m, &mut found, &mut files);
            h.lock().unwrap().extend(found);
            p.fetch_add(1, Ordering::SeqCst);
        }
    });
    let o = open_pipeline(Some(&u.cfg), file);
    stop.store(true, Ordering::SeqCst);
    t.join().unwrap();
    let mut v = hits.lock().unwrap().clone();
    v.sort();
    v.dedup();
    (o, v, u64::from(passes.load(Ordering::SeqCst)))
}

fn describe(o: &Outcome) -> String {
    match o {
        Outcome::Allow { mime, content, .. } => format!(
            "allow mime={mime} bytes={} sha256={}",
            content.len(),
            hex(&Sha256::digest(content))
        ),
        Outcome::Deny { reason_code } => format!("deny reason={reason_code}"),
    }
}

/// Runs bbent-admin (mTLS admin client of the control plane) and returns its stdout.
fn admin(args: &[&str]) -> String {
    admin_as("dave", &env("BB_DAVE_PASSWORD"), args)
}

/// Runs bbent-admin; device administration logs the given person in (PKCE): the login
/// line on its stderr is handed to the test browser with that person's password.
fn admin_as(user: &str, password: &str, args: &[&str]) -> String {
    use std::io::BufRead;
    let who = user.to_string();
    let mut child = Command::new(env("BB_E2E_ADMIN"))
        .args(args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("bbent-admin");
    let stderr = child.stderr.take().unwrap();
    let (browser, user, password) = (
        env("BB_E2E_BROWSER"),
        user.to_string(),
        password.to_string(),
    );
    let t = std::thread::spawn(move || {
        let mut errs = Vec::new();
        for line in std::io::BufReader::new(stderr)
            .lines()
            .map_while(Result::ok)
        {
            if let Some(u) = line.strip_prefix("BB_LOGIN_URL ") {
                let _ = Command::new(&browser)
                    .arg(u)
                    .env("BB_E2E_USER", &user)
                    .env("BB_E2E_PASSWORD", &password)
                    .status();
            } else {
                errs.push(line);
            }
        }
        errs
    });
    let out = child.wait_with_output().expect("bbent-admin");
    let errs = t.join().unwrap_or_default();
    let txt = String::from_utf8_lossy(&out.stdout).trim().to_string();
    println!("    bbent-admin ({who}): {txt}");
    if !out.status.success() {
        println!("    bbent-admin stderr: {}", errs.join(" | "));
    }
    txt
}

fn enroll(u: &User, file: &Path) -> (String, String) {
    match blackbox_viewer_lib::helper::enroll_with_helper(&u.cfg, file) {
        Enrollment::Enrolled {
            state, device_id, ..
        } => {
            println!("    enroll: state={state} device_id={device_id}");
            (state, device_id)
        }
        Enrollment::Deny { reason_code } => {
            println!("    enroll: deny {reason_code}");
            (format!("deny {reason_code}"), String::new())
        }
    }
}

fn denied(o: &Outcome, code: &str) -> bool {
    matches!(o, Outcome::Deny { reason_code } if reason_code == code)
}

fn docker(args: &[&str]) -> bool {
    Command::new("docker")
        .args(args)
        .output()
        .is_ok_and(|o| o.status.success())
}

/// Waits until the gateway answers its health check through TLS (dev CA only).
fn wait_gateway() -> bool {
    for _ in 0..600 {
        let ok = Command::new("curl")
            .args(["-sf", "--cacert", &env("BB_CA_FILE"), "-o", "/dev/null"])
            .arg(format!("{}/healthz", env("BB_PLATFORM_URL")))
            .status()
            .is_ok_and(|s| s.success());
        if ok {
            return true;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    false
}

fn main() {
    let file = PathBuf::from(env("BB_E2E_BOX"));
    let want_sha = env("BB_E2E_PLAIN_SHA");
    let marker = env("BB_E2E_MARKER").into_bytes();
    let work = PathBuf::from(env("BB_E2E_WORK"));
    let service = format!("{}.e2e-{}", KeyringStore::SERVICE, std::process::id());
    let temp = std::env::temp_dir();
    println!(
        "e2e: helper={} temp={}",
        env("BB_E2E_HELPER"),
        temp.display()
    );
    let alice = user("alice", env("BB_ALICE_PASSWORD"), &service);
    let bob = user("bob", env("BB_BOB_PASSWORD"), &service);
    let mut temp_hits = Vec::new();
    let mut scans = 0;

    let tenant = env("BB_TENANT_A");
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut observe = |o: &Outcome| {
        if let Outcome::Deny { reason_code } = o {
            seen.insert(reason_code.clone());
        }
    };
    let run = |u: &User, temp_hits: &mut Vec<PathBuf>, scans: &mut u64| {
        let (o, h, n) = open_watched(u, &file, &temp, &marker);
        temp_hits.extend(h);
        *scans += n;
        println!("    outcome: {}", describe(&o));
        o
    };

    println!(
        "\n=== E2E-1: alice opens on a new device (browser login, PKCE) -> device not enrolled"
    );
    let o = run(&alice, &mut temp_hits, &mut scans);
    observe(&o);
    check(
        "1",
        denied(&o, "DEVICE_NOT_ENROLLED"),
        "deny DEVICE_NOT_ENROLLED (control plane: no device for this DPoP key)",
    );
    check(
        "1",
        alice.logins.load(Ordering::SeqCst) == 1,
        "one system-browser login with a policy-checked URL",
    );
    check(
        "1",
        alice.store.load().is_some(),
        &format!("session stored in the OS keystore (service {service})"),
    );
    let dkey = alice.device.load();
    check(
        "1",
        dkey.is_some(),
        "device key stored in the OS keystore (separate entry)",
    );
    let dkey_d = serde_json::from_str::<serde_json::Value>(&dkey.unwrap()).unwrap()["d"]
        .as_str()
        .unwrap()
        .to_string();
    let sess = alice.store.load().unwrap();
    let v: serde_json::Value = serde_json::from_str(&sess).unwrap();
    let token = v["access_token"].as_str().unwrap().to_string();
    let dpop_d = v["dpop_jwk"]["d"].as_str().unwrap().to_string();
    check(
        "1",
        dpop_d == dkey_d,
        "the session's DPoP key IS the device key",
    );
    println!(
        "    session: access token sha256 prefix {} (value not printed)",
        &hex(&Sha256::digest(token.as_bytes()))[..12]
    );

    println!("\n=== E2E-2: alice enrolls this device (registers the DPoP public key) -> pending");
    let (st, alice_dev) = enroll(&alice, &file);
    check(
        "2",
        st == "pending" && alice_dev.len() == 36,
        "device registered as pending",
    );
    check(
        "2",
        alice.logins.load(Ordering::SeqCst) == 1,
        "enrollment reused the cached session (no 2nd login)",
    );
    let o = run(&alice, &mut temp_hits, &mut scans);
    observe(&o);
    check(
        "2",
        denied(&o, "DEVICE_UNAPPROVED"),
        "open with a pending device: deny DEVICE_UNAPPROVED",
    );

    println!(
        "\n=== E2E-3: a tenant administrator (dave) approves the device (ledgered digest) -> alice opens"
    );
    let bob_try = admin_as(
        "bob",
        &env("BB_BOB_PASSWORD"),
        &[
            "device-state",
            "--tenant",
            &tenant,
            "--device",
            &alice_dev,
            "--state",
            "approved",
        ],
    );
    check(
        "3",
        !bob_try.contains("result"),
        "bob (member, not an administrator) cannot approve",
    );
    let self_try = admin_as(
        "alice",
        &env("BB_ALICE_PASSWORD"),
        &["device-list", "--tenant", &tenant],
    );
    check(
        "3",
        !self_try.contains("devices"),
        "alice (not an administrator) cannot list devices",
    );
    let listed = admin(&["device-list", "--tenant", &tenant]);
    let thumb = {
        let k: serde_json::Value = serde_json::from_str(&alice.device.load().unwrap()).unwrap();
        // RFC 7638 thumbprint of the device key (P-256): sha256 of {"crv","kty","x","y"}.
        let c = format!(
            r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
            k["x"].as_str().unwrap(),
            k["y"].as_str().unwrap()
        );
        base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            Sha256::digest(c.as_bytes()),
        )
    };
    check(
        "3",
        listed.contains(&alice_dev)
            && listed.contains(&thumb)
            && listed.contains(r#""state":"pending""#),
        "administrator listing shows the device, its key thumbprint (as on the user's screen) and pending",
    );
    check(
        "3",
        admin(&[
            "device-state",
            "--tenant",
            &tenant,
            "--device",
            &alice_dev,
            "--state",
            "approved",
        ])
        .contains(r#""result":"change""#),
        "approval recorded",
    );
    let o = run(&alice, &mut temp_hits, &mut scans);
    check(
        "3",
        matches!(&o, Outcome::Allow { content, .. } if hex(&Sha256::digest(content)) == want_sha),
        "allow, plaintext sha256 equals the original",
    );
    if let Outcome::Allow { label, .. } = &o {
        println!(
            "    watermark label: user={} device={}",
            label.user, label.device
        );
        check(
            "3",
            label.user == "alice" && label.device.len() == 16,
            "watermark label: signed-in user + device key id",
        );
    }
    check(
        "3",
        alice.logins.load(Ordering::SeqCst) == 1,
        "no second browser login (session reused)",
    );

    println!("\n=== E2E-4: bob (approved device, no grant) -> no access");
    let o = run(&bob, &mut temp_hits, &mut scans);
    observe(&o);
    check(
        "4",
        denied(&o, "DEVICE_NOT_ENROLLED"),
        "bob's new device: DEVICE_NOT_ENROLLED",
    );
    let (st, bob_dev) = enroll(&bob, &file);
    check("4", st == "pending", "bob's device pending");
    admin(&[
        "device-state",
        "--tenant",
        &tenant,
        "--device",
        &bob_dev,
        "--state",
        "approved",
    ]);
    let o = run(&bob, &mut temp_hits, &mut scans);
    observe(&o);
    check(
        "4",
        denied(&o, "ACCESS_DENIED"),
        "deny ACCESS_DENIED (no grant; decided by the server)",
    );
    check(
        "4",
        bob.logins.load(Ordering::SeqCst) == 1,
        "bob logged in once (authn ok)",
    );

    println!("\n=== E2E-5: network disconnection: gateway frozen -> fail closed OFFLINE");
    // `docker pause` freezes the gateway (the only network path to KAS and the control
    // plane): connections get no answer, like a dropped network. (`docker stop` would break
    // the platform container, which shares the gateway's network namespace.)
    let gw = format!("{}-gateway", env("BB_ENT_NAME"));
    check("5", docker(&["pause", &gw]), &format!("docker pause {gw}"));
    let o = run(&alice, &mut temp_hits, &mut scans);
    observe(&o);
    let offline = denied(&o, "OFFLINE");
    let up = docker(&["unpause", &gw]) && wait_gateway();
    if !up
        && let Ok(l) = Command::new("docker")
            .args(["logs", "--tail", "15", &gw])
            .output()
    {
        println!(
            "    gateway log tail:\n{}{}",
            String::from_utf8_lossy(&l.stdout),
            String::from_utf8_lossy(&l.stderr)
        );
    }
    check(
        "5",
        offline,
        "deny OFFLINE (no plaintext, nothing cached for offline use)",
    );
    check("5", up, "gateway unpaused and healthy");
    let o = run(&alice, &mut temp_hits, &mut scans);
    check(
        "5",
        matches!(o, Outcome::Allow { .. }),
        "allow again once online",
    );

    println!("\n=== E2E-6: administrator revokes alice's DEVICE (grant untouched) -> denied");
    check(
        "6",
        admin(&[
            "device-state",
            "--tenant",
            &tenant,
            "--device",
            &alice_dev,
            "--state",
            "revoked",
        ])
        .contains(r#""result":"change""#),
        "device revocation recorded",
    );
    let o = run(&alice, &mut temp_hits, &mut scans);
    observe(&o);
    check(
        "6",
        denied(&o, "DEVICE_REVOKED"),
        "deny DEVICE_REVOKED although the grant still allows",
    );
    check(
        "6",
        alice.logins.load(Ordering::SeqCst) == 1,
        "client-side session was reused; the denial is the server's",
    );
    let (st, _) = enroll(&alice, &file);
    check(
        "6",
        st == "revoked",
        "re-enrolling the revoked key does not reset it (still revoked)",
    );
    let o = run(&alice, &mut temp_hits, &mut scans);
    check("6", denied(&o, "DEVICE_REVOKED"), "still DEVICE_REVOKED");

    println!("\n=== E2E-7: alice on a NEW device key (re-enrolled + approved), then grant revoked");
    alice.device.clear();
    alice.store.clear();
    let o = run(&alice, &mut temp_hits, &mut scans);
    check(
        "7",
        denied(&o, "DEVICE_NOT_ENROLLED"),
        "new key: DEVICE_NOT_ENROLLED",
    );
    let (_, alice_dev2) = enroll(&alice, &file);
    check(
        "7",
        !alice_dev2.is_empty() && alice_dev2 != alice_dev,
        "second device registered",
    );
    admin(&[
        "device-state",
        "--tenant",
        &tenant,
        "--device",
        &alice_dev2,
        "--state",
        "approved",
    ]);
    let o = run(&alice, &mut temp_hits, &mut scans);
    check(
        "7",
        matches!(o, Outcome::Allow { .. }),
        "allow on the approved second device",
    );
    check(
        "7",
        admin(&[
            "revoke",
            "--tenant",
            &tenant,
            "--grant",
            &env("BB_GRANT_ALICE_A"),
        ])
        .contains(r#""result":"change""#),
        "grant revocation recorded",
    );
    let o = run(&alice, &mut temp_hits, &mut scans);
    observe(&o);
    check(
        "7",
        denied(&o, "ACCESS_REVOKED"),
        "deny ACCESS_REVOKED with a reused session on an approved device",
    );

    println!("\n=== E2E-8: every denial seen has its own denial-screen copy (src/reasons.ts)");
    let reasons = std::fs::read_to_string(env("BB_E2E_REASONS")).expect("reasons.ts");
    for code in &seen {
        check(
            "8",
            reasons.contains(&format!("  {code}: {{")),
            &format!("{code} has a title + message"),
        );
    }
    check(
        "8",
        seen.len() >= 6,
        &format!("distinct denial states exercised: {seen:?}"),
    );

    println!("\n=== E2E-9: leakage checks");
    check(
        "9a",
        temp_hits.is_empty(),
        &format!(
            "plaintext marker never appeared under {} during any open ({scans} full scans while helper ran); hits={temp_hits:?}",
            temp.display()
        ),
    );
    let mut hits = Vec::new();
    let mut files = 0;
    let needles = vec![
        marker.clone(),
        token.as_bytes().to_vec(),
        dpop_d.as_bytes().to_vec(),
    ];
    // (dpop_d is the first device key's private part.)
    scan(&work, &needles, &mut hits, &mut files);
    // The work dir holds the original plaintext fixture by design; exclude it.
    hits.retain(|p| !p.ends_with("fixture.pdf"));
    check(
        "9b",
        hits.is_empty(),
        &format!(
            "no plaintext, access token or DPoP/device private key in any file of the run dir incl. audit logs ({files} files); hits={hits:?}"
        ),
    );

    println!("\n=== E2E-10: cleanup (keystore entries removed)");
    for u in [&alice, &bob] {
        u.store.clear();
        u.device.clear();
    }
    check(
        "10",
        [&alice, &bob]
            .iter()
            .all(|u| u.store.load().is_none() && u.device.load().is_none()),
        "session and device-key keystore entries deleted",
    );
    println!("\nE2E PASSED ({}, {})", alice.name, bob.name);
}
