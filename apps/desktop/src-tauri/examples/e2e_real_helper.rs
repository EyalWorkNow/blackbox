//! Real end-to-end check of the desktop decrypt path (TEST TOOL, never bundled).
//! Driven by apps/desktop/scripts/e2e-real.sh against the local OpenTDF stack.
//!
//! viewer open pipeline (this crate) -> REAL bbhelper (Go, OpenTDF SDK) -> OIDC
//! authorization code + PKCE (loopback redirect) -> KAS rewrap via the BLACKBOX gateway
//! -> plaintext over the helper's stdout pipe into this process's memory.
//!
//! What is real: helper process, login-URL policy, OS keystore (macOS Keychain via the
//! `keyring` crate), Keycloak, gateway, control-plane decision, revocation ledger, KAS.
//! What stands in for a human: the "system browser" is bbent-browser, which submits
//! the user's password to the real Keycloak login form at the URL the viewer would have
//! opened. The WebView rendering step is not part of this run.
//!
//! Prints one PASS/FAIL line per check; exits 1 on the first failure.

use blackbox_viewer_lib::helper::{HelperConfig, Outcome};
use blackbox_viewer_lib::open_pipeline;
use blackbox_viewer_lib::session::{KeyringStore, LoginPolicy, SessionStore};
use sha2::{Digest, Sha256};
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
    logins: Arc<AtomicU32>,
    cfg: HelperConfig,
}

fn user(name: &'static str, password: String, service: &str) -> User {
    let ep = env("BB_AUTH_ENDPOINT");
    let client = env("BB_CLIENT_ID");
    let browser = env("BB_E2E_BROWSER");
    let store = Arc::new(KeyringStore::new(service, &ep, &format!("{client}/{name}")));
    let client = client.clone();
    store.clear();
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
        Outcome::Allow { mime, content } => format!(
            "allow mime={mime} bytes={} sha256={}",
            content.len(),
            hex(&Sha256::digest(content))
        ),
        Outcome::Deny { reason_code } => format!("deny reason={reason_code}"),
    }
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

    println!("\n=== E2E-1: alice opens (no cached session -> browser login, PKCE)");
    let (o, h, n) = open_watched(&alice, &file, &temp, &marker);
    temp_hits.extend(h);
    scans += n;
    println!("    outcome: {}", describe(&o));
    check(
        "1",
        matches!(&o, Outcome::Allow { content, .. } if hex(&Sha256::digest(content)) == want_sha),
        "allow, plaintext sha256 equals the original",
    );
    check(
        "1",
        alice.logins.load(Ordering::SeqCst) == 1,
        &format!(
            "system-browser opener called {} time(s) with a policy-checked URL",
            alice.logins.load(Ordering::SeqCst)
        ),
    );
    let sess = alice.store.load();
    check(
        "1",
        sess.is_some(),
        &format!("session stored in the OS keystore (service {service})"),
    );
    let sess = sess.unwrap();
    let v: serde_json::Value = serde_json::from_str(&sess).unwrap();
    let token = v["access_token"].as_str().unwrap().to_string();
    let dpop_d = v["dpop_jwk"]["d"].as_str().unwrap().to_string();
    println!(
        "    session: access token sha256 prefix {} (value not printed)",
        &hex(&Sha256::digest(token.as_bytes()))[..12]
    );

    println!("\n=== E2E-2: alice opens again (cached session from the keystore, no browser)");
    let (o, h, n) = open_watched(&alice, &file, &temp, &marker);
    temp_hits.extend(h);
    scans += n;
    println!("    outcome: {}", describe(&o));
    check("2", matches!(o, Outcome::Allow { .. }), "allow");
    check(
        "2",
        alice.logins.load(Ordering::SeqCst) == 1,
        "no second browser login",
    );

    println!("\n=== E2E-3: bob (authenticated, no grant) opens -> KAS decision denies");
    let (o, h, n) = open_watched(&bob, &file, &temp, &marker);
    temp_hits.extend(h);
    scans += n;
    println!("    outcome: {}", describe(&o));
    check(
        "3",
        o == Outcome::Deny {
            reason_code: "ACCESS_DENIED".into(),
        },
        "deny ACCESS_DENIED",
    );
    check(
        "3",
        bob.logins.load(Ordering::SeqCst) == 1,
        "bob logged in (authn ok); denial came from the server",
    );

    println!("\n=== E2E-4: revoke alice's grant (control plane, revocation ledger)");
    let out = Command::new(env("BB_E2E_ADMIN"))
        .args([
            "revoke",
            "--tenant",
            &env("BB_TENANT_A"),
            "--grant",
            &env("BB_GRANT_ALICE_A"),
        ])
        .output()
        .expect("bbent-admin");
    let txt = String::from_utf8_lossy(&out.stdout);
    println!("    bbent-admin: {}", txt.trim());
    check(
        "4",
        txt.contains(r#""result":"change""#),
        "revocation recorded",
    );

    println!("\n=== E2E-5: alice opens after revocation, still holding a valid cached session");
    let (o, h, n) = open_watched(&alice, &file, &temp, &marker);
    temp_hits.extend(h);
    scans += n;
    println!("    outcome: {}", describe(&o));
    check(
        "5",
        o == Outcome::Deny {
            reason_code: "ACCESS_DENIED".into(),
        },
        "deny ACCESS_DENIED",
    );
    check(
        "5",
        alice.logins.load(Ordering::SeqCst) == 1,
        "client-side session was reused; the denial is the server's KAS decision",
    );

    println!("\n=== E2E-6: leakage checks");
    check(
        "6a",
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
    scan(&work, &needles, &mut hits, &mut files);
    // The work dir holds the original plaintext fixture by design; exclude it.
    hits.retain(|p| !p.ends_with("fixture.pdf"));
    check(
        "6b",
        hits.is_empty(),
        &format!(
            "no plaintext, access token or DPoP private key in any file of the run dir incl. audit logs ({files} files); hits={hits:?}"
        ),
    );

    println!("\n=== E2E-7: cleanup (keystore entries removed)");
    alice.store.clear();
    bob.store.clear();
    check(
        "7",
        alice.store.load().is_none() && bob.store.load().is_none(),
        "keystore entries deleted",
    );
    println!("\nE2E PASSED ({}, {})", alice.name, bob.name);
}
