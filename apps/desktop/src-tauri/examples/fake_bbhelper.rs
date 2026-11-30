//! TEST DOUBLE for the `bbhelper` sidecar (never bundled). Behaviour is chosen
//! by the first line of the container file it is asked to open, so tests also
//! prove the viewer passes the right path. It only ever *reads* the file.
//!
//!   MODE:allow       -> allow, tiny PDF
//!   MODE:deny:<CODE> -> deny with CODE
//!   MODE:exit2       -> exit code 2
//!   MODE:malformed   -> non-JSON
//!   MODE:oversized   -> 4 MiB of output
//!   MODE:sleep       -> sleeps 30 s
//!   MODE:login       -> prints decoy login lines (no nonce, wrong nonce, foreign URL)
//!                       and one valid `BB_LOGIN_URL <nonce> <url>` line, then allow
//!                       (endpoint from BBFAKE_AUTH_EP, nonce from BB_LOGIN_NONCE)
//!   MODE:loginslow   -> valid login line, then 1.5 s "browser login", then allow
//!   MODE:sessionslow -> sleeps 1 s, then allow + new session (sign-out race test)
//!   MODE:rejected    -> deny DEPENDENCY_UNAVAILABLE with session_rejected=true
//!   MODE:session     -> needs --session-stdin: if stdin holds the session it handed
//!                       out before, allow without a new one; else allow + new session
//!   MODE:authreq     -> deny AUTH_REQUIRED
//!   MODE:expired     -> deny AUTH_REQUIRED with session_rejected=true (cached session
//!                       rejected, new sign-in not completed)
//!   MODE:devicekey   -> needs --session-stdin: allow + session whose dpop_jwk is the key
//!                       received on stdin (device key), else a new one; the watermark
//!                       label "device" says which ("fromstdin" / "newkey")
//!   enroll --file F  -> MODE:enroll: {"result":"enrolled","state":"pending","device":"AbCd1234"}
//!                       anything else: {"result":"deny","reason_code":"DEVICE_LIMIT"}
//!
//! If `BBFAKE_RECEIPT` names a file, one line `invoked <mode>` is appended to
//! it, so end-to-end runs (scripts/forensic-session.sh) can prove the viewer
//! really ran the helper. That is the only write it ever does.
use std::io::Write;

/// Unique byte string inside the plaintext. The forensic scan searches the
/// disk for it after a session (DESKTOP-03).
pub const MARKER: &str = "BBPLAINTEXTMARKER-6c1f0e2a9d";

const PDF: &[u8] = b"%PDF-1.4\n%BBPLAINTEXTMARKER-6c1f0e2a9d\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 200]>>endobj\ntrailer<</Root 1 0 R>>\n%%EOF\n";

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if data_pool(&args) {
        return;
    }
    let session_stdin = args.len() == 5 && args[4] == "--session-stdin";
    if !(args.len() == 4 || session_stdin)
        || !(args[1] == "open" || args[1] == "enroll")
        || args[2] != "--file"
    {
        std::process::exit(2);
    }
    let mut stdin = String::new();
    if session_stdin {
        use std::io::Read;
        let _ = std::io::stdin().read_to_string(&mut stdin);
    }
    let content = std::fs::read(&args[3]).unwrap_or_default();
    let first = String::from_utf8_lossy(&content)
        .lines()
        .next()
        .unwrap_or("")
        .to_string();
    if let Some(r) = std::env::var_os("BBFAKE_RECEIPT")
        && let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(r)
    {
        let _ = writeln!(f, "invoked {first}");
    }
    debug_assert!(String::from_utf8_lossy(PDF).contains(MARKER));
    let mut out = std::io::stdout().lock();
    if args[1] == "enroll" {
        let _ = if first == "MODE:enroll" {
            write!(
                out,
                r#"{{"result":"enrolled","device_id":"d4d4d4d4-0000-4000-8000-00000000000d","state":"pending","device":"AbCd1234","tenant":"a1a1a1a1-0000-4000-8000-00000000000a"}}"#
            )
        } else {
            write!(out, r#"{{"result":"deny","reason_code":"DEVICE_LIMIT"}}"#)
        };
        return;
    }
    match first.as_str() {
        "MODE:allow" => allow(&mut out, ""),
        m if m.starts_with("MODE:deny:") => {
            let code = &m["MODE:deny:".len()..];
            let _ = write!(
                out,
                r#"{{"decision":"deny","reason_code":"{code}","message":"fixed text"}}"#
            );
        }
        "MODE:exit2" => std::process::exit(2),
        "MODE:malformed" => {
            let _ = write!(out, "{{decision: allow");
        }
        "MODE:oversized" => {
            let chunk = vec![b'A'; 64 * 1024];
            for _ in 0..64 {
                if out.write_all(&chunk).is_err() {
                    break;
                }
            }
        }
        "MODE:sleep" => std::thread::sleep(std::time::Duration::from_secs(30)),
        "MODE:login" | "MODE:loginslow" => {
            let ep = std::env::var("BBFAKE_AUTH_EP").unwrap_or_default();
            let nonce = std::env::var("BB_LOGIN_NONCE").unwrap_or_default();
            let q = format!(
                "?client_id=c&code_challenge={}&code_challenge_method=S256&redirect_uri=http%3A%2F%2F127.0.0.1%3A50999%2Fcallback&response_type=code&scope=openid&state=s1",
                "y".repeat(43)
            );
            if first == "MODE:login" {
                eprintln!("noise line with a SECRET-LOOKING value");
                // Decoys carry fully valid URLs (different state), so only the nonce check
                // can reject them.
                let qd = q.replace("state=s1", "state=decoy");
                eprintln!("BB_LOGIN_URL {ep}{qd}");
                eprintln!("BB_LOGIN_URL {} {ep}{qd}", "0".repeat(32));
                eprintln!("BB_LOGIN_URL {ep}{qd} {ep}{qd}");
                eprintln!("BB_LOGIN_URL {nonce} https://evil.invalid/phish{q}");
            }
            eprintln!("BB_LOGIN_URL {nonce} {ep}{q}");
            eprintln!("BB_LOGIN_URL {nonce} {ep}{q}&nonce=second");
            if first == "MODE:loginslow" {
                std::thread::sleep(std::time::Duration::from_millis(1500));
            }
            allow(&mut out, "");
        }
        "MODE:sessionslow" => {
            std::thread::sleep(std::time::Duration::from_secs(1));
            allow(
                &mut out,
                r#","session":{"dpop_jwk":{"kty":"EC","d":"k"},"access_token":"late-token","expires_at":4102444800}"#,
            );
        }
        "MODE:rejected" => {
            let _ = write!(
                out,
                r#"{{"decision":"deny","reason_code":"DEPENDENCY_UNAVAILABLE","message":"fixed text","session_rejected":true}}"#
            );
        }
        "MODE:session" if session_stdin => {
            if stdin.contains(r#""access_token":"fresh-token""#) {
                allow(&mut out, "");
            } else {
                allow(
                    &mut out,
                    r#","session":{"dpop_jwk":{"kty":"EC","d":"k"},"access_token":"fresh-token","expires_at":4102444800}"#,
                );
            }
        }
        "MODE:expired" => {
            let _ = write!(
                out,
                r#"{{"decision":"deny","reason_code":"AUTH_REQUIRED","message":"fixed text","session_rejected":true}}"#
            );
        }
        "MODE:devicekey" if session_stdin => {
            let v: serde_json::Value = serde_json::from_str(&stdin).unwrap_or_default();
            let (key, how) = match v.get("dpop_jwk") {
                Some(k) if v.get("access_token").is_none() => (k.clone(), "fromstdin"),
                _ => (
                    serde_json::json!({"crv":"P-256","d":"n".repeat(43),"kty":"EC","x":"x".repeat(43),"y":"y".repeat(43)}),
                    "newkey",
                ),
            };
            allow(
                &mut out,
                &format!(
                    r#","viewer":{{"user":"alice","device":"{how}"}},"session":{{"dpop_jwk":{key},"access_token":"tok-{how}","expires_at":4102444800}}"#
                ),
            );
        }
        "MODE:authreq" => {
            let _ = write!(
                out,
                r#"{{"decision":"deny","reason_code":"AUTH_REQUIRED","message":"fixed text"}}"#
            );
        }
        _ => {
            let _ = write!(
                out,
                r#"{{"decision":"deny","reason_code":"ACCESS_DENIED","message":"fixed text"}}"#
            );
        }
    }
}

fn allow(out: &mut impl Write, extra: &str) {
    use base64::Engine as _;
    let b = base64::engine::general_purpose::STANDARD.encode(PDF);
    let _ = write!(
        out,
        r#"{{"decision":"allow","mime":"application/pdf","content_b64":"{b}"{extra}}}"#
    );
}

/// Data Pool commands (DESK protected upload):
///   catalog [--session-stdin]             -> one admin tenant with one valid asset, plus
///                                            entries the viewer must drop
///   upload --tenant T --asset A --file F  -> uploaded version 7 if F starts with %PDF-
///   open --tenant T --asset A             -> allow (the tiny PDF)
fn data_pool(args: &[String]) -> bool {
    let a: Vec<&str> = args
        .iter()
        .skip(1)
        .map(String::as_str)
        .filter(|x| *x != "--session-stdin")
        .collect();
    let mut out = std::io::stdout().lock();
    match a.as_slice() {
        ["catalog"] => {
            let _ = write!(
                out,
                r#"{{"result":"ok","tenants":[{{"tenant_id":"a1a1a1a1-0000-4000-8000-00000000000a","tenant_slug":"acme","role":"admin","assets":[{{"id":"c3c3c3c3-0000-4000-8000-00000000000c","name":"Board deck","classification":"confidential"}},{{"id":"../etc","name":"x","classification":"confidential"}},{{"id":"d4d4d4d4-0000-4000-8000-00000000000d","name":"y","classification":"topsecret"}}]}},{{"tenant_id":"b2b2b2b2-0000-4000-8000-00000000000b","tenant_slug":"other","role":"member","assets":[{{"id":"e7e7e7e7-0000-4000-8000-00000000000e","name":"Shared","classification":"internal","can_open":false}}]}},{{"tenant_id":"c1c1c1c1-0000-4000-8000-000000000000","tenant_slug":"flaky","role":"member","assets":[],"notice":"DEPENDENCY_UNAVAILABLE"}}]}}"#
            );
        }
        ["upload", "--tenant", _, "--asset", _, "--file", f] => {
            let ok = std::fs::read(f)
                .map(|b| b.starts_with(b"%PDF-"))
                .unwrap_or(false);
            let _ = if ok {
                write!(
                    out,
                    r#"{{"result":"uploaded","asset_id":"c3c3c3c3-0000-4000-8000-00000000000c","version_seq":7}}"#
                )
            } else {
                write!(
                    out,
                    r#"{{"result":"deny","reason_code":"UNSUPPORTED_FORMAT"}}"#
                )
            };
        }
        ["open", "--tenant", _, "--asset", _] => allow(&mut out, ""),
        ["ca-check", "--file", f] => {
            let _ = if f.ends_with("good-ca.pem") {
                write!(
                    out,
                    r#"{{"ok":true,"sha256":"{}","subject":"CN=bb dev CA"}}"#,
                    "ab".repeat(32)
                )
            } else {
                write!(
                    out,
                    r#"{{"ok":false,"reason":"must contain exactly one certificate (a bundle is refused)"}}"#
                )
            };
        }
        _ => return false,
    }
    true
}
