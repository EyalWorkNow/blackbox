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
    if args.len() != 4 || args[1] != "open" || args[2] != "--file" {
        std::process::exit(2);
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
    match first.as_str() {
        "MODE:allow" => {
            use base64::Engine as _;
            let b = base64::engine::general_purpose::STANDARD.encode(PDF);
            let _ = write!(
                out,
                r#"{{"decision":"allow","mime":"application/pdf","content_b64":"{b}"}}"#
            );
        }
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
        _ => {
            let _ = write!(
                out,
                r#"{{"decision":"deny","reason_code":"ACCESS_DENIED","message":"fixed text"}}"#
            );
        }
    }
}
