//! DESKTOP-03: no persistent plaintext from the native open path, and the
//! forensic scanner (examples/forensic_scan.rs) really detects plaintext.
//!
//! This covers the in-process pipeline only (helper -> AppState -> one-shot
//! hand-out). The full GUI session including the WebView is checked by
//! scripts/forensic-session.sh on the Windows CI runner.

use blackbox_viewer_lib::helper::{HelperConfig, Outcome};
use blackbox_viewer_lib::open_pipeline;
use blackbox_viewer_lib::state::{AppState, View, random_hex};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

const MARKER: &str = "BBPLAINTEXTMARKER-6c1f0e2a9d";

fn example(name: &str) -> PathBuf {
    let profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    let target = Path::new(env!("CARGO_TARGET_TMPDIR")).parent().unwrap();
    let p = target
        .join(profile)
        .join("examples")
        .join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
    assert!(
        p.is_file(),
        "{} not built (run via cargo test)",
        p.display()
    );
    p
}

fn scan(extra: &[&Path]) -> (i32, String) {
    let mut c = Command::new(example("forensic_scan"));
    c.args(["--marker", MARKER]);
    for e in extra {
        c.arg("--extra-dir").arg(e);
    }
    let out = c.output().expect("run forensic_scan");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

#[test]
fn native_session_leaves_no_plaintext_and_scanner_detects_planted_copy() {
    let d = std::env::temp_dir().join(format!("bbforensic-{}", random_hex(8)));
    std::fs::create_dir_all(&d).unwrap();
    let f = d.join("doc.blackbox");
    let mut body = b"MODE:allow\n".to_vec();
    body.extend([0u8; 1024]);
    std::fs::write(&f, &body).unwrap();

    // A full allowed session through the native side.
    let cfg = HelperConfig {
        path: example("fake_bbhelper"),
        timeout: Duration::from_secs(5),
        max_stdout: 1 << 20,
        ..HelperConfig::new(PathBuf::new())
    };
    let state = AppState::default();
    let g = state.begin_open().unwrap();
    let outcome = open_pipeline(Some(&cfg), &f);
    let Outcome::Allow { content, .. } = &outcome else {
        panic!("expected allow, got {outcome:?}")
    };
    assert!(
        String::from_utf8_lossy(content).contains(MARKER),
        "test document must carry the marker"
    );
    assert!(state.finish_open(g, outcome));
    let View::Allowed { token, .. } = state.snapshot().view else {
        panic!()
    };
    let doc = state.take_document(&token).expect("one-shot hand-out");
    assert!(String::from_utf8_lossy(&doc).contains(MARKER));
    drop(doc);
    drop(state);

    let (code, out) = scan(&[&d]);
    println!("{out}");
    assert_eq!(
        code, 0,
        "plaintext marker found on disk after the session:\n{out}"
    );
    assert!(out.contains("result: CLEAN"));

    // Positive control: the scanner must find a planted UTF-8 and UTF-16LE copy.
    let plant = d.join("planted");
    std::fs::create_dir_all(plant.join("deep").join("er")).unwrap();
    std::fs::write(
        plant.join("deep").join("er").join("cache.bin"),
        format!("xx{MARKER}yy"),
    )
    .unwrap();
    let u16: Vec<u8> = MARKER.encode_utf16().flat_map(u16::to_le_bytes).collect();
    std::fs::write(plant.join("wide.dat"), u16).unwrap();
    let (code, out) = scan(&[&plant]);
    println!("{out}");
    assert_eq!(code, 1, "scanner missed planted plaintext:\n{out}");
    assert!(
        out.contains("cache.bin") && out.contains("wide.dat"),
        "{out}"
    );

    std::fs::remove_dir_all(&d).unwrap();
}
