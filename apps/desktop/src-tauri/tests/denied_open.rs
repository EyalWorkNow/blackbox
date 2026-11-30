//! AR-1 / DESKTOP-04 / E02: a denied or failed open never changes the file.
//! Runs the full open pipeline against a simulated helper (examples/fake_bbhelper.rs,
//! built by `cargo test`) and compares SHA-256, length and mtime before/after.

use blackbox_viewer_lib::helper::{self, HelperConfig, Outcome};
use blackbox_viewer_lib::{INVALID_PATH, open_pipeline};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

fn fake_helper() -> PathBuf {
    // Examples land in <target-dir>/<profile>/examples; CARGO_TARGET_TMPDIR is <target-dir>/tmp.
    let profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    let target = Path::new(env!("CARGO_TARGET_TMPDIR")).parent().unwrap();
    let p = target
        .join(profile)
        .join("examples")
        .join(format!("fake_bbhelper{}", std::env::consts::EXE_SUFFIX));
    assert!(
        p.is_file(),
        "fake helper not built at {} (run via cargo test)",
        p.display()
    );
    p
}

fn cfg() -> HelperConfig {
    HelperConfig {
        path: fake_helper(),
        timeout: Duration::from_secs(3),
        max_stdout: 1024 * 1024,
        ..HelperConfig::new(PathBuf::new())
    }
}

struct Fingerprint {
    sha: Vec<u8>,
    len: u64,
    mtime: SystemTime,
    readonly: bool,
}

fn fingerprint(p: &Path) -> Fingerprint {
    let bytes = std::fs::read(p).unwrap();
    let m = std::fs::metadata(p).unwrap();
    Fingerprint {
        sha: Sha256::digest(&bytes).to_vec(),
        len: m.len(),
        mtime: m.modified().unwrap(),
        readonly: m.permissions().readonly(),
    }
}

fn container(dir: &Path, name: &str, first_line: &str) -> PathBuf {
    let p = dir.join(name);
    // Mode line followed by opaque bytes standing in for ciphertext.
    let mut body = format!("{first_line}\n").into_bytes();
    body.extend((0u8..=255).cycle().take(4096));
    std::fs::write(&p, body).unwrap();
    p
}

fn tmp() -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "bbdeny-{}",
        blackbox_viewer_lib::state::random_hex(8)
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn denied_open_leaves_file_unchanged() {
    let d = tmp();
    let cases = [
        ("MODE:deny:ACCESS_DENIED", "ACCESS_DENIED"),
        ("MODE:deny:DEVICE_UNAPPROVED", "DEVICE_UNAPPROVED"),
        ("MODE:deny:POLICY_EXPIRED", "POLICY_EXPIRED"),
        ("MODE:deny:AUTH_REQUIRED", "AUTH_REQUIRED"),
        ("MODE:deny:QUARANTINED", "QUARANTINED"),
        // What the real helper reports when the control plane / KAS is unreachable.
        ("MODE:deny:DEPENDENCY_UNAVAILABLE", "DEPENDENCY_UNAVAILABLE"),
        ("MODE:exit2", "DEPENDENCY_UNAVAILABLE"),
        ("MODE:malformed", "DEPENDENCY_UNAVAILABLE"),
        ("MODE:oversized", "DEPENDENCY_UNAVAILABLE"),
        ("MODE:sleep", "DEPENDENCY_UNAVAILABLE"),
    ];
    let c = cfg();
    for (i, (mode, want)) in cases.iter().enumerate() {
        let f = container(&d, &format!("case{i}.blackbox"), mode);
        let before = fingerprint(&f);
        let out = open_pipeline(Some(&c), &f);
        let after = fingerprint(&f);
        assert_eq!(out, helper::deny(want), "{mode}");
        assert_eq!(before.sha, after.sha, "{mode}: content changed");
        assert_eq!(before.len, after.len, "{mode}: length changed");
        assert_eq!(before.mtime, after.mtime, "{mode}: mtime changed");
        assert_eq!(
            before.readonly, after.readonly,
            "{mode}: permissions changed"
        );
        assert!(f.exists(), "{mode}: file removed");
        println!("{mode}: deny {want}; sha256 unchanged {}", hex(&after.sha));
    }
    // Invalid path never reaches the helper, and a wrong-extension file is untouched.
    let other = d.join("not-a-container.pdf");
    std::fs::write(&other, b"%PDF-1.4 plain").unwrap();
    let before = fingerprint(&other);
    assert_eq!(open_pipeline(Some(&c), &other), helper::deny(INVALID_PATH));
    assert_eq!(before.sha, fingerprint(&other).sha);
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn allow_returns_pdf_in_memory_and_leaves_file_unchanged() {
    let d = tmp();
    let f = container(&d, "ok.blackbox", "MODE:allow");
    let before = fingerprint(&f);
    let entries_before = std::fs::read_dir(&d).unwrap().count();
    match open_pipeline(Some(&cfg()), &f) {
        Outcome::Allow { mime, content, .. } => {
            assert_eq!(mime, "application/pdf");
            assert!(content.starts_with(b"%PDF-"));
        }
        o => panic!("expected allow, got {o:?}"),
    }
    assert_eq!(before.sha, fingerprint(&f).sha);
    assert_eq!(
        entries_before,
        std::fs::read_dir(&d).unwrap().count(),
        "no files written next to the container"
    );
    std::fs::remove_dir_all(&d).unwrap();
}

/// DESKTOP-04 "offline open": no helper installed, helper path gone, helper
/// reporting the backend unreachable. Each must deny and leave the file
/// byte-for-byte unchanged, including a read-only container.
#[test]
fn offline_open_leaves_file_unchanged() {
    let d = tmp();
    let f = container(&d, "offline.blackbox", "MODE:deny:DEPENDENCY_UNAVAILABLE");
    let missing = HelperConfig {
        path: d.join(format!("no-such-helper{}", std::env::consts::EXE_SUFFIX)),
        ..cfg()
    };
    let before = fingerprint(&f);
    for (what, out) in [
        ("no helper installed", open_pipeline(None, &f)),
        ("helper binary missing", open_pipeline(Some(&missing), &f)),
        ("backend unreachable", open_pipeline(Some(&cfg()), &f)),
    ] {
        assert_eq!(out, helper::deny("DEPENDENCY_UNAVAILABLE"), "{what}");
        let after = fingerprint(&f);
        assert_eq!(before.sha, after.sha, "{what}: content changed");
        assert_eq!(before.mtime, after.mtime, "{what}: mtime changed");
        println!(
            "offline ({what}): deny DEPENDENCY_UNAVAILABLE; sha256 unchanged {}",
            hex(&after.sha)
        );
    }

    // Read-only container: allow and deny both leave it untouched and read-only.
    let ro = container(&d, "readonly.blackbox", "MODE:allow");
    let mut perm = std::fs::metadata(&ro).unwrap().permissions();
    perm.set_readonly(true);
    std::fs::set_permissions(&ro, perm.clone()).unwrap();
    let before = fingerprint(&ro);
    assert!(matches!(
        open_pipeline(Some(&cfg()), &ro),
        Outcome::Allow { .. }
    ));
    assert_eq!(
        open_pipeline(None, &ro),
        helper::deny("DEPENDENCY_UNAVAILABLE")
    );
    let after = fingerprint(&ro);
    assert_eq!(before.sha, after.sha);
    assert_eq!(before.mtime, after.mtime);
    assert!(after.readonly, "read-only flag was cleared");
    #[allow(clippy::permissions_set_readonly_false)]
    perm.set_readonly(false);
    std::fs::set_permissions(&ro, perm).unwrap();
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn timeout_kills_helper_quickly() {
    let d = tmp();
    let f = container(&d, "slow.blackbox", "MODE:sleep");
    let c = HelperConfig {
        timeout: Duration::from_millis(500),
        ..cfg()
    };
    let t = std::time::Instant::now();
    assert_eq!(helper::run_helper(&c, &f), Err(helper::RunError::Timeout));
    assert!(t.elapsed() < Duration::from_secs(5));
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn oversized_stdout_is_cut_off() {
    let d = tmp();
    let f = container(&d, "big.blackbox", "MODE:oversized");
    let c = HelperConfig {
        max_stdout: 64 * 1024,
        ..cfg()
    };
    assert_eq!(helper::run_helper(&c, &f), Err(helper::RunError::Oversized));
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn path_with_spaces_and_unicode_reaches_helper_intact() {
    let d = tmp().join("dir with spaces ü \"q\" & ;");
    // '"' is not a valid Windows filename character; drop it there.
    let d = if cfg!(windows) {
        PathBuf::from(d.to_string_lossy().replace('"', ""))
    } else {
        d
    };
    std::fs::create_dir_all(&d).unwrap();
    let f = container(&d, "שלום $(x) %PATH%.blackbox", "MODE:deny:ACCESS_DENIED");
    assert_eq!(
        open_pipeline(Some(&cfg()), &f),
        helper::deny("ACCESS_DENIED")
    );
    std::fs::remove_dir_all(d.parent().unwrap()).unwrap();
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
