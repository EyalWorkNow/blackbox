//! Strict validation of a user-supplied `.blackbox` path (DESKTOP-02).
//!
//! The viewer itself never opens the container: it only `stat`s it here and
//! hands the canonical path to the helper. Nothing in this module writes.

use std::fs;
use std::path::{Path, PathBuf};

pub const EXTENSION: &str = "blackbox";
/// Upper bound on the raw argument length (bytes of the UTF-8 string).
pub const MAX_PATH_BYTES: usize = 4096;
/// Upper bound on the container size the viewer will hand to the helper.
pub const MAX_CONTAINER_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathError {
    Empty,
    TooLong,
    NulByte,
    NotUtf8,
    DeviceNamespace,
    UncPath,
    Traversal,
    ReservedName,
    AlternateDataStream,
    NotAbsolute,
    WrongExtension,
    NotFound,
    NotAFile,
    TooLarge,
}

fn has_blackbox_ext(p: &Path) -> bool {
    p.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case(EXTENSION))
}

/// DOS device names that Win32 maps to devices regardless of directory or
/// extension (`C:\\x\\NUL.blackbox` is the NUL device on older Windows).
/// Checked on every platform: such names are never legitimate documents.
const RESERVED: [&str; 4] = ["CON", "PRN", "AUX", "NUL"];

fn is_reserved_component(c: &str) -> bool {
    // Win32 strips trailing dots/spaces and ignores everything after the first dot.
    let stem = c
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches([' ', '.']);
    let up = stem.to_ascii_uppercase();
    if RESERVED.contains(&up.as_str()) || up == "CONIN$" || up == "CONOUT$" {
        return true;
    }
    // COM0-9 / LPT0-9, including the superscript digits Win32 also accepts.
    for p in ["COM", "LPT"] {
        if let Some(rest) = up.strip_prefix(p) {
            let mut ch = rest.chars();
            if let (Some(d), None) = (ch.next(), ch.next())
                && (d.is_ascii_digit() || matches!(d, '\u{b9}' | '\u{b2}' | '\u{b3}'))
            {
                return true;
            }
        }
    }
    false
}

/// Syntactic checks that do not touch the filesystem.
pub fn check_syntax(raw: &str) -> Result<(), PathError> {
    if raw.is_empty() {
        return Err(PathError::Empty);
    }
    if raw.len() > MAX_PATH_BYTES {
        return Err(PathError::TooLong);
    }
    if raw.contains('\0') {
        return Err(PathError::NulByte);
    }
    // Win32 device / verbatim namespaces (\\.\PhysicalDrive0, \\?\GLOBALROOT, //./pipe/x)
    // are never valid user documents.
    let norm = raw.replace('/', "\\");
    if norm.starts_with("\\\\.\\") || norm.starts_with("\\\\?\\") || norm.starts_with("\\??\\") {
        return Err(PathError::DeviceNamespace);
    }
    // UNC / network paths (\\server\share\x, //server/share/x). Opening one
    // makes Windows authenticate to the remote host (NTLM leak) and lets a
    // remote party swap the file under us; refused by default.
    if norm.starts_with("\\\\") {
        return Err(PathError::UncPath);
    }
    // No `..` components at all, even in absolute paths: a shell handler or
    // dialog never produces them, so their presence means a crafted argument.
    if norm.split('\\').any(|c| c == "..") {
        return Err(PathError::Traversal);
    }
    if norm.split('\\').any(is_reserved_component) {
        return Err(PathError::ReservedName);
    }
    // NTFS alternate data streams: any ':' other than the drive-letter colon.
    let after_drive = if norm.len() >= 2
        && norm.as_bytes()[1] == b':'
        && norm.as_bytes()[0].is_ascii_alphabetic()
    {
        &norm[2..]
    } else {
        &norm[..]
    };
    if cfg!(windows) && after_drive.contains(':') {
        return Err(PathError::AlternateDataStream);
    }
    if !Path::new(raw).is_absolute() {
        return Err(PathError::NotAbsolute);
    }
    if !has_blackbox_ext(Path::new(raw)) {
        return Err(PathError::WrongExtension);
    }
    Ok(())
}

/// Full validation; returns the canonical path to pass to the helper.
/// Symlinks/junctions are resolved and the *target* must also be a regular
/// `.blackbox` file within the size bound.
pub fn validate_open_path(raw: &str) -> Result<PathBuf, PathError> {
    check_syntax(raw)?;
    let canonical = fs::canonicalize(raw).map_err(|_| PathError::NotFound)?;
    // A mapped drive, symlink or junction may still resolve to a network
    // location; Windows canonical form is \\?\UNC\server\share\...
    let cs = canonical.to_string_lossy();
    if cs.starts_with("\\\\?\\UNC\\") || cs.starts_with("//") {
        return Err(PathError::UncPath);
    }
    if !has_blackbox_ext(&canonical) {
        return Err(PathError::WrongExtension);
    }
    let meta = fs::metadata(&canonical).map_err(|_| PathError::NotFound)?;
    if !meta.is_file() {
        return Err(PathError::NotAFile);
    }
    if meta.len() > MAX_CONTAINER_BYTES {
        return Err(PathError::TooLarge);
    }
    Ok(canonical)
}

/// Converts an OS path (drag-drop, dialog, argv) into the validated form.
pub fn validate_os_path(p: &Path) -> Result<PathBuf, PathError> {
    let s = p.to_str().ok_or(PathError::NotUtf8)?;
    validate_open_path(s)
}

/// Picks `.blackbox` file arguments from process argv (skipping argv[0] and
/// anything that looks like a flag). At most `max` are returned.
pub fn file_args<I: IntoIterator<Item = String>>(args: I, max: usize) -> Vec<String> {
    args.into_iter()
        .skip(1)
        .filter(|a| !a.starts_with('-'))
        .take(max)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn tmpdir(name: &str) -> PathBuf {
        let mut b = [0u8; 8];
        getrandom::fill(&mut b).unwrap();
        let d = std::env::temp_dir().join(format!("bbpath-{name}-{}", u64::from_le_bytes(b)));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn rejects_bad_syntax() {
        assert_eq!(check_syntax(""), Err(PathError::Empty));
        assert_eq!(
            check_syntax(&"a".repeat(MAX_PATH_BYTES + 1)),
            Err(PathError::TooLong)
        );
        assert_eq!(check_syntax("/x/a\0.blackbox"), Err(PathError::NulByte));
        assert_eq!(
            check_syntax(r"\\.\PhysicalDrive0"),
            Err(PathError::DeviceNamespace)
        );
        assert_eq!(
            check_syntax(r"\\?\GLOBALROOT\x.blackbox"),
            Err(PathError::DeviceNamespace)
        );
        assert_eq!(
            check_syntax("//./pipe/x.blackbox"),
            Err(PathError::DeviceNamespace)
        );
        assert_eq!(
            check_syntax("relative/file.blackbox"),
            Err(PathError::NotAbsolute)
        );
        assert_eq!(check_syntax("../file.blackbox"), Err(PathError::Traversal));
    }

    #[test]
    fn rejects_unc_and_network_paths() {
        for p in [
            r"\\server\share\x.blackbox",
            r"\\192.168.1.10\c$\x.blackbox",
            "//server/share/x.blackbox",
            r"\\attacker.example@SSL\DavWWWRoot\x.blackbox",
        ] {
            assert_eq!(check_syntax(p), Err(PathError::UncPath), "{p}");
        }
        // Verbatim UNC is caught as a device/verbatim namespace first.
        assert_eq!(
            check_syntax(r"\\?\UNC\server\share\x.blackbox"),
            Err(PathError::DeviceNamespace)
        );
    }

    #[test]
    fn rejects_traversal_components() {
        let base = std::env::temp_dir();
        let b = base.to_str().unwrap();
        for p in [
            format!("{b}/../x.blackbox"),
            format!("{b}/a/../../x.blackbox"),
            format!(r"{b}\a\..\x.blackbox"),
            r"C:\Users\..\..\Windows\x.blackbox".to_string(),
            "/home/u/../../etc/x.blackbox".to_string(),
        ] {
            let got = check_syntax(&p);
            // Relative-looking inputs may fail earlier on non-Windows hosts.
            assert!(
                got == Err(PathError::Traversal) || got == Err(PathError::NotAbsolute),
                "{p}: {got:?}"
            );
        }
        assert_eq!(
            check_syntax(&format!("{b}/a/../x.blackbox")),
            Err(PathError::Traversal)
        );
        // Single dots and dot-prefixed names are fine.
        assert!(check_syntax(&format!("{b}/.hidden/x.blackbox")).is_ok());
        assert!(check_syntax(&format!("{b}/..x/x.blackbox")).is_ok());
    }

    #[test]
    fn rejects_dos_device_names() {
        let b = std::env::temp_dir();
        for n in [
            "CON.blackbox",
            "con.blackbox",
            "NUL.blackbox",
            "nul.tar.blackbox",
            "AUX .blackbox",
            "PRN.blackbox",
            "COM1.blackbox",
            "lpt9.blackbox",
            "COM\u{b9}.blackbox",
            "CONIN$.blackbox",
        ] {
            let p = b.join(n);
            assert_eq!(
                check_syntax(p.to_str().unwrap()),
                Err(PathError::ReservedName),
                "{n}"
            );
        }
        for n in [
            "CONSOLE.blackbox",
            "COM10.blackbox",
            "nully.blackbox",
            "LPT.blackbox",
        ] {
            assert!(check_syntax(b.join(n).to_str().unwrap()).is_ok(), "{n}");
        }
        assert_eq!(
            check_syntax(&format!("{}/NUL/x.blackbox", b.to_str().unwrap())),
            Err(PathError::ReservedName)
        );
    }

    #[test]
    fn overlong_paths_are_rejected_before_any_io() {
        let b = std::env::temp_dir();
        let long = b.join(format!("{}.blackbox", "a".repeat(MAX_PATH_BYTES)));
        assert_eq!(
            validate_open_path(long.to_str().unwrap()),
            Err(PathError::TooLong)
        );
        // Multi-byte characters count by bytes, not chars.
        let long = b.join(format!(
            "{}.blackbox",
            "\u{05e9}".repeat(MAX_PATH_BYTES / 2)
        ));
        assert_eq!(
            check_syntax(long.to_str().unwrap()),
            Err(PathError::TooLong)
        );
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_os_path_is_rejected() {
        use std::os::unix::ffi::OsStrExt;
        let p = Path::new(std::ffi::OsStr::from_bytes(b"/tmp/\xff\xfe.blackbox"));
        assert_eq!(validate_os_path(p), Err(PathError::NotUtf8));
    }

    #[cfg(windows)]
    #[test]
    fn non_utf16_os_path_is_rejected() {
        use std::os::windows::ffi::OsStringExt;
        // Unpaired surrogate: valid for NTFS, not representable as UTF-8.
        let mut w: Vec<u16> = r"C:\x\".encode_utf16().collect();
        w.push(0xD800);
        w.extend(".blackbox".encode_utf16());
        let p = std::path::PathBuf::from(std::ffi::OsString::from_wide(&w));
        assert_eq!(validate_os_path(&p), Err(PathError::NotUtf8));
    }

    #[cfg(windows)]
    #[test]
    fn windows_forms_are_handled() {
        // Drive-relative and root-relative paths are not absolute.
        assert_eq!(check_syntax(r"C:x.blackbox"), Err(PathError::NotAbsolute));
        assert_eq!(check_syntax(r"\x\a.blackbox"), Err(PathError::NotAbsolute));
        // Trailing dot / space would be stripped by Win32: extension no longer matches.
        assert_eq!(
            check_syntax(r"C:\x\a.blackbox."),
            Err(PathError::WrongExtension)
        );
        assert_eq!(
            check_syntax(r"C:\x\a.blackbox "),
            Err(PathError::WrongExtension)
        );
        // Forward slashes are accepted as separators.
        assert!(check_syntax("C:/x/a.blackbox").is_ok());
    }

    #[cfg(windows)]
    #[test]
    fn rejects_ads_on_windows() {
        assert_eq!(
            check_syntax(r"C:\x\a.blackbox:secret"),
            Err(PathError::AlternateDataStream)
        );
        assert_eq!(
            check_syntax(r"C:\x\a.txt:x.blackbox"),
            Err(PathError::AlternateDataStream)
        );
        assert!(check_syntax(r"C:\x\a.blackbox").is_ok());
    }

    #[test]
    fn rejects_wrong_extension() {
        let abs = std::env::temp_dir().join("a.pdf");
        assert_eq!(
            check_syntax(abs.to_str().unwrap()),
            Err(PathError::WrongExtension)
        );
        let abs = std::env::temp_dir().join("a.blackbox.exe");
        assert_eq!(
            check_syntax(abs.to_str().unwrap()),
            Err(PathError::WrongExtension)
        );
        let abs = std::env::temp_dir().join("A.BLACKBOX");
        assert!(check_syntax(abs.to_str().unwrap()).is_ok());
    }

    #[test]
    fn validates_real_file_and_rejects_dirs_and_missing() {
        let d = tmpdir("ok");
        let f = d.join("doc.blackbox");
        fs::File::create(&f)
            .unwrap()
            .write_all(b"ciphertext")
            .unwrap();
        let c = validate_open_path(f.to_str().unwrap()).unwrap();
        assert!(c.is_absolute());
        assert_eq!(
            validate_open_path(d.join("missing.blackbox").to_str().unwrap()),
            Err(PathError::NotFound)
        );
        let sub = d.join("dir.blackbox");
        fs::create_dir(&sub).unwrap();
        assert_eq!(
            validate_open_path(sub.to_str().unwrap()),
            Err(PathError::NotAFile)
        );
        fs::remove_dir_all(&d).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn symlink_to_non_blackbox_is_rejected() {
        let d = tmpdir("ln");
        let target = d.join("secret.pdf");
        fs::write(&target, b"x").unwrap();
        let link = d.join("innocent.blackbox");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert_eq!(
            validate_open_path(link.to_str().unwrap()),
            Err(PathError::WrongExtension)
        );
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn file_args_skips_argv0_and_flags() {
        let v = file_args(
            [
                "viewer.exe",
                "--flag",
                "C:\\a.blackbox",
                "C:\\b.blackbox",
                "C:\\c.blackbox",
            ]
            .map(String::from),
            2,
        );
        assert_eq!(
            v,
            vec!["C:\\a.blackbox".to_string(), "C:\\b.blackbox".to_string()]
        );
    }
}
