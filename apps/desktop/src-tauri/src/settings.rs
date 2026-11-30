//! Connection settings of the installed app (DESK protected upload).
//!
//! A Finder-launched app has no `BB_*` environment, so the viewer keeps its backend
//! endpoints in `settings.json` in the app's config directory
//! (`~/Library/Application Support/dev.blackbox.viewer/` on macOS). The file holds only
//! public configuration — URLs, the OAuth client id and the path of the CA bundle that
//! pins TLS — never a token, key or secret. The first-run screen writes it; the `BB_*`
//! environment, when complete, still wins (development).

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const FILE: &str = "settings.json";

/// The app's per-user config directory (macOS: ~/Library/Application Support/<id>;
/// Windows: %APPDATA%\<id>; Linux: $XDG_CONFIG_HOME/<id> or ~/.config/<id>).
pub fn config_dir() -> Option<PathBuf> {
    const ID: &str = "dev.blackbox.viewer";
    #[cfg(target_os = "macos")]
    let base =
        std::env::var_os("HOME").map(|h| PathBuf::from(h).join("Library/Application Support"));
    #[cfg(windows)]
    let base = std::env::var_os("APPDATA").map(PathBuf::from);
    #[cfg(not(any(target_os = "macos", windows)))]
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")));
    base.filter(|b| b.is_absolute()).map(|b| b.join(ID))
}
const MAX_URL: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// Control API origin (Data Pool: catalog, upload, download).
    pub control_url: String,
    /// KAS gateway origin (key release; also the TDF platform endpoint).
    pub gateway_url: String,
    pub auth_endpoint: String,
    pub token_endpoint: String,
    pub client_id: String,
    /// CA bundle that pins every TLS connection of the helper (absolute path).
    pub ca_file: PathBuf,
    /// SHA-256 of the CA certificate the user confirmed (bbhelper ca-check). Empty only for
    /// settings taken from the `BB_*` environment (development).
    #[serde(default)]
    pub ca_sha256: String,
}

/// An https URL without user info, query or fragment; `origin_only` also forbids a path.
pub fn valid_https(u: &str, origin_only: bool) -> bool {
    if u.is_empty() || u.len() > MAX_URL {
        return false;
    }
    let Ok(p) = tauri::Url::parse(u) else {
        return false;
    };
    p.scheme() == "https"
        && p.host_str().is_some_and(|h| !h.is_empty())
        && p.username().is_empty()
        && p.password().is_none()
        && p.query().is_none()
        && p.fragment().is_none()
        && if origin_only {
            p.path() == "/" && !u.ends_with('/')
        } else {
            !u.contains("..")
        }
}

fn valid_client_id(c: &str) -> bool {
    (1..=64).contains(&c.len())
        && c.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

impl Settings {
    /// Every field well-formed; the CA file is an absolute path to an existing file.
    pub fn validate(&self) -> Result<(), &'static str> {
        if !valid_https(&self.control_url, true) {
            return Err("control_url");
        }
        if !valid_https(&self.gateway_url, true) {
            return Err("gateway_url");
        }
        if !valid_https(&self.auth_endpoint, false) {
            return Err("auth_endpoint");
        }
        if !valid_https(&self.token_endpoint, false) {
            return Err("token_endpoint");
        }
        if !valid_client_id(&self.client_id) {
            return Err("client_id");
        }
        if !self.ca_file.is_absolute() || !self.ca_file.is_file() {
            return Err("ca_file");
        }
        if !self.ca_sha256.is_empty()
            && (self.ca_sha256.len() != 64
                || !self.ca_sha256.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err("ca_sha256");
        }
        Ok(())
    }

    /// Settings from a complete `BB_*` environment (development), if present.
    pub fn from_env() -> Option<Settings> {
        let v = |k: &str| std::env::var(k).ok().filter(|s| !s.is_empty());
        let gw = v("BB_KAS_URL").or_else(|| v("BB_PLATFORM_URL"))?;
        Some(Settings {
            control_url: v("BB_CONTROL_API").unwrap_or_default(),
            gateway_url: gw,
            auth_endpoint: v("BB_AUTH_ENDPOINT")?,
            token_endpoint: v("BB_TOKEN_ENDPOINT")?,
            client_id: v("BB_CLIENT_ID")?,
            ca_file: PathBuf::from(v("BB_CA_FILE")?),
            ca_sha256: String::new(),
        })
    }

    pub fn load(dir: &Path) -> Option<Settings> {
        let b = std::fs::read(dir.join(FILE)).ok()?;
        if b.len() > 16 * 1024 {
            return None;
        }
        let s: Settings = serde_json::from_slice(&b).ok()?;
        s.validate().ok()?;
        Some(s)
    }

    /// Loads the settings and re-vets the CA on every start: the file must still pass
    /// `check` (bbhelper ca-check) AND have exactly the fingerprint the user confirmed. A CA
    /// file that was replaced or edited since then is refused (the app falls back to the
    /// settings screen).
    pub fn load_vetted(
        dir: &Path,
        check: impl Fn(&Path) -> Result<String, String>,
    ) -> Option<Settings> {
        let s = Self::load(dir)?;
        if s.ca_sha256.is_empty() {
            return None;
        }
        match check(&s.ca_file) {
            Ok(sha) if sha.eq_ignore_ascii_case(&s.ca_sha256) => Some(s),
            _ => None,
        }
    }

    /// Writes the file (owner-only permissions on Unix) after validating.
    pub fn save(&self, dir: &Path) -> Result<(), &'static str> {
        self.validate()?;
        std::fs::create_dir_all(dir).map_err(|_| "config directory")?;
        let tmp = dir.join(format!("{FILE}.tmp"));
        let body = serde_json::to_vec_pretty(self).map_err(|_| "encode")?;
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)
                .map_err(|_| "write")?;
            f.write_all(&body).map_err(|_| "write")?;
        }
        #[cfg(not(unix))]
        std::fs::write(&tmp, &body).map_err(|_| "write")?;
        std::fs::rename(&tmp, dir.join(FILE)).map_err(|_| "write")
    }

    /// The helper's environment for these settings. The helper trusts only `ca_file`.
    pub fn helper_env(&self, audit_log: &Path) -> Vec<(String, String)> {
        let mut e = vec![
            ("BB_PLATFORM_URL".to_string(), self.gateway_url.clone()),
            ("BB_KAS_URL".to_string(), self.gateway_url.clone()),
            ("BB_KAS_ALLOWLIST".to_string(), self.gateway_url.clone()),
            ("BB_AUTH_ENDPOINT".to_string(), self.auth_endpoint.clone()),
            ("BB_TOKEN_ENDPOINT".to_string(), self.token_endpoint.clone()),
            ("BB_CLIENT_ID".to_string(), self.client_id.clone()),
            (
                "BB_CA_FILE".to_string(),
                self.ca_file.to_string_lossy().into_owned(),
            ),
            (
                "BB_AUDIT_LOG".to_string(),
                audit_log.to_string_lossy().into_owned(),
            ),
        ];
        if !self.control_url.is_empty() {
            e.push(("BB_CONTROL_API".to_string(), self.control_url.clone()));
        }
        // The helper re-checks the CA file against the fingerprint the user confirmed.
        if !self.ca_sha256.is_empty() {
            e.push(("BB_CA_SHA256".to_string(), self.ca_sha256.clone()));
        }
        e
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good(ca: &Path) -> Settings {
        Settings {
            control_url: "https://localhost:18090".into(),
            gateway_url: "https://localhost:18100".into(),
            auth_endpoint:
                "https://localhost:18180/auth/realms/blackbox/protocol/openid-connect/auth".into(),
            token_endpoint:
                "https://localhost:18180/auth/realms/blackbox/protocol/openid-connect/token".into(),
            client_id: "bb-desktop".into(),
            ca_file: ca.to_path_buf(),
            ca_sha256: "ab".repeat(32),
        }
    }

    fn tmp() -> PathBuf {
        let d = std::env::temp_dir().join(format!("bbsettings-{}", crate::state::random_hex(6)));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn round_trip_and_strict_validation() {
        let d = tmp();
        let ca = d.join("ca.pem");
        std::fs::write(&ca, b"-----BEGIN CERTIFICATE-----\n").unwrap();
        let s = good(&ca);
        s.save(&d).unwrap();
        assert_eq!(Settings::load(&d), Some(s.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(d.join(FILE))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0, "settings readable by others");
        }
        let bad = [
            Settings {
                control_url: "http://localhost:18090".into(),
                ..s.clone()
            },
            Settings {
                control_url: "https://localhost:18090/v1".into(),
                ..s.clone()
            },
            Settings {
                gateway_url: "https://user:pw@localhost:18100".into(),
                ..s.clone()
            },
            Settings {
                auth_endpoint: "https://idp/auth?x=1".into(),
                ..s.clone()
            },
            Settings {
                token_endpoint: "javascript:alert(1)".into(),
                ..s.clone()
            },
            Settings {
                client_id: "bad id".into(),
                ..s.clone()
            },
            Settings {
                ca_file: PathBuf::from("relative.pem"),
                ..s.clone()
            },
            Settings {
                ca_file: d.join("missing.pem"),
                ..s.clone()
            },
        ];
        for b in bad {
            assert!(b.validate().is_err(), "{b:?}");
        }
        // Unknown fields (e.g. a smuggled token) are refused on load.
        std::fs::write(
            d.join(FILE),
            br#"{"control_url":"https://a","access_token":"x"}"#,
        )
        .unwrap();
        assert_eq!(Settings::load(&d), None);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn helper_env_pins_the_ca_and_names_every_endpoint() {
        let s = good(Path::new("/etc/ca.pem"));
        let e = s.helper_env(Path::new("/tmp/audit.jsonl"));
        let get = |k: &str| e.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        assert_eq!(get("BB_CA_FILE"), Some("/etc/ca.pem"));
        assert_eq!(get("BB_CONTROL_API"), Some("https://localhost:18090"));
        assert_eq!(get("BB_KAS_ALLOWLIST"), Some("https://localhost:18100"));
        assert_eq!(get("BB_CLIENT_ID"), Some("bb-desktop"));
        let fp = "ab".repeat(32);
        assert_eq!(
            get("BB_CA_SHA256"),
            Some(fp.as_str()),
            "the confirmed CA fingerprint must reach the helper"
        );
    }

    #[test]
    fn load_revets_the_ca_fingerprint() {
        let d = tmp();
        let ca = d.join("ca.pem");
        std::fs::write(&ca, b"-----BEGIN CERTIFICATE-----\n").unwrap();
        good(&ca).save(&d).unwrap();
        let same = |_: &Path| Ok::<_, String>("ab".repeat(32));
        let replaced = |_: &Path| Ok::<_, String>("cd".repeat(32));
        let refused = |_: &Path| Err::<String, _>("bundle".to_string());
        assert!(Settings::load_vetted(&d, same).is_some());
        assert!(
            Settings::load_vetted(&d, replaced).is_none(),
            "a replaced CA file was accepted"
        );
        assert!(
            Settings::load_vetted(&d, refused).is_none(),
            "a CA failing ca-check was accepted"
        );
        let mut no_fp = good(&ca);
        no_fp.ca_sha256.clear();
        no_fp.save(&d).unwrap();
        assert!(
            Settings::load_vetted(&d, same).is_none(),
            "settings without a confirmed fingerprint"
        );
        std::fs::remove_dir_all(&d).unwrap();
    }
}
