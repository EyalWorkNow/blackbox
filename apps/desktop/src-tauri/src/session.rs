//! Login session cache and login-URL policy.
//!
//! The helper hands back a DPoP-bound access token plus its private DPoP key after a fresh
//! login (`bbhelper open --session-stdin`). The viewer keeps it ONLY in the OS keystore
//! (macOS Keychain, Windows Credential Manager, Secret Service on Linux) through the
//! `keyring` crate, and passes it back to the helper over stdin on the next open. If the
//! keystore is unavailable nothing is cached (the user logs in again); there is no file
//! fallback. A cached session is not authorization: every open still needs a KAS key
//! release decided server-side.

use std::sync::Arc;
use zeroize::Zeroizing;

/// Upper bound on a session blob (JWK + JWT + framing).
pub const MAX_SESSION_BYTES: usize = 32 * 1024;

/// Where sessions live. Implementations must never write the secret to a plain file.
pub trait SessionStore: Send + Sync {
    fn load(&self) -> Option<Zeroizing<String>>;
    fn save(&self, session: &str);
    fn clear(&self);
}

/// OS keystore entry via `keyring` (one entry per IdP authorization endpoint + client).
pub struct KeyringStore {
    service: String,
    account: String,
}

impl KeyringStore {
    pub const SERVICE: &'static str = "dev.blackbox.viewer.session";

    pub fn new(service: &str, auth_endpoint: &str, client_id: &str) -> Self {
        Self {
            service: service.to_string(),
            account: format!("{client_id} {auth_endpoint}"),
        }
    }

    fn entry(&self) -> Option<keyring::Entry> {
        keyring::Entry::new(&self.service, &self.account).ok()
    }

    /// Whether the platform keystore could be initialised.
    pub fn available() -> bool {
        keyring::Entry::store_status().is_ok()
    }
}

impl SessionStore for KeyringStore {
    fn load(&self) -> Option<Zeroizing<String>> {
        let s = Zeroizing::new(self.entry()?.get_password().ok()?);
        (s.len() <= MAX_SESSION_BYTES).then_some(s)
    }
    fn save(&self, session: &str) {
        if let Some(e) = self.entry() {
            let _ = e.set_password(session);
        }
    }
    fn clear(&self) {
        if let Some(e) = self.entry() {
            let _ = e.delete_credential();
        }
    }
}

/// Validates the shape of a session object returned by the helper and re-serialises it
/// (so only the three expected fields are ever stored).
pub fn sanitize_session(v: &serde_json::Value) -> Option<Zeroizing<String>> {
    let o = v.as_object()?;
    if o.len() != 3 {
        return None;
    }
    let jwk = o.get("dpop_jwk")?.as_object()?;
    let tok = o.get("access_token")?.as_str()?;
    let exp = o.get("expires_at")?.as_i64()?;
    if tok.is_empty() || exp <= 0 || !jwk.contains_key("d") {
        return None;
    }
    let s = Zeroizing::new(serde_json::to_string(v).ok()?);
    (s.len() <= MAX_SESSION_BYTES).then_some(s)
}

/// Opens a URL in the user's system browser. Injected so tests never launch one.
pub type Opener = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// Real opener: the OS default browser (LaunchServices / ShellExecute / xdg-open).
pub fn system_browser() -> Opener {
    Arc::new(|u: &str| webbrowser::open(u).is_ok())
}

/// Which login URLs the viewer will open: only an OAuth authorization request (code +
/// PKCE S256, loopback redirect) to exactly the configured authorization endpoint.
#[derive(Clone)]
pub struct LoginPolicy {
    pub auth_endpoint: String,
    pub opener: Opener,
}

impl std::fmt::Debug for LoginPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "LoginPolicy({})", self.auth_endpoint)
    }
}

/// Returns whether `candidate` is an authorization request we may open.
pub fn valid_login_url(candidate: &str, auth_endpoint: &str) -> bool {
    let (Ok(u), Ok(ep)) = (
        tauri::Url::parse(candidate),
        tauri::Url::parse(auth_endpoint),
    ) else {
        return false;
    };
    if u.scheme() != "https" || ep.scheme() != "https" {
        return false;
    }
    if !u.username().is_empty() || u.password().is_some() || u.fragment().is_some() {
        return false;
    }
    if u.host_str() != ep.host_str()
        || u.port_or_known_default() != ep.port_or_known_default()
        || u.path() != ep.path()
    {
        return false;
    }
    let q: std::collections::HashMap<_, _> = u.query_pairs().into_owned().collect();
    let get = |k: &str| q.get(k).map(String::as_str);
    get("response_type") == Some("code")
        && get("code_challenge_method") == Some("S256")
        && get("code_challenge").is_some_and(|c| c.len() >= 43)
        && get("state").is_some_and(|s| !s.is_empty())
        && get("redirect_uri").is_some_and(|r| {
            tauri::Url::parse(r).is_ok_and(|r| {
                r.scheme() == "http"
                    && r.host_str() == Some("127.0.0.1")
                    && r.port().is_some()
                    && r.path() == "/callback"
            })
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const EP: &str =
        "https://idp.example.test:8443/auth/realms/blackbox/protocol/openid-connect/auth";

    fn good() -> String {
        format!(
            "{EP}?client_id=bb-dev-cli&code_challenge={}&code_challenge_method=S256&redirect_uri=http%3A%2F%2F127.0.0.1%3A50123%2Fcallback&response_type=code&scope=openid&state=abc",
            "x".repeat(43)
        )
    }

    #[test]
    fn only_pkce_requests_to_the_configured_endpoint_are_opened() {
        assert!(valid_login_url(&good(), EP));
        let bad = [
            good().replace("https://idp.example.test:8443", "https://evil.test:8443"),
            good().replace(":8443", ":9443"),
            good().replace("https://", "http://"),
            good().replace("/auth?", "/other?"),
            good().replace("S256", "plain"),
            good().replace("response_type=code", "response_type=token"),
            good().replace("127.0.0.1%3A50123", "evil.test%3A50123"),
            good().replace("%2Fcallback", "%2Fx"),
            good().replace("&state=abc", ""),
            good().replace(&"x".repeat(43), "short"),
            format!("{}#frag", good()),
            good().replace("https://", "https://user:pw@"),
            "file:///etc/passwd".to_string(),
            "javascript:alert(1)".to_string(),
            String::new(),
        ];
        for b in bad {
            assert!(!valid_login_url(&b, EP), "{b}");
        }
        assert!(!valid_login_url(
            &good(),
            "http://idp.example.test:8443/auth"
        ));
    }

    #[test]
    fn session_shape_is_strict() {
        let ok = json!({"dpop_jwk": {"kty":"EC","d":"x"}, "access_token": "t", "expires_at": 1});
        assert!(sanitize_session(&ok).is_some());
        for b in [
            json!({"dpop_jwk": {"kty":"EC"}, "access_token": "t", "expires_at": 1}),
            json!({"dpop_jwk": {"kty":"EC","d":"x"}, "access_token": "", "expires_at": 1}),
            json!({"dpop_jwk": {"kty":"EC","d":"x"}, "access_token": "t", "expires_at": 0}),
            json!({"dpop_jwk": {"kty":"EC","d":"x"}, "access_token": "t", "expires_at": 1, "x": 1}),
            json!({"dpop_jwk": "x", "access_token": "t", "expires_at": 1}),
            json!({"dpop_jwk": {"d": "x".repeat(MAX_SESSION_BYTES)}, "access_token": "t", "expires_at": 1}),
            json!("x"),
        ] {
            assert!(sanitize_session(&b).is_none(), "{b}");
        }
    }
}
