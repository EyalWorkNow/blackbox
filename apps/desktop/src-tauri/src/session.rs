//! Login session cache and login-URL policy.
//!
//! The helper hands back a DPoP-bound access token plus its private DPoP key after a fresh
//! login (`bbhelper open --session-stdin`). The viewer keeps it ONLY in the OS keystore
//! (macOS Keychain, Windows Credential Manager, Secret Service on Linux) through the
//! `keyring` crate, and passes it back to the helper over stdin on the next open. If the
//! keystore is unavailable nothing is cached (the user logs in again); there is no file
//! fallback. A cached session is not authorization: every open still needs a KAS key
//! release decided server-side.
//!
//! One active session per (IdP authorization endpoint, client): a new login replaces it,
//! `sign_out` deletes it. Reuse is capped at [`MAX_REUSE`] after it was stored, whatever
//! the token's own expiry says.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

/// Upper bound on a session blob (JWK + JWT + framing).
pub const MAX_SESSION_BYTES: usize = 32 * 1024;
/// Bytes per keystore entry. Windows Credential Manager limits a credential blob to
/// 2560 bytes (CRED_MAX_CREDENTIAL_BLOB_SIZE); sessions are split across entries.
pub const CHUNK_BYTES: usize = 2000;
pub const MAX_CHUNKS: usize = 24;
/// Client-side cap on how long a stored session may be reused.
pub const MAX_REUSE: Duration = Duration::from_secs(600);

/// Where sessions live. Implementations must never write the secret to a plain file.
pub trait SessionStore: Send + Sync {
    fn load(&self) -> Option<Zeroizing<String>>;
    /// Returns false if the session could not be stored (nothing is kept then).
    fn save(&self, session: &str) -> bool;
    fn clear(&self);
}

/// A credential-store operation failed (details deliberately dropped: they may name the
/// account or carry platform text).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreError;

/// One named secret slot in a credential store.
pub trait SecretBackend: Send + Sync {
    /// `Ok(None)`: no such entry. `Err`: the store failed.
    fn get(&self, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError>;
    fn set(&self, account: &str, value: &[u8]) -> Result<(), StoreError>;
    fn delete(&self, account: &str);
}

/// The OS keystore through `keyring` (binary secrets, no text re-encoding).
pub struct KeyringBackend {
    service: String,
}

impl SecretBackend for KeyringBackend {
    fn get(&self, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
        let e = keyring::Entry::new(&self.service, account).map_err(|_| StoreError)?;
        match e.get_secret() {
            Ok(v) => Ok(Some(Zeroizing::new(v))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(_) => Err(StoreError),
        }
    }
    fn set(&self, account: &str, value: &[u8]) -> Result<(), StoreError> {
        let e = keyring::Entry::new(&self.service, account).map_err(|_| StoreError)?;
        e.set_secret(value).map_err(|_| StoreError)
    }
    fn delete(&self, account: &str) {
        if let Ok(e) = keyring::Entry::new(&self.service, account) {
            let _ = e.delete_credential();
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Session stored as `{"saved_at":<unix>,"session":{...}}`, split into numbered entries
/// `<account>#0`, `<account>#1`, ... of at most [`CHUNK_BYTES`].
pub struct ChunkedStore<B: SecretBackend> {
    backend: B,
    account: String,
    clock: fn() -> u64,
}

pub type KeyringStore = ChunkedStore<KeyringBackend>;

impl KeyringStore {
    pub const SERVICE: &'static str = "dev.blackbox.viewer.session";

    pub fn new(service: &str, auth_endpoint: &str, client_id: &str) -> Self {
        ChunkedStore::with_backend(
            KeyringBackend {
                service: service.to_string(),
            },
            &format!("{client_id} {auth_endpoint}"),
            unix_now,
        )
    }

    /// Whether the platform keystore could be initialised.
    pub fn available() -> bool {
        keyring::Entry::store_status().is_ok()
    }
}

impl<B: SecretBackend> ChunkedStore<B> {
    pub fn with_backend(backend: B, account: &str, clock: fn() -> u64) -> Self {
        Self {
            backend,
            account: account.to_string(),
            clock,
        }
    }

    fn slot(&self, i: usize) -> String {
        format!("{}#{i}", self.account)
    }

    fn read_all(&self) -> Option<Zeroizing<Vec<u8>>> {
        let mut out = Zeroizing::new(Vec::new());
        for i in 0..MAX_CHUNKS {
            match self.backend.get(&self.slot(i)).ok()? {
                Some(c) => {
                    if c.len() > CHUNK_BYTES || out.len() + c.len() > MAX_SESSION_BYTES + 64 {
                        return None;
                    }
                    out.extend_from_slice(&c);
                    if c.len() < CHUNK_BYTES {
                        return Some(out);
                    }
                }
                None => return (i > 0).then_some(out),
            }
        }
        None
    }
}

impl<B: SecretBackend> SessionStore for ChunkedStore<B> {
    fn load(&self) -> Option<Zeroizing<String>> {
        let raw = self.read_all()?;
        let v: serde_json::Value = match serde_json::from_slice(&raw) {
            Ok(v) => v,
            Err(_) => {
                self.clear();
                return None;
            }
        };
        let now = (self.clock)();
        let saved = v.get("saved_at").and_then(|s| s.as_u64()).unwrap_or(0);
        let fresh = saved <= now + 60 && now.saturating_sub(saved) <= MAX_REUSE.as_secs();
        let session = v.get("session").and_then(sanitize_session);
        match (fresh, session) {
            (true, Some(s)) => Some(s),
            _ => {
                self.clear();
                None
            }
        }
    }

    fn save(&self, session: &str) -> bool {
        let Ok(inner) = serde_json::from_str::<serde_json::Value>(session) else {
            return false;
        };
        let wrapped = serde_json::json!({"saved_at": (self.clock)(), "session": inner});
        let Ok(blob) = serde_json::to_vec(&wrapped).map(Zeroizing::new) else {
            return false;
        };
        if blob.len() > MAX_SESSION_BYTES + 64 {
            return false;
        }
        // An exact multiple of CHUNK_BYTES gets an empty terminating chunk.
        let mut chunks: Vec<&[u8]> = blob.chunks(CHUNK_BYTES).collect();
        if blob.len() % CHUNK_BYTES == 0 {
            chunks.push(&[]);
        }
        if chunks.len() > MAX_CHUNKS {
            return false;
        }
        for (i, c) in chunks.iter().enumerate() {
            if self.backend.set(&self.slot(i), c).is_err() {
                self.clear();
                return false;
            }
        }
        for i in chunks.len()..MAX_CHUNKS {
            self.backend.delete(&self.slot(i));
        }
        true
    }

    fn clear(&self) {
        for i in 0..MAX_CHUNKS {
            self.backend.delete(&self.slot(i));
        }
    }
}

/// The device key: the private P-256 DPoP key that the control plane enrolls as this
/// device. Unlike the session it has no reuse cap and survives sign-out and re-login (a
/// new key would be a new, unapproved device). It lives ONLY in the OS keystore (one entry,
/// a few hundred bytes); it is handed to the helper over stdin, never to the WebView.
pub trait DeviceKeyStore: Send + Sync {
    fn load(&self) -> Option<Zeroizing<String>>;
    fn save(&self, jwk: &serde_json::Value) -> bool;
    fn clear(&self);
    /// Tenants this key was enrolled in (recorded by the viewer; shown before a rotation).
    fn tenants(&self) -> Vec<String> {
        Vec::new()
    }
    fn add_tenant(&self, _tenant: &str) {}
    /// Missing vs present vs corrupt: a corrupt entry is never silently replaced.
    fn status(&self) -> KeyStatus {
        if self.load().is_some() {
            KeyStatus::Present
        } else {
            KeyStatus::Missing
        }
    }
}

/// State of the device-key entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyStatus {
    Missing,
    Present,
    /// An entry exists but is not a well-formed device key.
    Corrupt,
    /// The keystore itself failed.
    Unavailable,
}

/// Stand-in when the OS keystore cannot be opened: no key can be kept, so the viewer
/// refuses to log in with a throw-away ("shadow") key and says why (DEVICE_KEY_UNAVAILABLE).
pub struct UnavailableKeyStore;

impl DeviceKeyStore for UnavailableKeyStore {
    fn load(&self) -> Option<Zeroizing<String>> {
        None
    }
    fn save(&self, _jwk: &serde_json::Value) -> bool {
        false
    }
    fn clear(&self) {}
    fn status(&self) -> KeyStatus {
        KeyStatus::Unavailable
    }
}

fn valid_tenant(t: &str) -> bool {
    t.len() == 36
        && t.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_digit() || (b'a'..=b'f').contains(&b),
        })
}

/// Validates a private EC P-256 JWK and re-serialises only `crv, d, kty, x, y`.
pub fn sanitize_device_key(v: &serde_json::Value) -> Option<Zeroizing<String>> {
    let o = v.as_object()?;
    const ALLOWED: [&str; 7] = ["crv", "d", "kty", "x", "y", "kid", "alg"];
    if o.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
        return None;
    }
    if o.get("kty")?.as_str()? != "EC" || o.get("crv")?.as_str()? != "P-256" {
        return None;
    }
    let part = |k: &str| -> Option<&str> {
        let s = o.get(k)?.as_str()?;
        (40..=48).contains(&s.len()).then_some(s).filter(|s| {
            s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
    };
    let (d, x, y) = (part("d")?, part("x")?, part("y")?);
    let out = serde_json::json!({"crv": "P-256", "d": d, "kty": "EC", "x": x, "y": y});
    serde_json::to_string(&out).ok().map(Zeroizing::new)
}

/// Device key in one credential-store entry (`device <client> <endpoint>`).
pub struct DeviceKeyEntry<B: SecretBackend> {
    backend: B,
    account: String,
}

pub type KeyringDeviceKey = DeviceKeyEntry<KeyringBackend>;

impl KeyringDeviceKey {
    pub const SERVICE: &'static str = "dev.blackbox.viewer.device";

    pub fn new(service: &str, auth_endpoint: &str, client_id: &str) -> Self {
        DeviceKeyEntry::with_backend(
            KeyringBackend {
                service: service.to_string(),
            },
            &format!("{client_id} {auth_endpoint}"),
        )
    }
}

impl<B: SecretBackend> DeviceKeyEntry<B> {
    pub fn with_backend(backend: B, account: &str) -> Self {
        Self {
            backend,
            account: format!("device {account}"),
        }
    }
}

impl<B: SecretBackend> DeviceKeyStore for DeviceKeyEntry<B> {
    fn load(&self) -> Option<Zeroizing<String>> {
        let raw = self.backend.get(&self.account).ok()??;
        let v: serde_json::Value = serde_json::from_slice(&raw).ok()?;
        sanitize_device_key(&v)
    }
    fn save(&self, jwk: &serde_json::Value) -> bool {
        match sanitize_device_key(jwk) {
            Some(s) => self.backend.set(&self.account, s.as_bytes()).is_ok(),
            None => false,
        }
    }
    fn clear(&self) {
        self.backend.delete(&self.account);
        self.backend.delete(&format!("tenants {}", self.account));
    }
    fn tenants(&self) -> Vec<String> {
        let Ok(Some(raw)) = self.backend.get(&format!("tenants {}", self.account)) else {
            return Vec::new();
        };
        serde_json::from_slice::<Vec<String>>(&raw)
            .unwrap_or_default()
            .into_iter()
            .filter(|t| valid_tenant(t))
            .take(64)
            .collect()
    }
    fn add_tenant(&self, tenant: &str) {
        if !valid_tenant(tenant) {
            return;
        }
        let mut ts = self.tenants();
        if !ts.iter().any(|t| t == tenant) {
            ts.push(tenant.to_string());
            if let Ok(b) = serde_json::to_vec(&ts) {
                let _ = self.backend.set(&format!("tenants {}", self.account), &b);
            }
        }
    }
    fn status(&self) -> KeyStatus {
        match self.backend.get(&self.account) {
            Err(_) => KeyStatus::Unavailable,
            Ok(None) => KeyStatus::Missing,
            Ok(Some(raw)) => match serde_json::from_slice::<serde_json::Value>(&raw)
                .ok()
                .and_then(|v| sanitize_device_key(&v))
            {
                Some(_) => KeyStatus::Present,
                None => KeyStatus::Corrupt,
            },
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
/// PKCE S256, loopback redirect) for the configured client to exactly the configured
/// authorization endpoint.
#[derive(Clone)]
pub struct LoginPolicy {
    pub auth_endpoint: String,
    pub client_id: String,
    pub opener: Opener,
}

impl std::fmt::Debug for LoginPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "LoginPolicy({} {})", self.client_id, self.auth_endpoint)
    }
}

const REQUIRED: [&str; 7] = [
    "response_type",
    "client_id",
    "redirect_uri",
    "scope",
    "state",
    "code_challenge",
    "code_challenge_method",
];
/// `prompt`, `max_age` and `acr_values` appear only in a step-up login (RFC 9470) that the
/// helper starts when an upload demands a fresh strong authentication; their values are
/// pinned below.
const OPTIONAL: [&str; 4] = ["nonce", "prompt", "max_age", "acr_values"];
/// The exact scope values bbhelper requests (idp.PKCELogin: `openid`). Anything wider
/// (e.g. `offline_access`) is refused.
const ALLOWED_SCOPES: [&str; 1] = ["openid"];

fn token_chars(s: &str, extra: &[u8]) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b) || extra.contains(&b))
}

/// `http://127.0.0.1:<port>/callback`, compared as a string (no parser normalisation).
fn loopback_redirect(r: &str) -> bool {
    let Some(port) = r
        .strip_prefix("http://127.0.0.1:")
        .and_then(|p| p.strip_suffix("/callback"))
    else {
        return false;
    };
    !port.is_empty()
        && port.len() <= 5
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u32>().is_ok_and(|p| (1..=65535).contains(&p))
}

/// Returns whether `candidate` is an authorization request we may open: https, exactly
/// the configured endpoint, no userinfo/fragment, each parameter at most once, only the
/// parameters an authorization-code + PKCE request needs (anything else, e.g. `request`,
/// `request_uri`, `response_mode`, is refused), the configured `client_id`, and a loopback
/// `/callback` redirect.
pub fn valid_login_url(candidate: &str, policy: &LoginPolicy) -> bool {
    let (Ok(u), Ok(ep)) = (
        tauri::Url::parse(candidate),
        tauri::Url::parse(&policy.auth_endpoint),
    ) else {
        return false;
    };
    if u.scheme() != "https" || ep.scheme() != "https" || ep.query().is_some() {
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
    let mut seen = HashSet::new();
    let mut ok = true;
    let mut get = std::collections::HashMap::new();
    for (k, v) in u.query_pairs() {
        let k = k.into_owned();
        if !seen.insert(k.clone())
            || !(REQUIRED.contains(&k.as_str()) || OPTIONAL.contains(&k.as_str()))
        {
            ok = false;
        }
        get.insert(k, v.into_owned());
    }
    if !ok || !REQUIRED.iter().all(|k| get.contains_key(*k)) {
        return false;
    }
    let g = |k: &str| get[k].as_str();
    let challenge = g("code_challenge");
    let state = g("state");
    g("response_type") == "code"
        && g("client_id") == policy.client_id
        && g("code_challenge_method") == "S256"
        && (43..=128).contains(&challenge.len())
        && token_chars(challenge, b"")
        && !state.is_empty()
        && state.len() <= 512
        && token_chars(state, b"")
        && ALLOWED_SCOPES.contains(&g("scope"))
        && get
            .get("nonce")
            .is_none_or(|n| !n.is_empty() && n.len() <= 512 && token_chars(n, b""))
        && get.get("prompt").is_none_or(|v| v == "login")
        && get.get("max_age").is_none_or(|v| v == "0")
        && get.get("acr_values").is_none_or(|v| {
            (1..=128).contains(&v.len())
                && v.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'_' | b' ' | b'-')
                })
        })
        && loopback_redirect(g("redirect_uri"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, Ordering};

    const EP: &str =
        "https://idp.example.test:8443/auth/realms/blackbox/protocol/openid-connect/auth";

    fn policy() -> LoginPolicy {
        LoginPolicy {
            auth_endpoint: EP.into(),
            client_id: "bb-dev-cli".into(),
            opener: Arc::new(|_| true),
        }
    }

    fn good() -> String {
        format!(
            "{EP}?client_id=bb-dev-cli&code_challenge={}&code_challenge_method=S256&redirect_uri=http%3A%2F%2F127.0.0.1%3A50123%2Fcallback&response_type=code&scope=openid&state=abc",
            "x".repeat(43)
        )
    }

    #[test]
    fn only_pkce_requests_to_the_configured_endpoint_are_opened() {
        let p = policy();
        assert!(valid_login_url(&good(), &p));
        assert!(valid_login_url(&format!("{}&nonce=n1", good()), &p));
        let evil_redirect = "http%3A%2F%2Fevil.test%3A1%2Fcallback";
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
            good().replace("&scope=openid", ""),
            good().replace("scope=openid", "scope=openid%20offline_access"),
            good().replace("scope=openid", "scope=email"),
            good().replace(&"x".repeat(43), "short"),
            format!("{}#frag", good()),
            good().replace("https://", "https://user:pw@"),
            // reviewer cases: first occurrence wins at the IdP, so any repeat is refused
            good().replace("?", &format!("?redirect_uri={evil_redirect}&")),
            good().replace("?", "?response_type=token&"),
            format!("{}&request=eyJhbGciOiJub25lIn0.e30.", good()),
            format!("{}&request_uri=https%3A%2F%2Fevil.test%2Fr", good()),
            format!("{}&response_mode=form_post", good()),
            format!("{}&prompt=none", good()),
            good().replace("client_id=bb-dev-cli", "client_id=other-client"),
            good().replace("http%3A%2F%2F127.0.0.1", "http%3A%2F%2Fu%3Ap%40127.0.0.1"),
            good().replace("%2Fcallback", "%2Fcallback%3Fx%3D1"),
            good().replace("%2Fcallback", "%2Fcallback%23f"),
            good().replace("127.0.0.1%3A50123", "127.0.0.1%3A70000"),
            good().replace("127.0.0.1%3A50123", "127.0.0.1"),
            good().replace("state=abc", "state=a%20b"),
            format!("{}&nonce=", good()),
            "file:///etc/passwd".to_string(),
            "javascript:alert(1)".to_string(),
            String::new(),
        ];
        for b in bad {
            assert!(!valid_login_url(&b, &p), "{b}");
        }
        let mut http = policy();
        http.auth_endpoint = "http://idp.example.test:8443/auth".into();
        assert!(!valid_login_url(&good(), &http));
        // Step-up parameters: pinned values only.
        let ok = format!("{}&prompt=login&max_age=0&acr_values=mfa", good());
        assert!(valid_login_url(&ok, &policy()), "step-up login refused");
        for bad in [
            "&prompt=none",
            "&prompt=consent",
            "&max_age=3600",
            "&acr_values=%3Cx%3E",
            "&prompt=login&prompt=login",
        ] {
            assert!(
                !valid_login_url(&format!("{}{bad}", good()), &policy()),
                "{bad}"
            );
        }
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

    /// In-memory stand-in for Windows Credential Manager: rejects blobs > 2560 bytes.
    #[derive(Default)]
    struct CredManLike {
        m: Mutex<HashMap<String, Vec<u8>>>,
        fail: bool,
    }
    impl SecretBackend for &CredManLike {
        fn get(&self, a: &str) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
            Ok(self.m.lock().unwrap().get(a).cloned().map(Zeroizing::new))
        }
        fn set(&self, a: &str, v: &[u8]) -> Result<(), StoreError> {
            if self.fail || v.len() > 2560 {
                return Err(StoreError);
            }
            self.m.lock().unwrap().insert(a.into(), v.to_vec());
            Ok(())
        }
        fn delete(&self, a: &str) {
            self.m.lock().unwrap().remove(a);
        }
    }

    fn clock() -> u64 {
        1_000_000
    }
    // Only reuse_is_capped_client_side moves this clock.
    static NOW: AtomicU64 = AtomicU64::new(1_000_000);
    fn moving_clock() -> u64 {
        NOW.load(Ordering::SeqCst)
    }

    fn session(token_len: usize) -> String {
        json!({"dpop_jwk": {"kty":"EC","crv":"P-256","d":"d".repeat(43),"x":"x".repeat(43),"y":"y".repeat(43)},
               "access_token": "t".repeat(token_len), "expires_at": 4_102_444_800i64})
        .to_string()
    }

    #[test]
    fn large_sessions_survive_a_credential_manager_sized_store() {
        let b = CredManLike::default();
        let s = ChunkedStore::with_backend(&b, "acct", clock);
        for len in [10, 1990, 2048, 6000, 20_000] {
            let want = session(len);
            assert!(s.save(&want), "save {len}");
            assert_eq!(
                s.load().as_deref().map(String::as_str),
                Some(want.as_str()),
                "load {len}"
            );
        }
        // A shorter session after a longer one leaves no stale tail chunks.
        assert!(s.save(&session(10)));
        assert_eq!(b.m.lock().unwrap().len(), 1);
        s.clear();
        assert!(b.m.lock().unwrap().is_empty());
        assert!(s.load().is_none());
    }

    #[test]
    fn store_failure_is_reported_and_leaves_nothing() {
        let b = CredManLike {
            fail: true,
            ..Default::default()
        };
        let s = ChunkedStore::with_backend(&b, "acct", clock);
        assert!(!s.save(&session(100)));
        assert!(b.m.lock().unwrap().is_empty());
        assert!(!s.save("not json"));
    }

    #[test]
    fn reuse_is_capped_client_side() {
        let b = CredManLike::default();
        let s = ChunkedStore::with_backend(&b, "cap", moving_clock);
        let start = moving_clock();
        assert!(s.save(&session(100)));
        NOW.store(start + MAX_REUSE.as_secs() - 1, Ordering::SeqCst);
        assert!(s.load().is_some(), "within the cap");
        NOW.store(start + MAX_REUSE.as_secs() + 1, Ordering::SeqCst);
        assert!(s.load().is_none(), "beyond the cap");
        assert!(b.m.lock().unwrap().is_empty(), "expired session is deleted");
        NOW.store(start, Ordering::SeqCst);
    }

    #[test]
    fn device_key_is_strict_and_survives_alone() {
        let b = CredManLike::default();
        let k = DeviceKeyEntry::with_backend(&b, "acct");
        let good = json!({"kty":"EC","crv":"P-256","d":"d".repeat(43),"x":"x".repeat(43),"y":"y".repeat(43)});
        assert!(k.save(&good));
        let loaded: serde_json::Value = serde_json::from_str(&k.load().unwrap()).unwrap();
        assert_eq!(loaded, good);
        for bad in [
            json!({"kty":"EC","crv":"P-256","x":"x".repeat(43),"y":"y".repeat(43)}),
            json!({"kty":"EC","crv":"P-384","d":"d".repeat(43),"x":"x".repeat(43),"y":"y".repeat(43)}),
            json!({"kty":"RSA","crv":"P-256","d":"d".repeat(43),"x":"x".repeat(43),"y":"y".repeat(43)}),
            json!({"kty":"EC","crv":"P-256","d":"d".repeat(43),"x":"x".repeat(43),"y":"y".repeat(43),"extra":1}),
            json!({"kty":"EC","crv":"P-256","d":"d/".repeat(22),"x":"x".repeat(43),"y":"y".repeat(43)}),
            json!("x"),
        ] {
            assert!(sanitize_device_key(&bad).is_none(), "{bad}");
        }
        // The session cache and the device key are separate entries: clearing one keeps the other.
        let s = ChunkedStore::with_backend(&b, "acct", clock);
        assert!(s.save(&session(100)));
        s.clear();
        assert!(k.load().is_some());
        k.clear();
        assert!(k.load().is_none());
        assert_eq!(k.status(), KeyStatus::Missing);
        (&b).set("device acct", b"{not json").unwrap();
        assert_eq!(k.status(), KeyStatus::Corrupt);
        assert!(k.save(&good));
        assert_eq!(k.status(), KeyStatus::Present);
        let t = "a1a1a1a1-0000-4000-8000-00000000000a";
        k.add_tenant(t);
        k.add_tenant(t);
        k.add_tenant("not-a-tenant");
        assert_eq!(k.tenants(), vec![t.to_string()]);
        k.clear();
        assert!(
            k.tenants().is_empty(),
            "rotation forgets the old key's tenants"
        );
        assert_eq!(UnavailableKeyStore.status(), KeyStatus::Unavailable);
    }
}
