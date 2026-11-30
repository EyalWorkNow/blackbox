//! Strict argument validation for every IPC command (DESKTOP-01).
//!
//! Commands receive the raw `tauri::ipc::Request` body and validate it here
//! instead of relying on Tauri's per-key extraction (which ignores unknown
//! keys and accepts any JSON type that deserializes). Rules:
//! - the body must be a JSON object (never raw bytes, never another type);
//! - its serialized size is bounded;
//! - it contains exactly the expected keys, no more and no fewer;
//! - each value has the exact expected type and format.
//!
//! Every failure maps to the single fixed error `INVALID_REQUEST`, so the
//! WebView learns nothing about why a request was refused.

use crate::state::valid_token;
use tauri::ipc::InvokeBody;

/// Fixed error string returned to the WebView for any malformed request.
pub const INVALID_REQUEST: &str = "INVALID_REQUEST";
/// Upper bound on the JSON body of any command (largest legal one is ~50 bytes).
pub const MAX_BODY_BYTES: usize = 256;

#[derive(Debug, PartialEq, Eq)]
pub enum ArgError {
    NotJsonObject,
    TooLarge,
    UnexpectedKeys,
    BadValue,
}

impl From<ArgError> for String {
    fn from(_: ArgError) -> String {
        INVALID_REQUEST.to_string()
    }
}

fn object(body: &InvokeBody) -> Result<&serde_json::Map<String, serde_json::Value>, ArgError> {
    let InvokeBody::Json(v) = body else {
        return Err(ArgError::NotJsonObject);
    };
    let obj = v.as_object().ok_or(ArgError::NotJsonObject)?;
    let size = serde_json::to_vec(v).map(|b| b.len()).unwrap_or(usize::MAX);
    if size > MAX_BODY_BYTES {
        return Err(ArgError::TooLarge);
    }
    Ok(obj)
}

/// For commands without arguments: the body must be exactly `{}`.
pub fn no_args(body: &InvokeBody) -> Result<(), ArgError> {
    if object(body)?.is_empty() {
        Ok(())
    } else {
        Err(ArgError::UnexpectedKeys)
    }
}

/// `take_document`: exactly `{"token": "<32 lowercase hex>"}`.
pub fn take_document_args(body: &InvokeBody) -> Result<String, ArgError> {
    let obj = object(body)?;
    if obj.len() != 1 {
        return Err(ArgError::UnexpectedKeys);
    }
    let token = obj
        .get("token")
        .ok_or(ArgError::UnexpectedKeys)?
        .as_str()
        .ok_or(ArgError::BadValue)?;
    if !valid_token(token) {
        return Err(ArgError::BadValue);
    }
    Ok(token.to_string())
}

fn uuid_field<'a>(
    obj: &'a serde_json::Map<String, serde_json::Value>,
    k: &str,
) -> Result<&'a str, ArgError> {
    let v = obj
        .get(k)
        .ok_or(ArgError::UnexpectedKeys)?
        .as_str()
        .ok_or(ArgError::BadValue)?;
    if crate::helper::valid_uuid(v) {
        Ok(v)
    } else {
        Err(ArgError::BadValue)
    }
}

/// `upload_document` / `open_remote`: exactly `{"tenant_id": uuid, "asset_id": uuid}`.
pub fn asset_args(body: &InvokeBody) -> Result<(String, String), ArgError> {
    let obj = object(body)?;
    if obj.len() != 2 {
        return Err(ArgError::UnexpectedKeys);
    }
    Ok((
        uuid_field(obj, "tenant_id")?.to_string(),
        uuid_field(obj, "asset_id")?.to_string(),
    ))
}

/// Upper bound on the `save_settings` body (four URLs + client id).
pub const MAX_SETTINGS_BYTES: usize = 3 * 1024;

/// `save_settings`: exactly the five public connection fields, strings. Their format is
/// checked by `settings::Settings::validate`; the CA bundle path never comes from the
/// WebView (`pick_ca_file` keeps it natively).
pub fn settings_args(body: &InvokeBody) -> Result<[String; 5], ArgError> {
    let InvokeBody::Json(v) = body else {
        return Err(ArgError::NotJsonObject);
    };
    let obj = v.as_object().ok_or(ArgError::NotJsonObject)?;
    if serde_json::to_vec(v).map(|b| b.len()).unwrap_or(usize::MAX) > MAX_SETTINGS_BYTES {
        return Err(ArgError::TooLarge);
    }
    const KEYS: [&str; 5] = [
        "control_url",
        "gateway_url",
        "auth_endpoint",
        "token_endpoint",
        "client_id",
    ];
    if obj.len() != KEYS.len() {
        return Err(ArgError::UnexpectedKeys);
    }
    let mut out: [String; 5] = Default::default();
    for (i, k) in KEYS.iter().enumerate() {
        out[i] = obj
            .get(*k)
            .ok_or(ArgError::UnexpectedKeys)?
            .as_str()
            .ok_or(ArgError::BadValue)?
            .to_string();
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn j(v: serde_json::Value) -> InvokeBody {
        InvokeBody::Json(v)
    }

    #[test]
    fn no_args_accepts_only_empty_object() {
        assert_eq!(no_args(&j(json!({}))), Ok(()));
        assert_eq!(no_args(&j(json!({"x": 1}))), Err(ArgError::UnexpectedKeys));
        assert_eq!(no_args(&j(json!(null))), Err(ArgError::NotJsonObject));
        assert_eq!(no_args(&j(json!([]))), Err(ArgError::NotJsonObject));
        assert_eq!(no_args(&j(json!("x"))), Err(ArgError::NotJsonObject));
        assert_eq!(
            no_args(&InvokeBody::Raw(b"{}".to_vec())),
            Err(ArgError::NotJsonObject)
        );
    }

    #[test]
    fn take_document_args_are_exact() {
        let owned = "0a".repeat(16);
        let t = owned.as_str();
        assert_eq!(take_document_args(&j(json!({"token": t}))).unwrap(), t);
        let bad = [
            json!({}),
            json!({"token": t, "extra": 1}),
            json!({"Token": t}),
            json!({"token": 5}),
            json!({"token": null}),
            json!({"token": [t]}),
            json!({"token": t.to_uppercase()}),
            json!({"token": &t[..31]}),
            json!({"token": format!("{t}0")}),
            json!({"token": "../../etc/passwd"}),
            json!({"token": "x".repeat(10_000)}),
            json!([t]),
            json!(t),
        ];
        for b in bad {
            assert!(take_document_args(&j(b.clone())).is_err(), "{b}");
        }
        assert_eq!(
            take_document_args(&InvokeBody::Raw(t.as_bytes().to_vec())),
            Err(ArgError::NotJsonObject)
        );
    }

    #[test]
    fn oversized_body_is_rejected_before_inspection() {
        let big = json!({ "pad": "a".repeat(MAX_BODY_BYTES) });
        assert_eq!(no_args(&j(big.clone())), Err(ArgError::TooLarge));
        assert_eq!(take_document_args(&j(big)), Err(ArgError::TooLarge));
    }

    #[test]
    fn errors_collapse_to_one_fixed_string() {
        for e in [
            ArgError::NotJsonObject,
            ArgError::TooLarge,
            ArgError::UnexpectedKeys,
            ArgError::BadValue,
        ] {
            assert_eq!(String::from(e), INVALID_REQUEST);
        }
    }

    #[test]
    fn asset_and_settings_args_are_exact() {
        let (t, a) = (
            "a1a1a1a1-0000-4000-8000-00000000000a",
            "c3c3c3c3-0000-4000-8000-00000000000c",
        );
        assert_eq!(
            asset_args(&j(json!({"tenant_id": t, "asset_id": a}))).unwrap(),
            (t.to_string(), a.to_string())
        );
        for b in [
            json!({"tenant_id": t}),
            json!({"tenant_id": t, "asset_id": a, "path": "/etc/passwd"}),
            json!({"tenant_id": t.to_uppercase(), "asset_id": a}),
            json!({"tenant_id": t, "asset_id": 5}),
            json!({"tenant": t, "asset_id": a}),
        ] {
            assert!(asset_args(&j(b.clone())).is_err(), "{b}");
        }
        let ok = json!({"control_url": "https://a", "gateway_url": "https://b", "auth_endpoint": "https://c/x",
            "token_endpoint": "https://c/y", "client_id": "bb-desktop"});
        assert!(settings_args(&j(ok.clone())).is_ok());
        let mut extra = ok.clone();
        extra["ca_file"] = json!("/tmp/evil.pem");
        assert_eq!(
            settings_args(&j(extra)),
            Err(ArgError::UnexpectedKeys),
            "CA path must not come from the WebView"
        );
        let mut big = ok;
        big["client_id"] = json!("x".repeat(MAX_SETTINGS_BYTES));
        assert_eq!(settings_args(&j(big)), Err(ArgError::TooLarge));
    }
}
