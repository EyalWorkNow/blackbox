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
}
