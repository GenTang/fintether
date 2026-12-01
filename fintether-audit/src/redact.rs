use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

pub const FORBIDDEN_FIELD_KEYS: &[&str] = &[
    "token",
    "secret",
    "password",
    "device_token",
    "key",
    "key_material",
    "private_key",
    "raw",
    "authorization",
    "bearer",
];

/// SHA-256 hex of canonical JSON (no secrets in the payload itself).
pub fn hash_json(v: &Value) -> String {
    let s = serde_json::to_string(v).unwrap_or_else(|_| "null".into());
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    hex::encode(h.finalize())
}

/// Correlation identifiers that design §10 requires in audit records and that may be all-hex
/// (Standard `device_id` is 32 hex). Exact key names only; these keys skip just the all-hex
/// heuristic for *string* values. Forbidden-key removal and recursion into nested objects still
/// apply. Never add token/secret/code/cookie/csrf/password/nonce/key-like names here.
pub const CORRELATION_ID_KEYS: &[&str] = &[
    "device_id",
    "request_id",
    "call_id",
    "grant_id",
    "args_digest",
    "client_id_digest",
    "request_digest",
    "preparation_id",
    "plan_id",
    "workspace_id",
];

fn key_is_forbidden(k: &str) -> bool {
    let lower = k.to_ascii_lowercase();
    FORBIDDEN_FIELD_KEYS
        .iter()
        .any(|f| lower.contains(f) || k.eq_ignore_ascii_case(f))
}

/// Drop or hash sensitive subtrees; never emit raw secrets.
pub fn redact_value(v: Value) -> Value {
    match v {
        Value::Object(map) => redact_map(map),
        Value::Array(arr) => Value::Array(arr.into_iter().map(redact_value).collect()),
        other => other,
    }
}

fn redact_map(map: Map<String, Value>) -> Value {
    let mut out = Map::new();
    for (k, v) in map {
        if key_is_forbidden(&k) {
            continue;
        }
        let vv = match &v {
            Value::String(s)
                if looks_like_secret(s) && !CORRELATION_ID_KEYS.contains(&k.as_str()) =>
            {
                Value::String("<redacted>".into())
            }
            Value::Object(_) => redact_value(v),
            _ => v,
        };
        out.insert(k, vv);
    }
    Value::Object(out)
}

fn looks_like_secret(s: &str) -> bool {
    if s.len() < 16 {
        return false;
    }
    s.chars().all(|c| c.is_ascii_hexdigit()) && s.len() >= 32
}

#[cfg(test)]
mod correlation_tests {
    use super::*;
    use serde_json::json;
    const HEX32: &str = "f31f5d967197f8859f3fb184cee0857f";
    const HEX64: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn correlation_ids_survive_hex_heuristic() {
        let out = redact_value(json!({
            "device_id": HEX32, "request_id": HEX32, "call_id": HEX32,
            "grant_id": HEX32, "args_digest": HEX64, "client_id_digest": HEX64,
            "request_digest": HEX64, "preparation_id": HEX64, "plan_id": HEX64,
            "workspace_id": HEX64,
            "nested": {"device_id": HEX32}
        }));
        for k in CORRELATION_ID_KEYS {
            assert!(out[*k].as_str().unwrap().len() >= 32, "{k}");
            assert_ne!(out[*k], "<redacted>", "{k}");
        }
        assert_eq!(out["nested"]["device_id"], HEX32);
    }

    #[test]
    fn hex_secrets_under_other_keys_stay_redacted_top_level_and_nested() {
        let out = redact_value(json!({
            "nonce": HEX32, "session": HEX64, "proof": HEX64, "device": HEX32,
            "Device_ID": HEX32, "device_id_hint": HEX32,
            "outer": {"inner": {"value": HEX64}, "csrf": HEX32}
        }));
        for k in [
            "nonce",
            "session",
            "proof",
            "device",
            "Device_ID",
            "device_id_hint",
        ] {
            assert_eq!(out[k], "<redacted>", "{k}");
        }
        assert_eq!(out["outer"]["inner"]["value"], "<redacted>");
        assert_eq!(out["outer"]["csrf"], "<redacted>");
        for k in [
            "token",
            "device_token",
            "secret",
            "password",
            "private_key",
            "authorization",
        ] {
            let o = redact_value(json!({ k: HEX32 }));
            assert!(
                o.get(k).is_none(),
                "forbidden key {k} must still be dropped"
            );
        }
    }

    #[test]
    fn exempt_key_with_object_value_is_still_recursively_redacted() {
        let out = redact_value(json!({
            "device_id": {"token": "abc", "value": HEX32, "label": "laptop"},
            "request_id": "01JABCDEFGHJKMNPQRSTVWXYZ0"
        }));
        assert!(out["device_id"].get("token").is_none());
        assert_eq!(out["device_id"]["value"], "<redacted>");
        assert_eq!(out["device_id"]["label"], "laptop");
        assert_eq!(out["request_id"], "01JABCDEFGHJKMNPQRSTVWXYZ0");
    }
}
