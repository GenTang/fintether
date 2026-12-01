use sha2::{Digest, Sha256};

pub const KNOWN_WEAK_ADMIN_TOKENS: &[&str] = &[
    "dev-admin-token",
    "test-admin",
    "admin",
    "changeme",
    "change-me-to-a-32-char-minimum-admin-secret!!",
];

pub const KNOWN_WEAK_MCP_TOKENS: &[&str] = &[
    "dev-mcp-token",
    "mcp-dev-token",
    "test-mcp",
    "mcp-ci-token-replace-me-32chars!!",
];

pub const PLACEHOLDER_ADMIN_MARKERS: &[&str] = &["change-me-to-a-32-char"];
pub const PLACEHOLDER_MCP_MARKERS: &[&str] = &["mcp-ci-token-replace-me"];

pub const MIN_ADMIN_TOKEN_LEN: usize = 32;

pub fn hash_device_token(raw: &str) -> String {
    let mut h = Sha256::new();
    h.update(raw.as_bytes());
    hex::encode(h.finalize())
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Refuse weak/default admin credentials unless explicit insecure dev mode.
pub fn validate_admin_token_config() -> anyhow::Result<()> {
    if std::env::var("FINTETHER_INSECURE_HTTP")
        .ok()
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
    {
        tracing::warn!("FINTETHER_INSECURE_HTTP=1: admin bearer auth disabled (dev only)");
        return Ok(());
    }
    let token = std::env::var("FINTETHER_ADMIN_TOKEN").map_err(|_| {
        anyhow::anyhow!("FINTETHER_ADMIN_TOKEN must be set (no default in production)")
    })?;
    if token.len() < MIN_ADMIN_TOKEN_LEN {
        anyhow::bail!(
            "FINTETHER_ADMIN_TOKEN must be at least {MIN_ADMIN_TOKEN_LEN} bytes of entropy"
        );
    }
    if KNOWN_WEAK_ADMIN_TOKENS
        .iter()
        .any(|w| constant_time_eq(token.as_bytes(), w.as_bytes()))
    {
        anyhow::bail!(
            "FINTETHER_ADMIN_TOKEN matches a known weak dev default; set a strong secret"
        );
    }
    if PLACEHOLDER_ADMIN_MARKERS.iter().any(|m| token.contains(m)) {
        anyhow::bail!(
            "FINTETHER_ADMIN_TOKEN looks like .env.example placeholder; set a strong secret"
        );
    }
    Ok(())
}

/// Reject known-weak MCP bearer tokens unless insecure HTTP dev mode is on.
pub fn validate_mcp_token_config() -> anyhow::Result<()> {
    if std::env::var("FINTETHER_INSECURE_HTTP")
        .ok()
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
    {
        return Ok(());
    }
    if let Ok(token) = std::env::var("FINTETHER_MCP_ACCESS_TOKEN") {
        let var = "FINTETHER_MCP_ACCESS_TOKEN";
        if KNOWN_WEAK_MCP_TOKENS
            .iter()
            .any(|w| constant_time_eq(token.as_bytes(), w.as_bytes()))
        {
            anyhow::bail!("{var} matches a known weak MCP default");
        }
        if token.len() < MIN_ADMIN_TOKEN_LEN {
            anyhow::bail!("{var} must be at least {MIN_ADMIN_TOKEN_LEN} bytes");
        }
        if PLACEHOLDER_MCP_MARKERS.iter().any(|m| token.contains(m)) {
            anyhow::bail!("{var} looks like .env.example placeholder");
        }
    }
    if let Ok(raw) = std::env::var("FINTETHER_MCP_TOKENS_JSON") {
        if let Ok(map) = serde_json::from_str::<std::collections::HashMap<String, String>>(&raw) {
            for token in map.keys() {
                if KNOWN_WEAK_MCP_TOKENS
                    .iter()
                    .any(|w| constant_time_eq(token.as_bytes(), w.as_bytes()))
                {
                    anyhow::bail!("FINTETHER_MCP_TOKENS_JSON contains a known weak token");
                }
                if token.len() < MIN_ADMIN_TOKEN_LEN {
                    anyhow::bail!("MCP tokens in FINTETHER_MCP_TOKENS_JSON must be >= {MIN_ADMIN_TOKEN_LEN} bytes");
                }
                if PLACEHOLDER_MCP_MARKERS.iter().any(|m| token.contains(m)) {
                    anyhow::bail!(
                        "FINTETHER_MCP_TOKENS_JSON contains .env.example placeholder token"
                    );
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_env_example_admin_placeholder() {
        std::env::remove_var("FINTETHER_INSECURE_HTTP");
        std::env::set_var(
            "FINTETHER_ADMIN_TOKEN",
            "change-me-to-a-32-char-minimum-admin-secret!!",
        );
        let err = validate_admin_token_config().unwrap_err().to_string();
        assert!(err.contains("placeholder") || err.contains("weak"));
        std::env::remove_var("FINTETHER_ADMIN_TOKEN");
    }

    #[test]
    fn rejects_env_example_mcp_placeholder() {
        std::env::remove_var("FINTETHER_INSECURE_HTTP");
        std::env::set_var(
            "FINTETHER_MCP_TOKENS_JSON",
            r#"{"mcp-ci-token-replace-me-32chars!!":"device-a"}"#,
        );
        let err = validate_mcp_token_config().unwrap_err().to_string();
        assert!(err.contains("placeholder") || err.contains("weak"));
        std::env::remove_var("FINTETHER_MCP_TOKENS_JSON");
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DuplicateSessionPolicy {
    RejectNewer,
}

impl DuplicateSessionPolicy {
    pub fn from_env() -> Self {
        match std::env::var("FINTETHER_DUPLICATE_SESSION_POLICY")
            .unwrap_or_else(|_| "reject-newer".into())
            .to_ascii_lowercase()
            .as_str()
        {
            "reject-newer" => Self::RejectNewer,
            _ => Self::RejectNewer,
        }
    }
}
