use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    DeviceOffline,
    NeedsApproval,
    ApprovalDenied,
    TimedOut,
    CallIdReplay,
    TaskExpired,
    OutOfAllowlist,
    DestructiveRequiresConfirm,
    KeyCopied,
    InvalidSignature,
    InvalidAuthProof,
    AuthNonceExpired,
    AuthNonceReplay,
    Unauthorized,
    IntentMismatch,
    Malformed,
    Internal,
}

impl std::fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl ErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DeviceOffline => "device_offline",
            Self::NeedsApproval => "needs_approval",
            Self::ApprovalDenied => "approval_denied",
            Self::TimedOut => "timed_out",
            Self::CallIdReplay => "call_id_replay",
            Self::TaskExpired => "task_expired",
            Self::OutOfAllowlist => "out_of_allowlist",
            Self::DestructiveRequiresConfirm => "destructive_requires_confirm",
            Self::KeyCopied => "key_copied",
            Self::InvalidSignature => "invalid_signature",
            Self::InvalidAuthProof => "invalid_auth_proof",
            Self::AuthNonceExpired => "auth_nonce_expired",
            Self::AuthNonceReplay => "auth_nonce_replay",
            Self::Unauthorized => "unauthorized",
            Self::IntentMismatch => "intent_mismatch",
            Self::Malformed => "malformed",
            Self::Internal => "internal",
        }
    }
}

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("{code}: {msg}")]
    Code { code: ErrorCode, msg: String },
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("signature invalid")]
    BadSignature,
    #[error("stale timestamp")]
    StaleTimestamp,
}

impl ProtocolError {
    pub fn with_code(code: ErrorCode, msg: impl Into<String>) -> Self {
        Self::Code {
            code,
            msg: msg.into(),
        }
    }
}
