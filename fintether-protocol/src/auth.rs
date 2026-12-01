use serde::{Deserialize, Serialize};

/// Gateway → device: prove key possession before session opens.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct DeviceAuthChallenge {
    pub v: u32,
    pub device_id: String,
    pub nonce: String,
    pub connection_count: u64,
    pub issued_unix_ms: i64,
    pub expires_unix_ms: i64,
}

/// Device → gateway: Ed25519 signature over `hello_proof_signable_bytes`.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct DeviceAuthProof {
    pub v: u32,
    pub device_id: String,
    pub nonce: String,
    pub connection_count: u64,
    pub ts_unix_ms: i64,
    pub signature: String,
}

pub const AUTH_CHALLENGE_TTL_MS: i64 = 30_000;

pub fn hello_proof_signable_bytes(
    nonce: &str,
    device_id: &str,
    connection_count: u64,
    ts_unix_ms: i64,
) -> Vec<u8> {
    format!("fintether-hello-v1|{nonce}|{device_id}|{connection_count}|{ts_unix_ms}").into_bytes()
}
