//! Standard pairing key proof and strict transport DTOs.
//!
//! An opaque proof is base64url-no-pad(JCS(payload)) + "." +
//! base64url-no-pad(signature). It is NOT a JWT/JWS: there is no header,
//! algorithm negotiation, bearer role, or implicit owner authorization.
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use thiserror::Error;

const DOMAIN: &[u8] = b"fintether-keyproof-v1\0";
const MAX_PROOF_BYTES: usize = 4096;
pub const KEY_PROOF_SLOP_MS: u64 = 60_000;
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum KeyProofPurpose {
    Enroll,
    EnrollConfirm,
    Bootstrap,
}
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KeyProofPayload {
    pub purpose: KeyProofPurpose,
    pub gateway_origin: String,
    pub public_key_hex: String,
    /// Must equal the complete purpose-specific expected binding, not a subset.
    /// The caller obtains expected values from verified server state/request.
    pub binding: BTreeMap<String, String>,
    pub iat: i64,
}
/// Deliberately never contains raw proof/body/code/key data.
#[derive(Debug, Error, PartialEq, Eq)]
#[error("invalid device key proof or pairing code")]
pub struct KeyProofError;

pub fn key_proof_signable_bytes(payload: &KeyProofPayload) -> Result<Vec<u8>, KeyProofError> {
    let canonical = serde_jcs::to_vec(payload).map_err(|_| KeyProofError)?;
    if canonical.len() > MAX_PROOF_BYTES {
        return Err(KeyProofError);
    }
    let mut bytes = Vec::with_capacity(DOMAIN.len() + canonical.len());
    bytes.extend_from_slice(DOMAIN);
    bytes.extend(canonical);
    Ok(bytes)
}
pub fn sign_key_proof(
    key: &SigningKey,
    payload: &KeyProofPayload,
) -> Result<String, KeyProofError> {
    if payload.public_key_hex != hex::encode(key.verifying_key().as_bytes())
        || key.verifying_key().is_weak()
    {
        return Err(KeyProofError);
    }
    let bytes = key_proof_signable_bytes(payload)?;
    let result = format!(
        "{}.{}",
        B64.encode(&bytes[DOMAIN.len()..]),
        B64.encode(key.sign(&bytes).to_bytes())
    );
    if result.len() > MAX_PROOF_BYTES {
        return Err(KeyProofError);
    }
    Ok(result)
}
pub fn verify_key_proof(
    proof: &str,
    purpose: KeyProofPurpose,
    origin: &str,
    public_key_hex: &str,
    binding: &BTreeMap<String, String>,
    now_ms: i64,
) -> Result<KeyProofPayload, KeyProofError> {
    if proof.len() > MAX_PROOF_BYTES {
        return Err(KeyProofError);
    }
    let (payload_encoded, signature_encoded) = proof.split_once('.').ok_or(KeyProofError)?;
    let raw = B64.decode(payload_encoded).map_err(|_| KeyProofError)?;
    let signature = B64.decode(signature_encoded).map_err(|_| KeyProofError)?;
    if B64.encode(&raw) != payload_encoded || B64.encode(&signature) != signature_encoded {
        return Err(KeyProofError);
    }
    let payload: KeyProofPayload = serde_json::from_slice(&raw).map_err(|_| KeyProofError)?;
    if payload.purpose != purpose
        || payload.gateway_origin != origin
        || payload.public_key_hex != public_key_hex
        || &payload.binding != binding
        || now_ms.abs_diff(payload.iat) > KEY_PROOF_SLOP_MS
    {
        return Err(KeyProofError);
    }
    let bytes = key_proof_signable_bytes(&payload)?;
    if bytes[DOMAIN.len()..] != raw {
        return Err(KeyProofError);
    }
    let decoded = hex::decode(public_key_hex).map_err(|_| KeyProofError)?;
    let key_bytes: [u8; 32] = decoded.try_into().map_err(|_| KeyProofError)?;
    if hex::encode(key_bytes) != public_key_hex {
        return Err(KeyProofError);
    }
    let key = VerifyingKey::from_bytes(&key_bytes).map_err(|_| KeyProofError)?;
    let signature = Signature::from_slice(&signature).map_err(|_| KeyProofError)?;
    if key.is_weak() {
        return Err(KeyProofError);
    }
    key.verify_strict(&bytes, &signature)
        .map_err(|_| KeyProofError)?;
    Ok(payload)
}
pub fn normalize_pairing_code(input: &str) -> Result<String, KeyProofError> {
    if input.len() > 64 {
        return Err(KeyProofError);
    }
    let mut normalized = String::with_capacity(16);
    for byte in input.bytes() {
        let ch = match byte.to_ascii_uppercase() {
            b'-' => continue,
            b'O' => b'0',
            b'I' | b'L' => b'1',
            other => other,
        };
        if !b"0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(&ch) || normalized.len() >= 16 {
            return Err(KeyProofError);
        }
        normalized.push(ch as char);
    }
    if normalized.len() != 16 {
        return Err(KeyProofError);
    }
    Ok(normalized)
}
pub fn pairing_code_hash(input: &str) -> Result<String, KeyProofError> {
    Ok(hex::encode(Sha256::digest(
        normalize_pairing_code(input)?.as_bytes(),
    )))
}

#[derive(Clone, Copy, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum PairPlatform {
    Desktop,
    Server,
    App,
}
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PairEnrollRequest {
    /// Mandatory at owner-mode admission; optional on decode only so old clients
    /// receive upgrade_required rather than consuming enrollment state.
    #[serde(default)]
    pub daemon: Option<crate::daemon_version::DaemonBuild>,
    pub one_time_code: String,
    pub public_key_hex: String,
    pub platform: PairPlatform,
    #[serde(default)]
    pub display_name: Option<String>,
    pub device_key_proof: String,
}
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PairConfirmRequest {
    #[serde(default)]
    pub daemon: Option<crate::daemon_version::DaemonBuild>,
    pub enrollment_id: String,
    pub device_key_proof: String,
}
