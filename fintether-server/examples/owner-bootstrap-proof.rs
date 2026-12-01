//! Owned-fixture reference signer ONLY. Reads secret fixture seed over stdin;
//! stdout is captured privately by the reference client, never a terminal/log.
//! NOT the production per-user daemon IPC implementation.
use ed25519_dalek::SigningKey;
use fintether_protocol::pairing::{sign_key_proof, KeyProofPayload};
use serde::Deserialize;
use std::io::{Read, Write};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    seed_hex: String,
    payload: KeyProofPayload,
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut raw = Vec::new();
    std::io::stdin().take(8193).read_to_end(&mut raw)?;
    if raw.len() > 8192 {
        return Err("invalid reference signer input".into());
    }
    let mut i: Input =
        serde_json::from_slice(&raw).map_err(|_| "invalid reference signer input")?;
    let seed: [u8; 32] = hex::decode(i.seed_hex)
        .map_err(|_| "invalid fixture seed")?
        .try_into()
        .map_err(|_| "invalid fixture seed")?;
    let key = SigningKey::from_bytes(&seed);
    i.payload.public_key_hex = hex::encode(key.verifying_key().as_bytes());
    let proof = sign_key_proof(&key, &i.payload).map_err(|_| "invalid fixture proof")?;
    std::io::stdout().write_all(serde_json::json!({"device_public_key_hex":i.payload.public_key_hex,"device_key_proof":proof}).to_string().as_bytes())?;
    Ok(())
}
