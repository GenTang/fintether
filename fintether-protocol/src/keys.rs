use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

pub fn device_id_from_public(pk: &VerifyingKey) -> String {
    let hash = Sha256::digest(pk.as_bytes());
    hex::encode(&hash[..16])
}

pub fn fingerprint_public_key(pk: &VerifyingKey) -> String {
    hex::encode(pk.as_bytes())
}

pub fn sign_bytes(signing_key: &SigningKey, payload: &[u8]) -> Vec<u8> {
    signing_key.sign(payload).to_bytes().to_vec()
}

pub fn verify_signature(pk: &VerifyingKey, payload: &[u8], sig: &[u8]) -> bool {
    if sig.len() != 64 {
        return false;
    }
    let mut arr = [0u8; 64];
    arr.copy_from_slice(sig);
    let signature = Signature::from_bytes(&arr);
    pk.verify(payload, &signature).is_ok()
}
