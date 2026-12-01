use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ed25519_dalek::{Signer, SigningKey};
use fintether_protocol::pairing::*;
use std::collections::BTreeMap;

const ORIGIN: &str = "https://gateway.example";
fn payload(key: &SigningKey, iat: i64) -> KeyProofPayload {
    KeyProofPayload {
        purpose: KeyProofPurpose::Enroll,
        gateway_origin: ORIGIN.into(),
        public_key_hex: hex::encode(key.verifying_key().as_bytes()),
        binding: BTreeMap::from([("code_hash".into(), "a".repeat(64))]),
        iat,
    }
}
#[test]
fn exact_domain_separated_canonical_jcs_vector() {
    let key = SigningKey::from_bytes(&[7; 32]);
    let p = payload(&key, 1000);
    let canonical=format!("{{\"binding\":{{\"code_hash\":\"{}\"}},\"gateway_origin\":\"https://gateway.example\",\"iat\":1000,\"public_key_hex\":\"{}\",\"purpose\":\"enroll\"}}","a".repeat(64),p.public_key_hex);
    let bytes = key_proof_signable_bytes(&p).unwrap();
    assert_eq!(&bytes[..22], b"fintether-keyproof-v1\0");
    assert_eq!(&bytes[22..], canonical.as_bytes());
    let proof = sign_key_proof(&key, &p).unwrap();
    assert!(verify_key_proof(
        &proof,
        p.purpose,
        ORIGIN,
        &p.public_key_hex,
        &p.binding,
        1000
    )
    .is_ok());
}
#[test]
fn purpose_origin_key_complete_binding_and_time_are_all_bound() {
    let key = SigningKey::from_bytes(&[7; 32]);
    let p = payload(&key, 100_000);
    let proof = sign_key_proof(&key, &p).unwrap();
    for now in [40_000, 100_000, 160_000] {
        assert!(verify_key_proof(
            &proof,
            p.purpose,
            ORIGIN,
            &p.public_key_hex,
            &p.binding,
            now
        )
        .is_ok());
    }
    for now in [39_999, 160_001, i64::MIN, i64::MAX] {
        assert!(verify_key_proof(
            &proof,
            p.purpose,
            ORIGIN,
            &p.public_key_hex,
            &p.binding,
            now
        )
        .is_err());
    }
    assert!(verify_key_proof(
        &proof,
        KeyProofPurpose::EnrollConfirm,
        ORIGIN,
        &p.public_key_hex,
        &p.binding,
        100_000
    )
    .is_err());
    assert!(verify_key_proof(
        &proof,
        p.purpose,
        "https://lookalike.example",
        &p.public_key_hex,
        &p.binding,
        100_000
    )
    .is_err());
    assert!(verify_key_proof(
        &proof,
        p.purpose,
        ORIGIN,
        &"b".repeat(64),
        &p.binding,
        100_000
    )
    .is_err());
    let mut changed = p.binding.clone();
    changed.insert("owner".into(), "attacker".into());
    assert!(verify_key_proof(
        &proof,
        p.purpose,
        ORIGIN,
        &p.public_key_hex,
        &changed,
        100_000
    )
    .is_err());
    assert!(verify_key_proof(
        &proof,
        p.purpose,
        ORIGIN,
        &p.public_key_hex,
        &BTreeMap::new(),
        100_000
    )
    .is_err());
}
#[test]
fn malformed_noncanonical_duplicate_weak_and_wrong_domain_proofs_are_refused() {
    let key = SigningKey::from_bytes(&[7; 32]);
    let p = payload(&key, 1000);
    let proof = sign_key_proof(&key, &p).unwrap();
    let (encoded, sig) = proof.split_once('.').unwrap();
    let mut bad_sig = B64.decode(sig).unwrap();
    bad_sig[0] ^= 1;
    for candidate in [
        String::new(),
        "x.y.z".into(),
        format!("{encoded}.{}", B64.encode(bad_sig)),
        "x".repeat(4097),
        format!("{encoded}=.{sig}"),
    ] {
        assert!(verify_key_proof(
            &candidate,
            p.purpose,
            ORIGIN,
            &p.public_key_hex,
            &p.binding,
            1000
        )
        .is_err());
    }
    let raw = B64.decode(encoded).unwrap();
    let mut spaced = raw.clone();
    spaced.push(b' ');
    assert!(verify_key_proof(
        &format!("{}.{sig}", B64.encode(spaced)),
        p.purpose,
        ORIGIN,
        &p.public_key_hex,
        &p.binding,
        1000
    )
    .is_err());
    let duplicate = String::from_utf8(raw.clone())
        .unwrap()
        .replacen("{", "{\"iat\":1000,", 1);
    assert!(verify_key_proof(
        &format!("{}.{sig}", B64.encode(duplicate)),
        p.purpose,
        ORIGIN,
        &p.public_key_hex,
        &p.binding,
        1000
    )
    .is_err());
    let unknown =
        String::from_utf8(raw.clone())
            .unwrap()
            .replacen("{", "{\"user_id\":\"injected\",", 1);
    assert!(verify_key_proof(
        &format!("{}.{sig}", B64.encode(unknown)),
        p.purpose,
        ORIGIN,
        &p.public_key_hex,
        &p.binding,
        1000
    )
    .is_err());
    let hello = key.sign(&[b"fintether-hello\0".as_slice(), &raw].concat());
    assert!(verify_key_proof(
        &format!("{encoded}.{}", B64.encode(hello.to_bytes())),
        p.purpose,
        ORIGIN,
        &p.public_key_hex,
        &p.binding,
        1000
    )
    .is_err());
    let mut weak = p.clone();
    weak.public_key_hex = "00".repeat(32);
    assert!(sign_key_proof(&key, &weak).is_err());
    assert!(verify_key_proof(
        &proof,
        p.purpose,
        ORIGIN,
        &weak.public_key_hex,
        &p.binding,
        1000
    )
    .is_err());
}
#[test]
fn confirmation_and_bootstrap_have_distinct_exact_bound_contexts() {
    let key = SigningKey::from_bytes(&[8; 32]);
    for (purpose, binding) in [
        (
            KeyProofPurpose::EnrollConfirm,
            BTreeMap::from([("enrollment_id".into(), "01JABCDEFGHIJK".into())]),
        ),
        (
            KeyProofPurpose::Bootstrap,
            BTreeMap::from([
                ("nonce".into(), "fixture-only".into()),
                ("subject".into(), "immutable-owner".into()),
            ]),
        ),
    ] {
        let p = KeyProofPayload {
            purpose,
            binding,
            ..payload(&key, 1000)
        };
        let proof = sign_key_proof(&key, &p).unwrap();
        assert!(
            verify_key_proof(&proof, purpose, ORIGIN, &p.public_key_hex, &p.binding, 1000).is_ok()
        );
        assert!(verify_key_proof(
            &proof,
            KeyProofPurpose::Enroll,
            ORIGIN,
            &p.public_key_hex,
            &p.binding,
            1000
        )
        .is_err());
    }
    assert!(key_proof_signable_bytes(&payload(&key, i64::MAX)).is_err());
}
#[test]
fn crockford_code_normalization_is_strict_and_hashes_canonical_input() {
    assert_eq!(
        normalize_pairing_code("oIl1-2345-6789-abcd").unwrap(),
        "011123456789ABCD"
    );
    assert_eq!(
        pairing_code_hash("oIl1-2345-6789-abcd").unwrap(),
        pairing_code_hash("011123456789ABCD").unwrap()
    );
    assert_eq!(
        pairing_code_hash("011123456789ABCD").unwrap(),
        hex::encode(sha2::Sha256::digest(b"011123456789ABCD"))
    );
    for invalid in [
        "",
        "1234",
        "UUUU-2345-6789-ABCD",
        "0111 2345 6789 ABCD",
        "0111-2345-6789-ABC💥",
    ] {
        assert!(normalize_pairing_code(invalid).is_err());
    }
}
#[test]
fn strict_pairing_dtos_do_not_accept_owner_identity_or_unknown_platforms() {
    let base = serde_json::json!({"one_time_code":"fixture","public_key_hex":"fixture","platform":"desktop","device_key_proof":"fixture"});
    assert!(serde_json::from_value::<PairEnrollRequest>(base.clone()).is_ok());
    let mut injected = base.clone();
    injected["user_id"] = "owner-from-body".into();
    assert!(serde_json::from_value::<PairEnrollRequest>(injected).is_err());
    let mut invalid = base;
    invalid["platform"] = "unknown".into();
    assert!(serde_json::from_value::<PairEnrollRequest>(invalid).is_err());
    assert!(serde_json::from_value::<PairConfirmRequest>(serde_json::json!({"enrollment_id":"fixture","device_key_proof":"fixture","owner":"injected"})).is_err());
}
use sha2::Digest;
