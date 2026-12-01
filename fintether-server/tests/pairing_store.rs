use ed25519_dalek::SigningKey;
use fintether_protocol::{pairing::*, Principal};
use fintether_server::pairing_store::{PairingError, PairingStore};
use std::{collections::BTreeMap, net::IpAddr, path::Path};
const ORIGIN: &str = "https://gateway.example";
const NOW: i64 = 1_000_000;
fn owner(subject: &str) -> Principal {
    Principal {
        tenant_id: "default".into(),
        issuer: format!("{ORIGIN}/identity/local"),
        subject: subject.into(),
    }
}
fn ip() -> IpAddr {
    "127.0.0.1".parse().unwrap()
}
fn store(path: &Path) -> PairingStore {
    PairingStore::open(path, ORIGIN).unwrap()
}
fn enroll(key: &SigningKey, code: &str, now: i64) -> PairEnrollRequest {
    let public_key_hex = hex::encode(key.verifying_key().as_bytes());
    let p = KeyProofPayload {
        purpose: KeyProofPurpose::Enroll,
        gateway_origin: ORIGIN.into(),
        public_key_hex: public_key_hex.clone(),
        binding: BTreeMap::from([("code_hash".into(), pairing_code_hash(code).unwrap())]),
        iat: now,
    };
    PairEnrollRequest {
        daemon: Some(fintether_protocol::daemon_version::DaemonBuild::pairing_development()),
        one_time_code: code.into(),
        public_key_hex,
        platform: PairPlatform::Desktop,
        display_name: Some("Test <device>".into()),
        device_key_proof: sign_key_proof(key, &p).unwrap(),
    }
}
fn confirm(key: &SigningKey, id: &str, now: i64) -> PairConfirmRequest {
    let p = KeyProofPayload {
        purpose: KeyProofPurpose::EnrollConfirm,
        gateway_origin: ORIGIN.into(),
        public_key_hex: hex::encode(key.verifying_key().as_bytes()),
        binding: BTreeMap::from([("enrollment_id".into(), id.into())]),
        iat: now,
    };
    PairConfirmRequest {
        daemon: Some(fintether_protocol::daemon_version::DaemonBuild::pairing_development()),
        enrollment_id: id.into(),
        device_key_proof: sign_key_proof(key, &p).unwrap(),
    }
}
#[test]
fn pending_is_not_active_code_is_consumed_once_and_identity_survives_restart() {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("private/owner.sqlite3");
    let mut s = store(&path);
    let who = owner("owner-a");
    let key = SigningKey::from_bytes(&[11; 32]);
    let code = s.mint(&who, ip(), NOW).unwrap();
    assert_eq!(code.one_time_code.len(), 19);
    assert_eq!(code.expires_at, NOW + 900_000);
    let request = enroll(&key, &code.one_time_code, NOW);
    let pending = s.redeem(&request, ip(), NOW).unwrap();
    assert!(s.list(&who).unwrap().is_empty());
    assert_eq!(pending.confirm_by, NOW + 120_000);
    assert!(matches!(
        s.redeem(&request, ip(), NOW),
        Err(PairingError::Invalid)
    ));
    drop(s);
    let mut s = store(&path);
    let result = s
        .confirm(&confirm(&key, &pending.enrollment_id, NOW), NOW)
        .unwrap();
    assert!(result.device.owner == who);
    assert_eq!(result.device.connection_count, 0);
    assert_eq!(s.list(&who).unwrap().len(), 1);
    assert!(s
        .confirm(&confirm(&key, &pending.enrollment_id, NOW), NOW)
        .is_err());
    let bytes = std::fs::read(&path).unwrap();
    assert!(!bytes
        .windows(code.one_time_code.len())
        .any(|w| w == code.one_time_code.as_bytes()));
    assert!(!bytes
        .windows(result.device_token.len())
        .any(|w| w == result.device_token.as_bytes()));
    let normalized = normalize_pairing_code(&code.one_time_code).unwrap();
    assert!(!bytes
        .windows(normalized.len())
        .any(|w| w == normalized.as_bytes()));
    let id = result.device.device_id;
    drop(s);
    let s = store(&path);
    assert_eq!(s.list(&who).unwrap()[0].device_id, id);
    assert_eq!(s.notifications(&who).unwrap().len(), 1);
    assert!(PairingStore::open(&path, "https://another.example").is_err());
}
#[test]
fn wrong_proof_origin_key_time_and_owner_body_do_not_consume_valid_code() {
    let dir = tempfile::TempDir::new().unwrap();
    let mut s = store(&dir.path().join("private/owner.sqlite3"));
    let who = owner("owner-a");
    let key = SigningKey::from_bytes(&[12; 32]);
    let code = s.mint(&who, ip(), NOW).unwrap();
    let mut bad = enroll(&key, &code.one_time_code, NOW);
    bad.public_key_hex = "00".repeat(32);
    assert!(matches!(
        s.redeem(&bad, ip(), NOW),
        Err(PairingError::Invalid)
    ));
    let bad = enroll(&key, &code.one_time_code, NOW - 60_001);
    assert!(matches!(
        s.redeem(&bad, ip(), NOW),
        Err(PairingError::Invalid)
    ));
    let mut wrong_origin = enroll(&key, &code.one_time_code, NOW);
    let payload = KeyProofPayload {
        purpose: KeyProofPurpose::Enroll,
        gateway_origin: "https://lookalike.example".into(),
        public_key_hex: wrong_origin.public_key_hex.clone(),
        binding: BTreeMap::from([(
            "code_hash".into(),
            pairing_code_hash(&code.one_time_code).unwrap(),
        )]),
        iat: NOW,
    };
    wrong_origin.device_key_proof = sign_key_proof(&key, &payload).unwrap();
    assert!(matches!(
        s.redeem(&wrong_origin, ip(), NOW),
        Err(PairingError::Invalid)
    ));
    let good = enroll(&key, &code.one_time_code, NOW);
    let pending = s.redeem(&good, ip(), NOW).unwrap();
    let other = SigningKey::from_bytes(&[13; 32]);
    assert!(s
        .confirm(&confirm(&other, &pending.enrollment_id, NOW), NOW)
        .is_err());
    assert!(s.list(&who).unwrap().is_empty());
    assert!(s
        .confirm(&confirm(&key, &pending.enrollment_id, NOW), NOW)
        .is_ok());
}
#[test]
fn pending_cancel_and_expiry_are_terminal_and_never_activate_a_device() {
    let dir = tempfile::TempDir::new().unwrap();
    let mut s = store(&dir.path().join("private/owner.sqlite3"));
    let who = owner("owner-a");
    let key = SigningKey::from_bytes(&[14; 32]);
    let code = s.mint(&who, ip(), NOW).unwrap();
    let p = s
        .redeem(&enroll(&key, &code.one_time_code, NOW), ip(), NOW)
        .unwrap();
    s.cancel(&confirm(&key, &p.enrollment_id, NOW), NOW)
        .unwrap();
    assert!(s
        .confirm(&confirm(&key, &p.enrollment_id, NOW), NOW)
        .is_err());
    let code = s.mint(&who, ip(), NOW).unwrap();
    let p = s
        .redeem(&enroll(&key, &code.one_time_code, NOW), ip(), NOW)
        .unwrap();
    assert!(matches!(
        s.confirm(
            &confirm(&key, &p.enrollment_id, NOW + 120_000),
            NOW + 120_000
        ),
        Err(PairingError::Expired)
    ));
    assert!(s.list(&who).unwrap().is_empty());
    let code = s.mint(&who, ip(), NOW).unwrap();
    assert!(s
        .redeem(
            &enroll(&key, &code.one_time_code, NOW + 900_000),
            ip(),
            NOW + 900_000
        )
        .is_err());
}
#[test]
fn owner_isolation_unpair_transfer_and_permanent_key_revoke() {
    let dir = tempfile::TempDir::new().unwrap();
    let mut s = store(&dir.path().join("private/owner.sqlite3"));
    let a = owner("same-subject");
    let mut b = a.clone();
    b.issuer = "https://different-issuer.example".into();
    let key = SigningKey::from_bytes(&[15; 32]);
    let code = s.mint(&a, ip(), NOW).unwrap();
    let p = s
        .redeem(&enroll(&key, &code.one_time_code, NOW), ip(), NOW)
        .unwrap();
    let device = s
        .confirm(&confirm(&key, &p.enrollment_id, NOW), NOW)
        .unwrap()
        .device;
    assert!(s.list(&b).unwrap().is_empty());
    assert!(s.unpair(&b, &device.device_id, NOW).is_err());
    let code_b = s.mint(&b, ip(), NOW).unwrap();
    assert!(matches!(
        s.redeem(&enroll(&key, &code_b.one_time_code, NOW), ip(), NOW),
        Err(PairingError::Conflict)
    ));
    s.unpair(&a, &device.device_id, NOW).unwrap();
    let p = s
        .redeem(&enroll(&key, &code_b.one_time_code, NOW), ip(), NOW)
        .unwrap();
    let paired = s
        .confirm(&confirm(&key, &p.enrollment_id, NOW), NOW)
        .unwrap();
    assert!(paired.device.owner == b);
    s.revoke(&b, &paired.device.device_id, NOW).unwrap();
    assert!(s.list(&b).unwrap().is_empty());
    let code = s.mint(&a, ip(), NOW).unwrap();
    assert!(matches!(
        s.redeem(&enroll(&key, &code.one_time_code, NOW), ip(), NOW),
        Err(PairingError::Denied)
    ));
}
#[test]
fn competing_redeem_and_confirm_transactions_each_have_one_winner() {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("private/owner.sqlite3");
    let mut s = store(&path);
    let who = owner("owner-a");
    let key = SigningKey::from_bytes(&[16; 32]);
    let code = s.mint(&who, ip(), NOW).unwrap();
    let request = serde_json::to_string(&enroll(&key, &code.one_time_code, NOW)).unwrap();
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    let stores = [store(&path), store(&path)];
    let handles: Vec<_> = stores
        .into_iter()
        .map(|mut db| {
            let barrier = barrier.clone();
            let request = request.clone();
            std::thread::spawn(move || {
                barrier.wait();
                db.redeem(&serde_json::from_str(&request).unwrap(), ip(), NOW)
            })
        })
        .collect();
    let mut results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    let pending = results.drain(..).find_map(Result::ok).unwrap();
    let request = serde_json::to_string(&confirm(&key, &pending.enrollment_id, NOW)).unwrap();
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    let handles: Vec<_> = [store(&path), store(&path)]
        .into_iter()
        .map(|mut db| {
            let barrier = barrier.clone();
            let request = request.clone();
            std::thread::spawn(move || {
                barrier.wait();
                db.confirm(&serde_json::from_str(&request).unwrap(), NOW)
            })
        })
        .collect();
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(s.list(&who).unwrap().len(), 1);
}
#[test]
fn code_limits_expire_and_failed_redeems_have_source_and_global_budget_alert() {
    let dir = tempfile::TempDir::new().unwrap();
    let mut s = store(&dir.path().join("private/owner.sqlite3"));
    let who = owner("owner-a");
    for _ in 0..5 {
        assert!(s.mint(&who, ip(), NOW).is_ok());
    }
    assert!(matches!(
        s.mint(&who, ip(), NOW),
        Err(PairingError::Limited)
    ));
    assert!(s.mint(&who, ip(), NOW + 900_000).is_ok());
    let key = SigningKey::from_bytes(&[17; 32]);
    let time = NOW + 900_000;
    let request = enroll(&key, "0000000000000000", time);
    for host in 1..=20 {
        let source = format!("192.0.2.{host}").parse().unwrap();
        for _ in 0..5 {
            assert!(matches!(
                s.redeem(&request, source, time),
                Err(PairingError::Invalid)
            ));
        }
        assert!(matches!(
            s.redeem(&request, source, time),
            Err(PairingError::Limited)
        ));
    }
    assert!(matches!(
        s.redeem(&request, "192.0.2.100".parse().unwrap(), time),
        Err(PairingError::Limited)
    ));
    assert_eq!(s.global_alert_count().unwrap(), 1);
    let request = enroll(&key, "0000000000000000", time + 900_001);
    assert!(matches!(
        s.redeem(&request, ip(), time + 900_001),
        Err(PairingError::Invalid)
    ));
}

#[test]
fn invalid_server_time_never_panics_or_mints_unusable_codes() {
    let dir = tempfile::TempDir::new().unwrap();
    let mut s = store(&dir.path().join("private/owner.sqlite3"));
    assert!(s.mint(&owner("owner-a"), ip(), i64::MIN).is_err());
    assert!(s.mint(&owner("owner-a"), ip(), i64::MAX).is_err());
}
#[test]
fn rolling_mint_budgets_and_failed_redeem_limits_survive_restart() {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("private/owner.sqlite3");
    let mut s = store(&path);
    let a = owner("owner-a");
    let key = SigningKey::from_bytes(&[18; 32]);
    for n in 0..10 {
        let code = s.mint(&a, ip(), NOW + n).unwrap();
        let p = s
            .redeem(&enroll(&key, &code.one_time_code, NOW + n), ip(), NOW + n)
            .unwrap();
        s.cancel(&confirm(&key, &p.enrollment_id, NOW + n), NOW + n)
            .unwrap();
    }
    assert!(matches!(
        s.mint(&a, ip(), NOW + 10),
        Err(PairingError::Limited)
    ));
    // Distinct trusted Principals simulate the source budget without HTTP identity injection.
    for n in 0..20 {
        assert!(s
            .mint(&owner(&format!("other-{n}")), ip(), NOW + 10)
            .is_ok());
    }
    assert!(matches!(
        s.mint(&owner("next"), ip(), NOW + 10),
        Err(PairingError::Limited)
    ));
    let absent = enroll(&key, "0000000000000000", NOW + 10);
    for _ in 0..5 {
        assert!(matches!(
            s.redeem(&absent, ip(), NOW + 10),
            Err(PairingError::Invalid)
        ));
    }
    drop(s);
    let mut s = store(&path);
    assert!(matches!(
        s.redeem(&absent, ip(), NOW + 10),
        Err(PairingError::Limited)
    ));
    assert!(matches!(
        s.mint(&a, ip(), NOW + 9),
        Err(PairingError::Limited)
    )); // backward clock cannot reset budgets.
}
