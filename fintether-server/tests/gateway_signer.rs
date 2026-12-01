#![cfg(unix)]
use ed25519_dalek::{Signature, VerifyingKey};
use fintether_server::gateway_signer::{FileGatewaySigner, GatewaySigner, GatewaySignerError};
use std::{
    fs,
    os::unix::fs::{symlink, PermissionsExt},
};
fn private_dir() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    fs::set_permissions(d.path(), fs::Permissions::from_mode(0o700)).unwrap();
    d
}
#[tokio::test]
async fn persistent_file_signer_keeps_id_and_public_pin_and_never_exports_raw_key() {
    let d = private_dir();
    let path = d.path().join("gateway-signing.key");
    let s = FileGatewaySigner::open(&path).unwrap();
    let id = s.signing_key_id().to_string();
    assert!(ulid::Ulid::from_string(&id).is_ok());
    let pin = s.public_key_hex();
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let signer: &dyn GatewaySigner = &s;
    let signature: Signature = signer.sign(b"test-only frame", &id).await.unwrap();
    let public = VerifyingKey::from_bytes(&hex::decode(&pin).unwrap().try_into().unwrap()).unwrap();
    public
        .verify_strict(b"test-only frame", &signature)
        .unwrap();
    assert!(public.verify_strict(b"mutated frame", &signature).is_err());
    assert!(matches!(
        signer.sign(b"test-only frame", "unknown-key").await,
        Err(GatewaySignerError::UnknownKey)
    ));
    drop(s);
    let reopened = FileGatewaySigner::open(path).unwrap();
    assert_eq!(reopened.signing_key_id(), id);
    assert_eq!(reopened.public_key_hex(), pin);
}
#[test]
fn signer_refuses_bad_permissions_symlinks_truncation_and_unknown_file_versions_without_repair() {
    let d = private_dir();
    let path = d.path().join("key");
    drop(FileGatewaySigner::open(&path).unwrap());
    let link = d.path().join("symlink");
    symlink(&path, &link).unwrap();
    assert!(FileGatewaySigner::open(&link).is_err());
    let dir_link = d.path().join("private-link");
    symlink(d.path(), &dir_link).unwrap();
    assert!(FileGatewaySigner::open(dir_link.join("key")).is_err());
    fs::remove_file(dir_link).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(FileGatewaySigner::open(&path).is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&path, b"truncated").unwrap();
    assert!(matches!(
        FileGatewaySigner::open(&path),
        Err(GatewaySignerError::InvalidState)
    ));
    assert_eq!(fs::read(&path).unwrap(), b"truncated");
    fs::write(&path, [0u8; 56]).unwrap();
    assert!(matches!(
        FileGatewaySigner::open(&path),
        Err(GatewaySignerError::InvalidState)
    ));
    fs::set_permissions(d.path(), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(FileGatewaySigner::open(d.path().join("new-key")).is_err());
    assert!(!d.path().join("new-key").exists());
    fs::set_permissions(d.path(), fs::Permissions::from_mode(0o700)).unwrap();
}
#[test]
fn racing_initializers_publish_one_complete_key_and_do_not_leave_temporary_keys() {
    let d = private_dir();
    let path = d.path().join("key");
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
    let workers: Vec<_> = (0..8)
        .map(|_| {
            let b = barrier.clone();
            let p = path.clone();
            std::thread::spawn(move || {
                b.wait();
                let s = FileGatewaySigner::open(p).unwrap();
                (s.signing_key_id().to_string(), s.public_key_hex())
            })
        })
        .collect();
    let results: Vec<_> = workers.into_iter().map(|h| h.join().unwrap()).collect();
    assert!(results.iter().all(|r| r == &results[0]));
    assert_eq!(fs::read_dir(d.path()).unwrap().count(), 1);
}
