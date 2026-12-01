//! Standard application signer capability. No private SigningKey export.
//! Manual rotation and durable emergency signing revocation; no automatic trust reset.
use async_trait::async_trait;
use ed25519_dalek::{Signature, Signer, SigningKey};
use std::path::Path;
use thiserror::Error;
mod preparation;
#[cfg(unix)]
mod recovery;
#[cfg(unix)]
mod revocation;
#[cfg(unix)]
mod rotation;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum GatewaySignerError {
    #[error("gateway signing key storage must be private and regular")]
    InsecureStorage,
    #[error("gateway signing key state is invalid")]
    InvalidState,
    #[error("gateway signing key operation unavailable")]
    Storage,
    #[error("gateway signing key is revoked; independent owner recovery required")]
    Revoked,
    #[error("unknown gateway signing key")]
    UnknownKey,
    #[error("gateway signing key requires platform-specific private storage")]
    UnsupportedPlatform,
}
type Result<T> = std::result::Result<T, GatewaySignerError>;
#[async_trait]
pub trait GatewaySigner: Send + Sync {
    fn signing_key_id(&self) -> &str;
    fn public_key_hex(&self) -> String;
    fn current_public_roster(
        &self,
        tenant: &str,
    ) -> Result<Vec<fintether_protocol::hello::GatewayKey>> {
        let created = self
            .signing_key_id()
            .parse::<ulid::Ulid>()
            .map_err(|_| GatewaySignerError::InvalidState)?
            .timestamp_ms();
        Ok(vec![fintether_protocol::hello::GatewayKey {
            signing_key_id: self.signing_key_id().into(),
            public_key: self.public_key_hex(),
            tenant_id: tenant.into(),
            algorithm: "ed25519".into(),
            not_before: created as i64,
            not_after: None,
            status: "active".into(),
        }])
    }
    fn successor_public_roster(
        &self,
        owner: &fintether_protocol::Principal,
    ) -> Result<Vec<fintether_protocol::hello::GatewayKey>> {
        self.current_public_roster(&owner.tenant_id)
    }
    fn prepare_successor(
        &self,
        _owner: &fintether_protocol::Principal,
    ) -> Result<Vec<fintether_protocol::hello::GatewayKey>> {
        Err(GatewaySignerError::UnknownKey)
    }
    fn activate_successor(
        &self,
        _owner: &fintether_protocol::Principal,
        _successor: &str,
        _at: i64,
    ) -> Result<Vec<fintether_protocol::hello::GatewayKey>> {
        Err(GatewaySignerError::UnknownKey)
    }
    async fn sign(&self, payload: &[u8], key_id: &str) -> Result<Signature>;
}
// No Debug/Clone/to_private_key method. Other signers (for example a remote signing
// service) can implement the
// same capability without ever materializing a private signing key here.
pub struct FileGatewaySigner {
    key: SigningKey,
    id: String,
    path: std::path::PathBuf,
    #[cfg(unix)]
    active: Option<rotation::Active>,
    #[cfg(unix)]
    recovery_owner: Option<fintether_protocol::Principal>,
}
impl FileGatewaySigner {
    #[cfg(unix)]
    fn check_owner(&self, owner: &fintether_protocol::Principal) -> Result<()> {
        if self.recovery_owner.as_ref().is_some_and(|o| o != owner) {
            return Err(GatewaySignerError::InvalidState);
        }
        Ok(())
    }
    /// Trusted offline caller MUST independently authenticate/confirm owner and
    /// durably fence old enrollment/delegation before publishing this new root.
    #[cfg(unix)]
    pub fn recover_current(&self, owner: &fintether_protocol::Principal, at: i64) -> Result<()> {
        self.check_owner(owner)?;
        recovery::publish(self, owner, at)
    }
    /// Offline operator entry: independent fresh owner proof and explicit consent
    /// are mandatory at the console caller. Never authorizes any new trust.
    #[cfg(unix)]
    pub fn revoke_current(&self, owner: &fintether_protocol::Principal, at: i64) -> Result<()> {
        self.check_owner(owner)?;
        revocation::publish(self, owner, at)
    }
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        #[cfg(unix)]
        {
            recovery::resolve(path.as_ref())
        }
        #[cfg(not(unix))]
        {
            open(path.as_ref())
        }
    }
}
#[cfg(unix)]
#[async_trait]
impl GatewaySigner for FileGatewaySigner {
    fn signing_key_id(&self) -> &str {
        self.active
            .as_ref()
            .map(|a| a.id.as_str())
            .unwrap_or(&self.id)
    }
    fn public_key_hex(&self) -> String {
        hex::encode(
            self.active
                .as_ref()
                .map(|a| &a.key)
                .unwrap_or(&self.key)
                .verifying_key()
                .as_bytes(),
        )
    }
    fn current_public_roster(
        &self,
        tenant: &str,
    ) -> Result<Vec<fintether_protocol::hello::GatewayKey>> {
        revocation::roster(self, None, rotation::current(self, tenant)?)
    }
    fn successor_public_roster(
        &self,
        owner: &fintether_protocol::Principal,
    ) -> Result<Vec<fintether_protocol::hello::GatewayKey>> {
        self.check_owner(owner)?;
        revocation::roster(self, Some(owner), rotation::roster(self, owner)?)
    }
    fn prepare_successor(
        &self,
        owner: &fintether_protocol::Principal,
    ) -> Result<Vec<fintether_protocol::hello::GatewayKey>> {
        self.check_owner(owner)?;
        revocation::allowed(self)?;
        rotation::prepare(self, owner)
    }
    fn activate_successor(
        &self,
        owner: &fintether_protocol::Principal,
        successor: &str,
        at: i64,
    ) -> Result<Vec<fintether_protocol::hello::GatewayKey>> {
        self.check_owner(owner)?;
        revocation::allowed(self)?;
        rotation::activate(self, owner, successor, at)
    }
    async fn sign(&self, payload: &[u8], key_id: &str) -> Result<Signature> {
        revocation::allowed(self)?;
        rotation::ready(self)?;
        if key_id != self.signing_key_id() {
            return Err(GatewaySignerError::UnknownKey);
        }
        Ok(self
            .active
            .as_ref()
            .map(|a| &a.key)
            .unwrap_or(&self.key)
            .sign(payload))
    }
}
#[cfg(not(unix))]
#[async_trait]
impl GatewaySigner for FileGatewaySigner {
    fn signing_key_id(&self) -> &str {
        &self.id
    }
    fn public_key_hex(&self) -> String {
        hex::encode(self.key.verifying_key().as_bytes())
    }
    async fn sign(&self, _payload: &[u8], _key_id: &str) -> Result<Signature> {
        Err(GatewaySignerError::UnsupportedPlatform)
    }
}
#[cfg(not(unix))]
fn open(_: &Path) -> Result<FileGatewaySigner> {
    Err(GatewaySignerError::UnsupportedPlatform)
}
#[cfg(unix)]
fn open(path: &Path) -> Result<FileGatewaySigner> {
    use std::{
        fs::{self, OpenOptions},
        io::Write,
        os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    };
    let parent = path.parent().ok_or(GatewaySignerError::InsecureStorage)?;
    let metadata = fs::symlink_metadata(parent).map_err(|_| GatewaySignerError::InsecureStorage)?;
    if !metadata.is_dir()
        || metadata.permissions().mode() & 0o077 != 0
        || metadata.uid() != unsafe { libc::geteuid() }
    {
        return Err(GatewaySignerError::InsecureStorage);
    }
    if let Some(signer) = read_existing(path)? {
        return Ok(signer);
    }
    let id = ulid::Ulid::new();
    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    let temp = parent.join(format!(".gateway-signing-{}.tmp", ulid::Ulid::new()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&temp)
        .map_err(|_| GatewaySignerError::Storage)?;
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let cleanup = Cleanup(temp);
    file.write_all(b"FTGWKEY1")
        .and_then(|_| file.write_all(&id.to_bytes()))
        .and_then(|_| file.write_all(&key.to_bytes()))
        .and_then(|_| file.sync_all())
        .map_err(|_| GatewaySignerError::Storage)?;
    // Atomic no-clobber publication. Readers never see an empty/partial key;
    // concurrent initializers all load the same winner. Existing corrupt keys
    // are not repaired or rotated silently.
    match fs::hard_link(&cleanup.0, path) {
        Ok(()) => (),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(_) => return Err(GatewaySignerError::Storage),
    }
    drop(file);
    drop(cleanup);
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(parent)
        .and_then(|f| f.sync_all())
        .map_err(|_| GatewaySignerError::Storage)?;
    read_existing(path)?.ok_or(GatewaySignerError::Storage)
}
#[cfg(unix)]
fn read_existing(path: &Path) -> Result<Option<FileGatewaySigner>> {
    use std::{
        fs::OpenOptions,
        io::Read,
        os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    };
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(GatewaySignerError::InsecureStorage),
    };
    let metadata = file.metadata().map_err(|_| GatewaySignerError::Storage)?;
    if !metadata.is_file()
        || metadata.permissions().mode() & 0o077 != 0
        || metadata.uid() != unsafe { libc::geteuid() }
    {
        return Err(GatewaySignerError::InsecureStorage);
    }
    let mut data = Vec::with_capacity(57);
    (&mut file)
        .take(57)
        .read_to_end(&mut data)
        .map_err(|_| GatewaySignerError::Storage)?;
    if data.len() != 56 || &data[..8] != b"FTGWKEY1" {
        return Err(GatewaySignerError::InvalidState);
    }
    let id = ulid::Ulid::from_bytes(
        data[8..24]
            .try_into()
            .map_err(|_| GatewaySignerError::InvalidState)?,
    )
    .to_string();
    let key = SigningKey::from_bytes(
        &data[24..56]
            .try_into()
            .map_err(|_| GatewaySignerError::InvalidState)?,
    );
    Ok(Some(FileGatewaySigner {
        key,
        id,
        path: path.to_owned(),
        active: None,
        recovery_owner: None,
    }))
}

#[cfg(all(test, unix))]
mod emergency_revocation_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    #[tokio::test]
    async fn private_emergency_revocation_survives_restart_without_old_key_recovery() {
        let d = tempfile::tempdir().unwrap();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = d.path().join("gateway-signing.key");
        let signer = FileGatewaySigner::open(&path).unwrap();
        assert!(signer
            .sign(b"before", signer.signing_key_id())
            .await
            .is_ok());
        let marker = d.path().join(format!(
            "gateway-signing.revoked-{}",
            signer.signing_key_id()
        ));
        let owner = fintether_protocol::Principal {
            tenant_id: "default".into(),
            issuer: "https://localhost/local".into(),
            subject: "owner".into(),
        };
        std::fs::write(&marker, serde_json::to_vec(&serde_json::json!({"v":1,"owner":owner,"key_id":signer.signing_key_id(),"public_key":signer.public_key_hex(),"at":1})).unwrap()).unwrap();
        std::fs::set_permissions(&marker, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            signer
                .sign(b"after", signer.signing_key_id())
                .await
                .is_err(),
            "compromised current key must immediately stop signing"
        );
        let restarted = FileGatewaySigner::open(&path).unwrap();
        assert!(restarted
            .sign(b"restart", restarted.signing_key_id())
            .await
            .is_err());
        assert_eq!(
            restarted.successor_public_roster(&owner).unwrap()[0].status,
            "revoked"
        );
        assert!(restarted.prepare_successor(&owner).is_err());
    }
}

#[cfg(all(test, unix))]
mod emergency_publication_tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    fn owner() -> fintether_protocol::Principal {
        fintether_protocol::Principal {
            tenant_id: "default".into(),
            issuer: "https://localhost/local".into(),
            subject: "owner".into(),
        }
    }
    #[tokio::test]
    async fn explicit_revocation_is_atomic_private_idempotent_owner_bound() {
        let d = tempfile::tempdir().unwrap();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = d.path().join("gateway-signing.key");
        let s = FileGatewaySigner::open(&path).unwrap();
        let owner = owner();
        let at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        let original = std::fs::read(&path).unwrap();
        assert!(s.revoke_current(&owner, 1).is_err());
        s.revoke_current(&owner, at).unwrap();
        let marker = d
            .path()
            .join(format!("gateway-signing.revoked-{}", s.signing_key_id()));
        let bytes = std::fs::read(&marker).unwrap();
        s.revoke_current(&owner, at + 1000).unwrap();
        assert_eq!(bytes, std::fs::read(&marker).unwrap());
        assert_eq!(std::fs::metadata(&marker).unwrap().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(&marker).unwrap().nlink(), 1);
        let mut wrong = owner.clone();
        wrong.subject = "other".into();
        assert!(s.revoke_current(&wrong, at).is_err());
        assert!(s.successor_public_roster(&wrong).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), original);
        let restart = FileGatewaySigner::open(&path).unwrap();
        assert!(restart
            .sign(b"replay", restart.signing_key_id())
            .await
            .is_err());
        assert!(restart
            .activate_successor(&owner, restart.signing_key_id(), at)
            .is_err());
    }
    #[tokio::test]
    async fn malformed_broad_symlink_and_tampered_revocations_fail_closed() {
        let d = tempfile::tempdir().unwrap();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let s = FileGatewaySigner::open(d.path().join("gateway-signing.key")).unwrap();
        let at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        s.revoke_current(&owner(), at).unwrap();
        let p = d
            .path()
            .join(format!("gateway-signing.revoked-{}", s.signing_key_id()));
        let bytes = std::fs::read(&p).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(s.sign(b"broad", s.signing_key_id()).await.is_err());
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        for bad in [b"{".to_vec(), vec![b'x'; 8193], {
            let mut j: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            j["public_key"] = "00".repeat(32).into();
            serde_json::to_vec(&j).unwrap()
        }] {
            std::fs::write(&p, bad).unwrap();
            assert!(s.sign(b"tamper", s.signing_key_id()).await.is_err());
            assert!(s.successor_public_roster(&owner()).is_err());
        }
        std::fs::remove_file(&p).unwrap();
        std::os::unix::fs::symlink(d.path().join("absent"), &p).unwrap();
        assert!(s.sign(b"symlink", s.signing_key_id()).await.is_err());
    }
}

#[cfg(all(test, unix))]
mod independent_recovery_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    #[tokio::test]
    async fn independently_published_private_recovery_selects_new_root_without_old_signature() {
        let d = tempfile::tempdir().unwrap();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = d.path().join("gateway-signing.key");
        let old = FileGatewaySigner::open(&path).unwrap();
        let owner = fintether_protocol::Principal {
            tenant_id: "default".into(),
            issuer: "https://localhost/local".into(),
            subject: "owner".into(),
        };
        let at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        old.revoke_current(&owner, at).unwrap();
        let generation = ulid::Ulid::new().to_string();
        let next =
            FileGatewaySigner::open(d.path().join(format!("gateway-recovery-{generation}.key")))
                .unwrap();
        let record = serde_json::json!({"v":1,"owner":owner,"revoked_key_id":old.signing_key_id(),"revoked_public_key":old.public_key_hex(),"generation":generation,"next_key_id":next.signing_key_id(),"next_public_key":next.public_key_hex(),"at":at});
        let receipt = path.with_extension("recovery");
        std::fs::write(&receipt, serde_json::to_vec(&record).unwrap()).unwrap();
        std::fs::set_permissions(&receipt, std::fs::Permissions::from_mode(0o600)).unwrap();
        let resolved = FileGatewaySigner::open(&path).unwrap();
        assert_eq!(
            resolved.signing_key_id(),
            next.signing_key_id(),
            "independent recovery must select the explicitly committed new private root"
        );
        assert!(old.sign(b"old", old.signing_key_id()).await.is_err());
        assert!(resolved
            .sign(b"new", resolved.signing_key_id())
            .await
            .is_ok());
    }
}

#[cfg(all(test, unix))]
mod recovery_boundary_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    #[tokio::test]
    async fn independent_recovery_retains_revocation_and_full_owner_across_repeated_emergencies() {
        let d = tempfile::tempdir().unwrap();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = d.path().join("gateway-signing.key");
        let old = FileGatewaySigner::open(&path).unwrap();
        let root = std::fs::read(&path).unwrap();
        let owner = fintether_protocol::Principal {
            tenant_id: "default".into(),
            issuer: "https://localhost/local".into(),
            subject: "owner".into(),
        };
        let mut foreign = owner.clone();
        foreign.subject = "other".into();
        let at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        assert!(old.recover_current(&owner, at).is_err());
        old.revoke_current(&owner, at).unwrap();
        assert!(old.recover_current(&foreign, at).is_err());
        old.recover_current(&owner, at).unwrap();
        let receipt = path.with_extension("recovery");
        let first = std::fs::read(&receipt).unwrap();
        old.recover_current(&owner, at + 1).unwrap();
        assert_eq!(std::fs::read(&receipt).unwrap(), first);
        let next = FileGatewaySigner::open(&path).unwrap();
        assert_ne!(old.signing_key_id(), next.signing_key_id());
        assert!(next.successor_public_roster(&foreign).is_err());
        assert!(next.prepare_successor(&foreign).is_err());
        assert!(old.sign(b"old", old.signing_key_id()).await.is_err());
        assert!(next.sign(b"new", next.signing_key_id()).await.is_ok());
        let at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        next.revoke_current(&owner, at).unwrap();
        next.recover_current(&owner, at).unwrap();
        let third = FileGatewaySigner::open(&path).unwrap();
        assert_ne!(third.signing_key_id(), next.signing_key_id());
        assert!(next.sign(b"retired", next.signing_key_id()).await.is_err());
        assert!(third.sign(b"latest", third.signing_key_id()).await.is_ok());
        assert_eq!(std::fs::read(&path).unwrap(), root);
        assert_eq!(std::fs::read(&receipt).unwrap(), first);
    }
    #[test]
    fn missing_new_material_or_corrupt_private_receipt_fails_closed_never_regenerates() {
        let d = tempfile::tempdir().unwrap();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = d.path().join("gateway-signing.key");
        let old = FileGatewaySigner::open(&path).unwrap();
        let owner = fintether_protocol::Principal {
            tenant_id: "default".into(),
            issuer: "https://localhost/local".into(),
            subject: "owner".into(),
        };
        let at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        old.revoke_current(&owner, at).unwrap();
        old.recover_current(&owner, at).unwrap();
        let receipt = path.with_extension("recovery");
        let bytes = std::fs::read(&receipt).unwrap();
        let j: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let material = d.path().join(format!(
            "gateway-recovery-{}.key",
            j["generation"].as_str().unwrap()
        ));
        let backup = material.with_extension("preserved");
        std::fs::rename(&material, &backup).unwrap();
        assert!(FileGatewaySigner::open(&path).is_err());
        assert!(!material.exists());
        std::fs::rename(&backup, &material).unwrap();
        std::fs::set_permissions(&receipt, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(FileGatewaySigner::open(&path).is_err());
        std::fs::set_permissions(&receipt, std::fs::Permissions::from_mode(0o600)).unwrap();
        for field in ["next_public_key", "revoked_key_id", "owner"] {
            let mut bad = j.clone();
            bad[field] = serde_json::json!("tampered");
            std::fs::write(&receipt, serde_json::to_vec(&bad).unwrap()).unwrap();
            assert!(FileGatewaySigner::open(&path).is_err());
        }
        std::fs::write(&receipt, &bytes).unwrap();
        assert!(FileGatewaySigner::open(&path).is_ok());
    }
}
