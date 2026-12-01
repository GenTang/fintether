//! Owner-confirmed preparation only. No activation, signing export, key deletion or retirement.
use super::*;
use fintether_protocol::{hello::GatewayKey, Principal};
use serde::{Deserialize, Serialize};
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    v: u8,
    anchor_id: String,
    anchor_public: String,
    owner: Principal,
    pub(super) id: String,
    pub(super) secret: [u8; 32],
}
pub(super) fn public(s: &Prepared) -> Result<GatewayKey> {
    let id =
        s.id.parse::<ulid::Ulid>()
            .map_err(|_| GatewaySignerError::InvalidState)?;
    let key = SigningKey::from_bytes(&s.secret);
    if s.v != 1
        || s.id == s.anchor_id
        || hex::encode(key.verifying_key().as_bytes()) == s.anchor_public
        || id.timestamp_ms() == 0
    {
        return Err(GatewaySignerError::InvalidState);
    }
    Ok(GatewayKey {
        signing_key_id: s.id.clone(),
        public_key: hex::encode(key.verifying_key().as_bytes()),
        tenant_id: s.owner.tenant_id.clone(),
        algorithm: "ed25519".into(),
        not_before: id.timestamp_ms() as i64,
        not_after: None,
        status: "overlapping".into(),
    })
}
#[cfg(unix)]
fn validate_root(s: &FileGatewaySigner) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let parent = s.path.parent().ok_or(GatewaySignerError::InsecureStorage)?;
    let m = std::fs::symlink_metadata(parent).map_err(|_| GatewaySignerError::InsecureStorage)?;
    if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o077 != 0 {
        return Err(GatewaySignerError::InsecureStorage);
    }
    let root = super::read_existing(&s.path)?.ok_or(GatewaySignerError::InvalidState)?;
    if root.id != s.id || root.public_key_hex() != hex::encode(s.key.verifying_key().as_bytes()) {
        return Err(GatewaySignerError::InvalidState);
    }
    Ok(())
}
#[cfg(unix)]
pub(super) fn path(s: &FileGatewaySigner, anchor: &str) -> std::path::PathBuf {
    if anchor == s.id {
        s.path.with_extension("successor")
    } else {
        s.path
            .with_file_name(format!("gateway-signing.successor-{anchor}"))
    }
}
#[cfg(unix)]
pub(super) fn load(s: &FileGatewaySigner, owner: &Principal) -> Result<Option<Prepared>> {
    load_bound(s, owner, s.signing_key_id(), &s.public_key_hex())
}
#[cfg(unix)]
pub(super) fn load_bound(
    s: &FileGatewaySigner,
    owner: &Principal,
    anchor: &str,
    public_key: &str,
) -> Result<Option<Prepared>> {
    use std::{
        io::Read,
        os::unix::fs::{MetadataExt, OpenOptionsExt},
    };
    validate_root(s)?;
    let f = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path(s, anchor))
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(GatewaySignerError::InsecureStorage),
    };
    let m = f.metadata().map_err(|_| GatewaySignerError::Storage)?;
    if !m.is_file()
        || m.uid() != unsafe { libc::geteuid() }
        || m.mode() & 0o777 != 0o600
        || m.nlink() != 1
        || m.len() > 4096
    {
        return Err(GatewaySignerError::InsecureStorage);
    }
    let mut data = Vec::new();
    f.take(4097)
        .read_to_end(&mut data)
        .map_err(|_| GatewaySignerError::Storage)?;
    if data.len() > 4096 {
        return Err(GatewaySignerError::InvalidState);
    }
    let prepared: Prepared =
        serde_json::from_slice(&data).map_err(|_| GatewaySignerError::InvalidState)?;
    if prepared.anchor_id != anchor
        || prepared.anchor_public != public_key
        || &prepared.owner != owner
    {
        return Err(GatewaySignerError::InvalidState);
    }
    public(&prepared)?;
    Ok(Some(prepared))
}
#[cfg(unix)]
pub(super) fn roster(s: &FileGatewaySigner, owner: &Principal) -> Result<Vec<GatewayKey>> {
    let mut result = s.current_public_roster(&owner.tenant_id)?;
    if let Some(next) = load(s, owner)? {
        result.push(public(&next)?)
    }
    Ok(result)
}
#[cfg(unix)]
pub(super) fn prepare(s: &FileGatewaySigner, owner: &Principal) -> Result<Vec<GatewayKey>> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    if load(s, owner)?.is_some() {
        return roster(s, owner);
    }
    let next = Prepared {
        v: 1,
        anchor_id: s.signing_key_id().into(),
        anchor_public: s.public_key_hex(),
        owner: owner.clone(),
        id: ulid::Ulid::new().to_string(),
        secret: SigningKey::generate(&mut rand::rngs::OsRng).to_bytes(),
    };
    let bytes = serde_json::to_vec(&next).map_err(|_| GatewaySignerError::InvalidState)?;
    if bytes.len() > 4096 {
        return Err(GatewaySignerError::InvalidState);
    }
    let parent = s.path.parent().ok_or(GatewaySignerError::InsecureStorage)?;
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let temp = Cleanup(parent.join(format!(".gateway-successor-{}.tmp", ulid::Ulid::new())));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&temp.0)
        .map_err(|_| GatewaySignerError::Storage)?;
    file.write_all(&bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| GatewaySignerError::Storage)?;
    validate_root(s)?;
    match std::fs::hard_link(&temp.0, path(s, s.signing_key_id())) {
        Ok(()) => (),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(_) => return Err(GatewaySignerError::Storage),
    }
    drop(file);
    drop(temp);
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(parent)
        .and_then(|f| f.sync_all())
        .map_err(|_| GatewaySignerError::Storage)?;
    roster(s, owner)
}
#[cfg(not(unix))]
pub(super) fn roster(_: &FileGatewaySigner, _: &Principal) -> Result<Vec<GatewayKey>> {
    Err(GatewaySignerError::UnsupportedPlatform)
}
#[cfg(not(unix))]
pub(super) fn prepare(_: &FileGatewaySigner, _: &Principal) -> Result<Vec<GatewayKey>> {
    Err(GatewaySignerError::UnsupportedPlatform)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    fn fixture() -> (tempfile::TempDir, FileGatewaySigner, Principal) {
        let d = tempfile::tempdir().unwrap();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let s = FileGatewaySigner::open(d.path().join("gateway-signing.key")).unwrap();
        let o = Principal {
            tenant_id: "default".into(),
            issuer: "https://owned.invalid/identity/local".into(),
            subject: "owner".into(),
        };
        (d, s, o)
    }
    #[tokio::test]
    async fn preparation_is_private_idempotent_restart_stable_and_cannot_sign() {
        let (d, s, o) = fixture();
        let root = std::fs::read(&s.path).unwrap();
        let keys = s.prepare_successor(&o).unwrap();
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0].status, "active");
        assert_eq!(keys[1].status, "overlapping");
        assert_ne!(keys[0].public_key, keys[1].public_key);
        assert_eq!(keys, s.prepare_successor(&o).unwrap());
        assert!(s
            .sign(b"forbidden activation", &keys[1].signing_key_id)
            .await
            .is_err());
        let loaded = FileGatewaySigner::open(&s.path).unwrap();
        assert_eq!(loaded.signing_key_id(), s.signing_key_id());
        assert_eq!(loaded.successor_public_roster(&o).unwrap(), keys);
        assert!(std::fs::read(&s.path).unwrap() == root);
        assert_eq!(
            std::fs::metadata(s.path.with_extension("successor"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert!(!std::fs::read_dir(d.path()).unwrap().any(|e| e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .ends_with(".tmp")));
    }
    #[test]
    fn prepared_corruption_crossowner_and_symlinks_never_regenerate() {
        let (d, s, o) = fixture();
        s.prepare_successor(&o).unwrap();
        let path = s.path.with_extension("successor");
        let good = std::fs::read(&path).unwrap();
        let mut other = o.clone();
        other.subject.push_str("-other");
        assert!(s.prepare_successor(&other).is_err());
        assert!(std::fs::read(&path).unwrap() == good);
        std::fs::write(&path, b"corrupt").unwrap();
        assert!(s.prepare_successor(&o).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"corrupt");
        std::fs::remove_file(&path).unwrap();
        let victim = d.path().join("sentinel");
        std::fs::write(&victim, b"owned-sentinel").unwrap();
        std::os::unix::fs::symlink(&victim, &path).unwrap();
        assert!(s.prepare_successor(&o).is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"owned-sentinel");
    }
}
