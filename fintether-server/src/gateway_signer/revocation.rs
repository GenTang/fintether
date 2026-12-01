//! OS-private revocation tombstone; deliberately NOT signed by compromised authority.
use super::*;
use fintether_protocol::{hello::GatewayKey, Principal};
use serde::{Deserialize, Serialize};
use std::{
    fs::OpenOptions,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::PathBuf,
};
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    v: u8,
    owner: Principal,
    key_id: String,
    public_key: String,
    at: i64,
}
fn path(s: &FileGatewaySigner) -> PathBuf {
    s.path
        .with_file_name(format!("gateway-signing.revoked-{}", s.signing_key_id()))
}
fn parent(s: &FileGatewaySigner) -> Result<&Path> {
    let p = s.path.parent().ok_or(GatewaySignerError::InsecureStorage)?;
    let m = std::fs::symlink_metadata(p).map_err(|_| GatewaySignerError::InsecureStorage)?;
    if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o077 != 0 {
        return Err(GatewaySignerError::InsecureStorage);
    }
    Ok(p)
}
fn read(s: &FileGatewaySigner) -> Result<Option<Record>> {
    parent(s)?;
    let f = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path(s))
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(GatewaySignerError::InsecureStorage),
    };
    let m = f.metadata().map_err(|_| GatewaySignerError::Storage)?;
    if !m.is_file()
        || m.uid() != unsafe { libc::geteuid() }
        || m.mode() & 0o077 != 0
        || m.nlink() != 1
        || m.len() > 8192
    {
        return Err(GatewaySignerError::InsecureStorage);
    }
    let mut b = vec![];
    f.take(8193)
        .read_to_end(&mut b)
        .map_err(|_| GatewaySignerError::Storage)?;
    let r: Record = serde_json::from_slice(&b).map_err(|_| GatewaySignerError::InvalidState)?;
    if b.len() > 8192
        || r.v != 1
        || r.at <= 0
        || r.key_id != s.signing_key_id()
        || r.public_key != s.public_key_hex()
        || [&r.owner.tenant_id, &r.owner.issuer, &r.owner.subject]
            .iter()
            .any(|v| v.is_empty() || v.len() > 1024 || v.chars().any(char::is_control))
    {
        return Err(GatewaySignerError::InvalidState);
    }
    Ok(Some(r))
}
pub(super) fn allowed(s: &FileGatewaySigner) -> Result<()> {
    if read(s)?.is_some() {
        Err(GatewaySignerError::Revoked)
    } else {
        Ok(())
    }
}
pub(super) fn roster(
    s: &FileGatewaySigner,
    owner: Option<&Principal>,
    mut keys: Vec<GatewayKey>,
) -> Result<Vec<GatewayKey>> {
    if let Some(r) = read(s)? {
        let current = keys.first_mut().ok_or(GatewaySignerError::InvalidState)?;
        if r.owner.tenant_id != current.tenant_id || owner.is_some_and(|o| o != &r.owner) {
            return Err(GatewaySignerError::InvalidState);
        }
        current.status = "revoked".into();
        current.not_after = Some(r.at);
    }
    Ok(keys)
}
pub(super) fn publish(s: &FileGatewaySigner, owner: &Principal, at: i64) -> Result<()> {
    let keys = rotation::roster(s, owner)?;
    if let Some(old) = read(s)? {
        return if &old.owner == owner {
            Ok(())
        } else {
            Err(GatewaySignerError::InvalidState)
        };
    }
    if at <= 0 || at < keys[0].not_before {
        return Err(GatewaySignerError::InvalidState);
    }
    let r = Record {
        v: 1,
        owner: owner.clone(),
        key_id: s.signing_key_id().into(),
        public_key: s.public_key_hex(),
        at,
    };
    let bytes = serde_json::to_vec(&r).map_err(|_| GatewaySignerError::InvalidState)?;
    if bytes.len() > 8192 {
        return Err(GatewaySignerError::InvalidState);
    }
    let dir = parent(s)?;
    let temp = dir.join(format!(".gateway-revocation-{}.tmp", ulid::Ulid::new()));
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let cleanup = Cleanup(temp);
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&cleanup.0)
        .map_err(|_| GatewaySignerError::Storage)?;
    f.write_all(&bytes)
        .and_then(|_| f.sync_all())
        .map_err(|_| GatewaySignerError::Storage)?;
    match std::fs::hard_link(&cleanup.0, path(s)) {
        Ok(()) => (),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(_) => return Err(GatewaySignerError::Storage),
    }
    drop(f);
    drop(cleanup);
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir)
        .and_then(|f| f.sync_all())
        .map_err(|_| GatewaySignerError::Storage)?;
    match read(s)? {
        Some(saved) if saved.owner == *owner => Ok(()),
        _ => Err(GatewaySignerError::InvalidState),
    }
}

/// OS-private committed binding; never an application-signed recovery proof.
pub(super) fn binding(s: &FileGatewaySigner) -> Result<Option<(Principal, i64)>> {
    Ok(read(s)?.map(|r| (r.owner, r.at)))
}
