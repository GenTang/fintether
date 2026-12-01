//! Independent Standard OS-owner recovery receipt, NOT an old-key certificate.
//! Original roots/rotation proofs/revocation tombstones are never removed.
use super::*;
use fintether_protocol::Principal;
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
    revoked_key_id: String,
    revoked_public_key: String,
    generation: String,
    next_key_id: String,
    next_public_key: String,
    at: i64,
}
fn receipt(s: &FileGatewaySigner) -> PathBuf {
    s.path.with_extension("recovery")
}
fn private_read(path: &Path) -> Result<Option<Vec<u8>>> {
    let parent = path.parent().ok_or(GatewaySignerError::InsecureStorage)?;
    let m = std::fs::symlink_metadata(parent).map_err(|_| GatewaySignerError::InsecureStorage)?;
    if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o077 != 0 {
        return Err(GatewaySignerError::InsecureStorage);
    }
    let f = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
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
    if b.len() > 8192 {
        return Err(GatewaySignerError::InvalidState);
    }
    Ok(Some(b))
}
fn load(s: &FileGatewaySigner) -> Result<Option<(FileGatewaySigner, Principal)>> {
    let Some(bytes) = private_read(&receipt(s))? else {
        return Ok(None);
    };
    let r: Record = serde_json::from_slice(&bytes).map_err(|_| GatewaySignerError::InvalidState)?;
    let (owner, revoked_at) = revocation::binding(s)?.ok_or(GatewaySignerError::InvalidState)?;
    if r.v != 1
        || r.owner != owner
        || r.revoked_key_id != s.signing_key_id()
        || r.revoked_public_key != s.public_key_hex()
        || r.at < revoked_at
        || r.next_key_id == r.revoked_key_id
        || r.next_public_key == r.revoked_public_key
        || r.generation
            .parse::<ulid::Ulid>()
            .map_err(|_| GatewaySignerError::InvalidState)?
            .to_string()
            != r.generation
    {
        return Err(GatewaySignerError::InvalidState);
    }
    rotation::roster(s, &owner)?;
    let path = s
        .path
        .with_file_name(format!("gateway-recovery-{}.key", r.generation));
    private_read(&path)?.ok_or(GatewaySignerError::InvalidState)?;
    let next = read_existing(&path)?.ok_or(GatewaySignerError::InvalidState)?;
    if next.id != r.next_key_id
        || hex::encode(next.key.verifying_key().as_bytes()) != r.next_public_key
    {
        return Err(GatewaySignerError::InvalidState);
    }
    Ok(Some((next, owner)))
}
pub(super) fn resolve(path: &Path) -> Result<FileGatewaySigner> {
    let mut current = open(path)?;
    let mut seen = std::collections::HashSet::new();
    let mut owner = None;
    loop {
        rotation::initialize(&mut current)?;
        if !seen.insert(current.signing_key_id().to_owned()) {
            return Err(GatewaySignerError::InvalidState);
        }
        match load(&current)? {
            None => {
                current.recovery_owner = owner;
                return Ok(current);
            }
            Some((next, bound)) => {
                if owner.as_ref().is_some_and(|o| o != &bound) {
                    return Err(GatewaySignerError::InvalidState);
                }
                owner = Some(bound);
                current = next;
            }
        }
    }
}
pub(super) fn publish(s: &FileGatewaySigner, owner: &Principal, at: i64) -> Result<()> {
    let (bound, revoked_at) = revocation::binding(s)?.ok_or(GatewaySignerError::InvalidState)?;
    if &bound != owner || at < revoked_at {
        return Err(GatewaySignerError::InvalidState);
    }
    rotation::roster(s, owner)?;
    if load(s)?.is_some() {
        return Ok(());
    }
    let generation = ulid::Ulid::new().to_string();
    let path = s
        .path
        .with_file_name(format!("gateway-recovery-{generation}.key"));
    let next = open(&path)?;
    let r = Record {
        v: 1,
        owner: owner.clone(),
        revoked_key_id: s.signing_key_id().into(),
        revoked_public_key: s.public_key_hex(),
        generation,
        next_key_id: next.id.clone(),
        next_public_key: next.public_key_hex(),
        at,
    };
    let bytes = serde_json::to_vec(&r).map_err(|_| GatewaySignerError::InvalidState)?;
    if bytes.len() > 8192 {
        return Err(GatewaySignerError::InvalidState);
    }
    let temp = s
        .path
        .with_file_name(format!(".gateway-recovery-{}.tmp", ulid::Ulid::new()));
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
    match std::fs::hard_link(&cleanup.0, receipt(s)) {
        Ok(()) => (),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(_) => return Err(GatewaySignerError::Storage),
    }
    drop(f);
    drop(cleanup);
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(s.path.parent().ok_or(GatewaySignerError::InsecureStorage)?)
        .and_then(|f| f.sync_all())
        .map_err(|_| GatewaySignerError::Storage)?;
    load(s)?.ok_or(GatewaySignerError::InvalidState)?;
    Ok(())
}
