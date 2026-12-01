//! Current-authority signed immutable activation chain; owned-process restart commits selection.
use super::*;
use fintether_protocol::{hello::GatewayKey, Principal};
use serde::{Deserialize, Serialize};
const WINDOW: i64 = 604_800_000;
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    v: u8,
    owner: Principal,
    anchor: String,
    successor: String,
    successor_public: Option<String>,
    at: i64,
    end: i64,
    signature: String,
}
pub(super) struct Active {
    pub(super) key: SigningKey,
    pub(super) id: String,
    records: Vec<Record>,
}
fn signable(r: &Record) -> Result<Vec<u8>> {
    if r.v == 1 {
        serde_json::to_vec(&(
            b"FTGW_ACTIVATION_V1".as_slice(),
            r.v,
            &r.owner,
            &r.anchor,
            &r.successor,
            r.at,
            r.end,
        ))
    } else {
        serde_json::to_vec(&(
            b"FTGW_ACTIVATION_V2".as_slice(),
            r.v,
            &r.owner,
            &r.anchor,
            &r.successor,
            &r.successor_public,
            r.at,
            r.end,
        ))
    }
    .map_err(|_| GatewaySignerError::InvalidState)
}
fn path(s: &FileGatewaySigner, id: &str) -> std::path::PathBuf {
    if id == s.id {
        s.path.with_extension("activation")
    } else {
        s.path
            .with_file_name(format!("gateway-signing.activation-{id}"))
    }
}
fn read(s: &FileGatewaySigner, id: &str) -> Result<Option<Record>> {
    use std::{
        io::Read,
        os::unix::fs::{MetadataExt, OpenOptionsExt},
    };
    let f = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path(s, id))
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
    let mut b = vec![];
    f.take(4097)
        .read_to_end(&mut b)
        .map_err(|_| GatewaySignerError::Storage)?;
    let r: Record = serde_json::from_slice(&b).map_err(|_| GatewaySignerError::InvalidState)?;
    if !matches!(r.v, 1 | 2)
        || r.anchor != id
        || r.at <= 0
        || r.at.checked_add(WINDOW) != Some(r.end)
    {
        return Err(GatewaySignerError::InvalidState);
    }
    Ok(Some(r))
}
fn chain(s: &FileGatewaySigner) -> Result<(Vec<Record>, Option<SigningKey>)> {
    let (mut id, mut public) = (s.id.clone(), hex::encode(s.key.verifying_key().as_bytes()));
    let mut at =
        s.id.parse::<ulid::Ulid>()
            .map_err(|_| GatewaySignerError::InvalidState)?
            .timestamp_ms() as i64;
    let mut records: Vec<Record> = vec![];
    let mut seen = std::collections::HashSet::from([id.clone(), public.clone()]);
    let mut key = None;
    while let Some(r) = read(s, &id)? {
        if r.at < at || records.first().is_some_and(|first| first.owner != r.owner) {
            return Err(GatewaySignerError::InvalidState);
        }
        let raw: [u8; 32] = hex::decode(&public)
            .map_err(|_| GatewaySignerError::InvalidState)?
            .try_into()
            .map_err(|_| GatewaySignerError::InvalidState)?;
        let verifier = ed25519_dalek::VerifyingKey::from_bytes(&raw)
            .map_err(|_| GatewaySignerError::InvalidState)?;
        let sig = Signature::from_slice(
            &hex::decode(&r.signature).map_err(|_| GatewaySignerError::InvalidState)?,
        )
        .map_err(|_| GatewaySignerError::InvalidState)?;
        verifier
            .verify_strict(&signable(&r)?, &sig)
            .map_err(|_| GatewaySignerError::InvalidState)?;
        let next = preparation::load_bound(s, &r.owner, &id, &public)?
            .ok_or(GatewaySignerError::InvalidState)?;
        let meta = preparation::public(&next)?;
        if next.id != r.successor
            || meta.not_before > r.at
            || !seen.insert(next.id.clone())
            || !seen.insert(meta.public_key.clone())
            || (r.v == 2 && r.successor_public.as_deref() != Some(&meta.public_key))
        {
            return Err(GatewaySignerError::InvalidState);
        }
        id = next.id;
        public = meta.public_key;
        at = r.at;
        key = Some(SigningKey::from_bytes(&next.secret));
        records.push(r);
    }
    Ok((records, key))
}
pub(super) fn initialize(s: &mut FileGatewaySigner) -> Result<()> {
    let (records, key) = chain(s)?;
    if let Some(key) = key {
        let id = records
            .last()
            .ok_or(GatewaySignerError::InvalidState)?
            .successor
            .clone();
        s.active = Some(Active { key, id, records });
    }
    Ok(())
}
pub(super) fn ready(s: &FileGatewaySigner) -> Result<()> {
    let (records, _) = chain(s)?;
    if records.as_slice()
        != s.active
            .as_ref()
            .map(|a| a.records.as_slice())
            .unwrap_or(&[])
    {
        return Err(GatewaySignerError::InvalidState);
    }
    Ok(())
}
fn keys(s: &FileGatewaySigner, records: &[Record], owner: &Principal) -> Result<Vec<GatewayKey>> {
    if records.first().is_some_and(|r| &r.owner != owner) {
        return Err(GatewaySignerError::InvalidState);
    }
    let mut current = GatewayKey {
        signing_key_id: s.id.clone(),
        public_key: hex::encode(s.key.verifying_key().as_bytes()),
        tenant_id: owner.tenant_id.clone(),
        algorithm: "ed25519".into(),
        not_before: s
            .id
            .parse::<ulid::Ulid>()
            .map_err(|_| GatewaySignerError::InvalidState)?
            .timestamp_ms() as i64,
        not_after: None,
        status: "active".into(),
    };
    let mut retired = vec![];
    for r in records {
        let next = preparation::load_bound(s, owner, &current.signing_key_id, &current.public_key)?
            .ok_or(GatewaySignerError::InvalidState)?;
        let mut old = current;
        old.status = "retired".into();
        old.not_after = Some(r.end);
        retired.push(old);
        current = preparation::public(&next)?;
        current.status = "active".into();
        current.not_before = r.at;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| GatewaySignerError::InvalidState)?
        .as_millis() as i64;
    let mut result = vec![current];
    result.extend(
        retired
            .into_iter()
            .rev()
            .filter(|k| k.not_after.is_some_and(|end| now < end)),
    );
    Ok(result)
}
pub(super) fn roster(s: &FileGatewaySigner, owner: &Principal) -> Result<Vec<GatewayKey>> {
    ready(s)?;
    let (records, _) = chain(s)?;
    let mut result = keys(s, &records, owner)?;
    if let Some(next) = preparation::load(s, owner)? {
        let m = preparation::public(&next)?;
        if records
            .iter()
            .any(|r| r.anchor == m.signing_key_id || r.successor == m.signing_key_id)
        {
            return Err(GatewaySignerError::InvalidState);
        }
        result.push(m)
    }
    Ok(result)
}
pub(super) fn prepare(s: &FileGatewaySigner, owner: &Principal) -> Result<Vec<GatewayKey>> {
    ready(s)?;
    let (records, _) = chain(s)?;
    keys(s, &records, owner)?;
    preparation::prepare(s, owner)?;
    roster(s, owner)
}
pub(super) fn activate(
    s: &FileGatewaySigner,
    owner: &Principal,
    id: &str,
    at: i64,
) -> Result<Vec<GatewayKey>> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let (records, _) = chain(s)?;
    if records.last().is_some_and(|r| r.successor == id) {
        return keys(s, &records, owner);
    }
    ready(s)?;
    let old = keys(s, &records, owner)?;
    let next = preparation::load(s, owner)?.ok_or(GatewaySignerError::InvalidState)?;
    let meta = preparation::public(&next)?;
    if next.id != id
        || at < meta.not_before
        || at < old[0].not_before
        || records.iter().any(|r| r.anchor == id || r.successor == id)
    {
        return Err(GatewaySignerError::InvalidState);
    }
    let mut r = Record {
        v: 2,
        owner: owner.clone(),
        anchor: s.signing_key_id().into(),
        successor: id.into(),
        successor_public: Some(meta.public_key),
        at,
        end: at
            .checked_add(WINDOW)
            .ok_or(GatewaySignerError::InvalidState)?,
        signature: String::new(),
    };
    let key = s.active.as_ref().map(|a| &a.key).unwrap_or(&s.key);
    r.signature = hex::encode(key.sign(&signable(&r)?).to_bytes());
    let temp = s
        .path
        .with_file_name(format!(".gateway-activation-{}.tmp", ulid::Ulid::new()));
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let cleanup = Cleanup(temp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&cleanup.0)
        .map_err(|_| GatewaySignerError::Storage)?;
    f.write_all(&serde_json::to_vec(&r).map_err(|_| GatewaySignerError::InvalidState)?)
        .and_then(|_| f.sync_all())
        .map_err(|_| GatewaySignerError::Storage)?;
    match std::fs::hard_link(&cleanup.0, path(s, s.signing_key_id())) {
        Ok(()) => (),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(_) => return Err(GatewaySignerError::Storage),
    }
    drop(f);
    drop(cleanup);
    std::fs::File::open(s.path.parent().ok_or(GatewaySignerError::InsecureStorage)?)
        .and_then(|f| f.sync_all())
        .map_err(|_| GatewaySignerError::Storage)?;
    let (actual, _) = chain(s)?;
    if actual.len() != records.len() + 1 || actual.last() != Some(&r) {
        return Err(GatewaySignerError::InvalidState);
    }
    keys(s, &actual, owner)
}
pub(super) fn current(s: &FileGatewaySigner, tenant: &str) -> Result<Vec<GatewayKey>> {
    ready(s)?;
    let (records, _) = chain(s)?;
    let owner = records
        .first()
        .map(|r| r.owner.clone())
        .unwrap_or(Principal {
            tenant_id: tenant.into(),
            issuer: String::new(),
            subject: String::new(),
        });
    if owner.tenant_id != tenant {
        return Err(GatewaySignerError::InvalidState);
    }
    Ok(vec![keys(s, &records, &owner)?.remove(0)])
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn explicit_activation_is_restart_bound_idempotent_and_deadline_immutable() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = d.path().join("gateway-signing.key");
        let s = FileGatewaySigner::open(&path).unwrap();
        let owner = Principal {
            tenant_id: "default".into(),
            issuer: "https://owned.invalid".into(),
            subject: "owner".into(),
        };
        let before = std::fs::read(&path).unwrap();
        assert!(s.activate_successor(&owner, "unknown", 1).is_err());
        let prepared = s.prepare_successor(&owner).unwrap();
        let at = prepared[1].not_before + 1;
        let active = s
            .activate_successor(&owner, &prepared[1].signing_key_id, at)
            .unwrap();
        assert_eq!(active[0].status, "active");
        assert_eq!(active[1].not_after, Some(at + WINDOW));
        assert!(s
            .sign(b"old process must stop signing", &s.id)
            .await
            .is_err());
        assert_eq!(
            active,
            s.activate_successor(&owner, &prepared[1].signing_key_id, at + 999999)
                .unwrap()
        );
        let mut other = owner.clone();
        other.subject.push('x');
        assert!(s
            .activate_successor(&other, &prepared[1].signing_key_id, at)
            .is_err());
        let new = FileGatewaySigner::open(&path).unwrap();
        assert_eq!(new.signing_key_id(), prepared[1].signing_key_id);
        assert!(new.sign(b"retired signing refused", &s.id).await.is_err());
        assert!(new.sign(b"new signing", new.signing_key_id()).await.is_ok());
        assert_eq!(new.successor_public_roster(&owner).unwrap(), active);
        assert!(std::fs::read(&path).unwrap() == before);
        let activation = path.with_extension("activation");
        let mut bad: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&activation).unwrap()).unwrap();
        bad["at"] = serde_json::json!(at + 1);
        bad["end"] = serde_json::json!(at + WINDOW + 1);
        std::fs::write(&activation, serde_json::to_vec(&bad).unwrap()).unwrap();
        assert!(
            FileGatewaySigner::open(&path).is_err(),
            "joint activation/deadline tamper must not survive restart"
        );
    }
    #[tokio::test]
    async fn repeated_activation_preserves_legacy_chain_and_never_extends_previous_deadlines() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let root_path = d.path().join("gateway-signing.key");
        let owner = Principal {
            tenant_id: "default".into(),
            issuer: "https://owned.invalid".into(),
            subject: "owner".into(),
        };
        let mut deadlines = std::collections::HashMap::new();
        let mut records = std::collections::HashMap::new();
        let mut previous_id = String::new();
        for round in 0..3 {
            let s = FileGatewaySigner::open(&root_path).unwrap();
            let current = s.signing_key_id().to_owned();
            let prepared = s.prepare_successor(&owner).unwrap();
            let next = prepared.iter().find(|k| k.status == "overlapping").unwrap();
            let at = next.not_before + 1;
            let active = s
                .activate_successor(&owner, &next.signing_key_id, at)
                .unwrap();
            assert_eq!(active[0].signing_key_id, next.signing_key_id);
            assert!(s.sign(b"old process", &current).await.is_err());
            for k in active.iter().skip(1) {
                if let Some(old) = deadlines.get(&k.signing_key_id) {
                    assert_eq!(Some(*old), k.not_after)
                } else {
                    assert_eq!(k.not_after, Some(at + WINDOW));
                    deadlines.insert(k.signing_key_id.clone(), at + WINDOW);
                }
            }
            if round == 0 {
                let mut r = read(&s, &current).unwrap().unwrap();
                r.v = 1;
                r.successor_public = None;
                r.signature = hex::encode(s.key.sign(&signable(&r).unwrap()).to_bytes());
                let mut legacy = serde_json::to_value(&r).unwrap();
                legacy.as_object_mut().unwrap().remove("successor_public");
                std::fs::write(path(&s, &current), serde_json::to_vec(&legacy).unwrap()).unwrap();
            }
            for (p, b) in &records {
                assert!(std::fs::read(p).unwrap() == *b);
            }
            records.insert(
                path(&s, &current),
                std::fs::read(path(&s, &current)).unwrap(),
            );
            previous_id = current;
            let loaded = FileGatewaySigner::open(&root_path).unwrap();
            assert_eq!(loaded.signing_key_id(), next.signing_key_id);
            assert!(loaded
                .sign(b"current", loaded.signing_key_id())
                .await
                .is_ok());
        }
        let s = FileGatewaySigner::open(&root_path).unwrap();
        assert!(s
            .activate_successor(&owner, &previous_id, i64::MAX - 1)
            .is_err());
        assert!(s.sign(b"retired", &previous_id).await.is_err());
        let p = preparation::path(&s, &previous_id);
        let mut bad: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        bad["secret"][0] = serde_json::json!((bad["secret"][0].as_u64().unwrap() + 1) % 256);
        std::fs::write(p, serde_json::to_vec(&bad).unwrap()).unwrap();
        assert!(FileGatewaySigner::open(&root_path).is_err());
    }
}
