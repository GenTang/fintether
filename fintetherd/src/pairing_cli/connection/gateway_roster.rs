//! One authenticated current-anchor roster. Never an unauthenticated discovery cache.
//! Caller holds the existing exclusive data-directory lock; refresh follows fresh
//! pinned signature/Principal/device/nonce/counter Welcome checks. No new anchors.
use super::*;
use fintether_protocol::hello::GatewayKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
mod rotation;
const NAME: &str = "trusted-gateway-roster.json";
const LIMIT: u64 = 32768;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    v: u8,
    context: String,
    welcome: serde_json::Value,
    anchor_welcome: Option<serde_json::Value>,
    history: Option<Vec<serde_json::Value>>,
}
struct Cached {
    frame: OwnerFrame,
    key: GatewayKey,
    inode: (u64, u64),
    history: Vec<serde_json::Value>,
}
fn context(p: &PairingPins) -> Result<String> {
    Ok(hex::encode(Sha256::digest(serde_json::to_vec(&(
        "gateway-roster-v1",
        p.gateway_origin(),
        p.owner(),
        p.device_id(),
        p.device_public_key(),
        p.gateway_public_key(),
        p.device_token(),
        p.enrolled_at_ms(),
    ))?)))
}
fn private_dir(dir: &Path) -> Result<()> {
    let m = std::fs::symlink_metadata(dir)?;
    anyhow::ensure!(
        m.is_dir() && m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o077 == 0,
        "private roster directory required"
    );
    Ok(())
}
fn identity(m: &std::fs::Metadata) -> Result<(u64, u64)> {
    anyhow::ensure!(
        m.is_file()
            && m.nlink() == 1
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o777 == 0o600
            && m.len() <= LIMIT,
        "private bounded regular roster required"
    );
    Ok((m.dev(), m.ino()))
}
fn key_from(frame: &OwnerFrame, pins: &PairingPins) -> Result<GatewayKey> {
    let w = match &frame.envelope.payload {
        EnvelopePayload::Welcome(w) => w,
        _ => bail!("Welcome roster required"),
    };
    anyhow::ensure!(
        w.v == 1
            && w.device_id == pins.device_id()
            && w.session_nonce == frame.envelope.call_id
            && w.enrolled_user_id.is_none()
            && !w.gateway_keys.is_empty(),
        "bound Welcome roster required"
    );
    let mut ids = std::collections::HashSet::new();
    let mut publics = std::collections::HashSet::new();
    for (i, k) in w.gateway_keys.iter().enumerate() {
        let raw: [u8; 32] = hex::decode(&k.public_key)?
            .try_into()
            .map_err(|_| anyhow!("public key"))?;
        let public = VerifyingKey::from_bytes(&raw)?;
        anyhow::ensure!(
            !public.is_weak()
                && hex::encode(raw) == k.public_key
                && !k.signing_key_id.is_empty()
                && k.signing_key_id.len() <= 128
                && ids.insert(&k.signing_key_id)
                && publics.insert(&k.public_key)
                && k.tenant_id == pins.owner().tenant_id
                && k.algorithm == "ed25519"
                && k.not_before > 0
                && k.not_before <= frame.envelope.ts_unix_ms
                && k.not_after.map_or(true, |end| end > k.not_before),
            "invalid gateway key identity or time"
        );
        if i == 0 {
            anyhow::ensure!(
                Some(k.signing_key_id.as_str()) == frame.signing_key_id.as_deref()
                    && w.gateway_public_key == k.public_key
                    && matches!(
                        k.status.as_str(),
                        "active" | "overlapping" | "retired" | "revoked"
                    ),
                "unbound current signer"
            )
        } else {
            anyhow::ensure!(
                (k.status == "overlapping" && k.not_after.is_none())
                    || (k.status == "retired" && k.not_after.is_some()),
                "invalid secondary key state"
            )
        }
    }
    Ok(w.gateway_keys[0].clone())
}

fn verify(frame: &OwnerFrame, pins: &PairingPins, at: i64) -> Result<()> {
    let raw: [u8; 32] = hex::decode(pins.gateway_public_key())?
        .try_into()
        .map_err(|_| anyhow!("gateway pin"))?;
    let public = ed25519_dalek::VerifyingKey::from_bytes(&raw)?;
    frame.verify(
        &public,
        Role::Gateway,
        pins.gateway_origin(),
        pins.owner(),
        pins.device_id(),
        2,
        at,
    )?;
    Ok(())
}
fn load(dir: &Path, pins: &PairingPins) -> Result<Option<Cached>> {
    private_dir(dir)?;
    let f = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(dir.join(NAME))
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let inode = identity(&f.metadata()?)?;
    let mut bytes = vec![];
    f.take(LIMIT + 1).read_to_end(&mut bytes)?;
    anyhow::ensure!(bytes.len() as u64 <= LIMIT, "roster bound");
    let snapshot: Snapshot = serde_json::from_slice(&bytes)?;
    anyhow::ensure!(
        snapshot.v == 1 && snapshot.context == context(pins)?,
        "roster full pairing context mismatch"
    );
    let (frame, key) = rotation::authenticate(&snapshot, pins)?;
    Ok(Some(Cached {
        frame,
        key,
        inode,
        history: rotation::history(&snapshot)?,
    }))
}
fn live(k: &GatewayKey, at: i64, frame_at: i64) -> Result<()> {
    anyhow::ensure!(
        k.status == "active"
            && at >= k.not_before
            && frame_at >= k.not_before
            && match k.not_after {
                None => true,
                Some(end) => at < end && frame_at < end,
            },
        "gateway_key_stale: owner recovery required"
    );
    Ok(())
}
pub(super) fn check_cached(
    dir: &Path,
    pins: &PairingPins,
    frame: Option<&OwnerFrame>,
) -> Result<()> {
    if let Some(c) = load(dir, pins)? {
        let at = frame.map(|f| f.envelope.ts_unix_ms).unwrap_or_else(now_ms);
        live(&c.key, now_ms(), at)?;
        if let Some(f) = frame {
            rotation::key(&c, f.signing_key_id.as_deref(), f.envelope.ts_unix_ms)?;
            anyhow::ensure!(
                f.envelope.ts_unix_ms >= c.frame.envelope.ts_unix_ms,
                "gateway time rollback"
            );
            if f.signing_key_id.as_deref() != Some(c.key.signing_key_id.as_str())
                && matches!(&c.frame.envelope.payload,EnvelopePayload::Welcome(w) if w.gateway_keys.iter().any(|k|Some(k.signing_key_id.as_str())==f.signing_key_id.as_deref()&&k.status=="overlapping"))
            {
                match &f.envelope.payload {
                    EnvelopePayload::AuthChallenge(_) => (),
                    EnvelopePayload::Welcome(_) => rotation::activation(&c, f, pins)?,
                    _ => bail!("prepared key cannot authorize work before activation"),
                }
            }
        }
    }
    Ok(())
}
fn path_matches(dir: &Path, expected: Option<(u64, u64)>) -> Result<()> {
    match std::fs::symlink_metadata(dir.join(NAME)) {
        Ok(m) => anyhow::ensure!(
            Some(identity(&m)?) == expected,
            "roster file identity changed"
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            anyhow::ensure!(expected.is_none(), "roster disappeared")
        }
        Err(e) => return Err(e.into()),
    }
    Ok(())
}
fn sync_dir(dir: &Path) -> Result<()> {
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(dir)?
        .sync_all()?;
    Ok(())
}
fn save(dir: &Path, pins: &PairingPins, frame: &OwnerFrame, old: Option<&Cached>) -> Result<()> {
    private_dir(dir)?;
    let bytes = serde_json::to_vec(&Snapshot {
        v: 1,
        context: context(pins)?,
        welcome: serde_json::to_value(frame)?,
        anchor_welcome: None,
        history: Some(rotation::proof(old, frame, pins)?),
    })?;
    anyhow::ensure!(bytes.len() as u64 <= LIMIT, "roster bound");
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let cleanup = Cleanup(dir.join(format!(
        ".gateway-roster-{:032x}.tmp",
        rand::random::<u128>()
    )));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&cleanup.0)?;
    f.write_all(&bytes)?;
    f.sync_all()?;
    path_matches(dir, old.map(|c| c.inode))?;
    std::fs::rename(&cleanup.0, dir.join(NAME))?;
    sync_dir(dir)
}
pub(super) fn refresh(dir: &Path, pins: &PairingPins, frame: &OwnerFrame) -> Result<()> {
    // No silent adoption of locally replaced owner/token/anchor while connected.
    let current = PairingPins::load(dir.join("pairing.json"), pins.device_public_key())?;
    anyhow::ensure!(
        context(&current)? == context(pins)?,
        "current pairing authority changed"
    );
    let old = load(dir, pins)?;
    let key = key_from(frame, pins)?;
    if let Some(c) = &old {
        rotation::activation(c, frame, pins)?;
    } else {
        verify(frame, pins, now_ms())?;
        anyhow::ensure!(
            key.public_key == pins.gateway_public_key(),
            "unknown initial anchor"
        );
    }
    save(dir, pins, frame, old.as_ref())?;
    live(&key, now_ms(), frame.envelope.ts_unix_ms)
}

pub(super) fn verification_key(
    dir: &Path,
    pins: &PairingPins,
    id: Option<&str>,
    issued: i64,
) -> Result<VerifyingKey> {
    if let Some(c) = load(dir, pins)? {
        rotation::key(&c, id, issued)
    } else {
        let raw: [u8; 32] = hex::decode(pins.gateway_public_key())?
            .try_into()
            .map_err(|_| anyhow!("pin"))?;
        Ok(VerifyingKey::from_bytes(&raw)?)
    }
}
pub(in crate::pairing_cli) fn current_public(dir: &Path, pins: &PairingPins) -> Result<String> {
    if let Some(c) = load(dir, pins)? {
        live(&c.key, now_ms(), now_ms())?;
        Ok(c.key.public_key)
    } else {
        Ok(pins.gateway_public_key().into())
    }
}
pub(super) fn clear(dir: &Path, pins: &PairingPins) -> Result<()> {
    if let Some(c) = load(dir, pins)? {
        path_matches(dir, Some(c.inode))?;
        std::fs::remove_file(dir.join(NAME))?;
        sync_dir(dir)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use std::os::unix::fs::PermissionsExt;
    fn fixture() -> (tempfile::TempDir, PairingPins, SigningKey) {
        let d = tempfile::tempdir().unwrap();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let device = SigningKey::from_bytes(&[71; 32]);
        let key = SigningKey::from_bytes(&[72; 32]);
        let p = PairingPins::new(
            "https://roster.example".into(),
            fintether_protocol::device_id_from_public(&device.verifying_key()),
            hex::encode(device.verifying_key().as_bytes()),
            fintether_protocol::Principal {
                tenant_id: "default".into(),
                issuer: "https://roster.example/identity/local".into(),
                subject: "owner".into(),
            },
            hex::encode(key.verifying_key().as_bytes()),
            "owned-fixture-only-handle".into(),
            1,
        )
        .unwrap();
        p.publish_new(d.path().join("pairing.json")).unwrap();
        (d, p, key)
    }
    fn frame(p: &PairingPins, key: &SigningKey, at: i64, entry: GatewayKey) -> OwnerFrame {
        let mut f = OwnerFrame {
            role: Role::Gateway,
            gateway_origin: p.gateway_origin().into(),
            owner: p.owner().clone(),
            tenant_id: p.owner().tenant_id.clone(),
            signing_key_id: Some(entry.signing_key_id.clone()),
            daemon: metadata(),
            envelope: fintether_protocol::Envelope {
                v: 1,
                device_id: p.device_id().into(),
                seq: 2,
                ts_unix_ms: at,
                call_id: format!("owned-nonce-{at}"),
                sig: None,
                payload: EnvelopePayload::Welcome(fintether_protocol::hello::DeviceWelcome {
                    gateway_keys: vec![entry],
                    v: 1,
                    device_id: p.device_id().into(),
                    gateway_public_key: p.gateway_public_key().into(),
                    heartbeat_interval_secs: 15,
                    server_time_unix_ms: at,
                    session_nonce: format!("owned-nonce-{at}"),
                    enrolled_user_id: None,
                }),
            },
            signature: String::new(),
        };
        f.sign(key).unwrap();
        f
    }
    fn entry(p: &PairingPins, now: i64) -> GatewayKey {
        GatewayKey {
            signing_key_id: "fixture-current-key".into(),
            public_key: p.gateway_public_key().into(),
            tenant_id: p.owner().tenant_id.clone(),
            algorithm: "ed25519".into(),
            not_before: now - 10000,
            not_after: None,
            status: "active".into(),
        }
    }
    #[test]
    fn authenticated_roster_is_private_bound_monotonic_and_revocation_cannot_resurrect() {
        let (d, p, k) = fixture();
        let now = now_ms();
        let e = entry(&p, now);
        refresh(d.path(), &p, &frame(&p, &k, now - 100, e.clone())).unwrap();
        assert!(check_cached(d.path(), &p, None).is_ok());
        let mut narrow = e.clone();
        narrow.not_after = Some(now + 100000);
        refresh(d.path(), &p, &frame(&p, &k, now - 50, narrow.clone())).unwrap();
        let before = std::fs::read(d.path().join(NAME)).unwrap();
        assert!(refresh(d.path(), &p, &frame(&p, &k, now - 25, e)).is_err());
        assert!(refresh(d.path(), &p, &frame(&p, &k, now - 75, narrow.clone())).is_err());
        assert!(std::fs::read(d.path().join(NAME)).unwrap() == before);
        let mut revoked = narrow.clone();
        revoked.status = "revoked".into();
        assert!(refresh(d.path(), &p, &frame(&p, &k, now - 10, revoked)).is_err());
        assert!(check_cached(d.path(), &p, None).is_err());
        assert!(refresh(d.path(), &p, &frame(&p, &k, now, narrow)).is_err());
    }
    #[test]
    fn expired_key_is_durable_refusal_not_an_expiry_extension_or_repair() {
        let (d, p, k) = fixture();
        let now = now_ms();
        let mut e = entry(&p, now);
        e.not_after = Some(now - 1);
        assert!(refresh(d.path(), &p, &frame(&p, &k, now, e.clone())).is_err());
        assert!(check_cached(d.path(), &p, None).is_err());
        e.not_after = None;
        assert!(refresh(d.path(), &p, &frame(&p, &k, now, e)).is_err());
    }
    #[test]
    fn tamper_context_and_unsafe_storage_never_auto_repair_trust() {
        let (d, p, k) = fixture();
        let now = now_ms();
        let e = entry(&p, now);
        refresh(d.path(), &p, &frame(&p, &k, now, e.clone())).unwrap();
        let path = d.path().join(NAME);
        let good = std::fs::read(&path).unwrap();
        let mut bad: serde_json::Value = serde_json::from_slice(&good).unwrap();
        bad["welcome"]["signature"] = serde_json::json!("00".repeat(64));
        std::fs::write(&path, serde_json::to_vec(&bad).unwrap()).unwrap();
        assert!(check_cached(d.path(), &p, None).is_err());
        assert!(refresh(d.path(), &p, &frame(&p, &k, now, e.clone())).is_err());
        std::fs::write(&path, &good).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(check_cached(d.path(), &p, None).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let target = d.path().join("victim");
        std::fs::write(&target, b"owned-sentinel").unwrap();
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert!(refresh(d.path(), &p, &frame(&p, &k, now, e)).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"owned-sentinel");
    }
    #[test]
    fn prepared_successor_is_durable_immutable_metadata_not_activation() {
        let (d, p, k) = fixture();
        let now = now_ms();
        let old = entry(&p, now);
        let next_key = SigningKey::from_bytes(&[73; 32]);
        let mut next = old.clone();
        next.signing_key_id = "prepared-successor".into();
        next.public_key = hex::encode(next_key.verifying_key().as_bytes());
        next.status = "overlapping".into();
        let mut prepared = frame(&p, &k, now, old.clone());
        if let EnvelopePayload::Welcome(w) = &mut prepared.envelope.payload {
            w.gateway_keys.push(next.clone());
        }
        prepared.sign(&k).unwrap();
        refresh(d.path(), &p, &prepared).unwrap();
        check_cached(d.path(), &p, None).unwrap();
        let durable = std::fs::read(d.path().join(NAME)).unwrap();
        assert_eq!(
            serde_json::to_value(load(d.path(), &p).unwrap().unwrap().frame).unwrap(),
            serde_json::to_value(&prepared).unwrap()
        );
        let mut stale: OwnerFrame =
            serde_json::from_value(serde_json::to_value(&prepared).unwrap()).unwrap();
        stale.envelope.ts_unix_ms -= 1;
        stale.sign(&k).unwrap();
        assert!(refresh(d.path(), &p, &stale).is_err());
        assert!(refresh(d.path(), &p, &frame(&p, &k, now, old)).is_err());
        let mut activated: OwnerFrame =
            serde_json::from_value(serde_json::to_value(&prepared).unwrap()).unwrap();
        activated.signing_key_id = Some(next.signing_key_id);
        activated.sign(&next_key).unwrap();
        assert!(verify(&activated, &p, now).is_err());
        assert!(check_cached(d.path(), &p, Some(&activated)).is_err());
        for variant in ["key", "owner", "active", "future"] {
            let mut bad: OwnerFrame =
                serde_json::from_value(serde_json::to_value(&prepared).unwrap()).unwrap();
            if let EnvelopePayload::Welcome(w) = &mut bad.envelope.payload {
                let n = &mut w.gateway_keys[1];
                match variant {
                    "key" => n.public_key = "ab".repeat(32),
                    "owner" => n.tenant_id.push_str("-other"),
                    "active" => n.status = "active".into(),
                    _ => n.not_before = now + 1,
                }
            }
            bad.sign(&k).unwrap();
            assert!(refresh(d.path(), &p, &bad).is_err());
        }
        assert_eq!(std::fs::read(d.path().join(NAME)).unwrap(), durable);
    }
    #[test]
    fn learned_successor_activation_is_durable_and_old_deadline_is_finite() {
        let (d, p, k) = fixture();
        let now = now_ms();
        let old = entry(&p, now);
        let n = SigningKey::from_bytes(&[73; 32]);
        let mut next = old.clone();
        next.signing_key_id = "prepared-successor".into();
        next.public_key = hex::encode(n.verifying_key().as_bytes());
        next.status = "overlapping".into();
        let mut prep = frame(&p, &k, now - 20, old.clone());
        if let EnvelopePayload::Welcome(w) = &mut prep.envelope.payload {
            w.gateway_keys.push(next.clone());
        }
        prep.sign(&k).unwrap();
        refresh(d.path(), &p, &prep).unwrap();
        next.status = "active".into();
        next.not_before = now - 10;
        let mut retired = old;
        retired.status = "retired".into();
        retired.not_after = Some(next.not_before + 604_800_000);
        let mut active = frame(&p, &n, now, next);
        if let EnvelopePayload::Welcome(w) = &mut active.envelope.payload {
            w.gateway_public_key = hex::encode(n.verifying_key().as_bytes());
            w.gateway_keys.push(retired);
        }
        active.sign(&n).unwrap();
        refresh(d.path(), &p, &active).expect(
            "previously durably learned successor activates through authenticated metadata",
        );
        check_cached(d.path(), &p, None).unwrap();
        let saved = std::fs::read(d.path().join(NAME)).unwrap();
        let deadline = match &active.envelope.payload {
            EnvelopePayload::Welcome(w) => w.gateway_keys[1].not_after.unwrap(),
            _ => unreachable!(),
        };
        if let EnvelopePayload::Welcome(w) = &active.envelope.payload {
            assert!(rotation::bounded(&w.gateway_keys[1], deadline - 1, deadline - 1).is_ok());
            assert!(rotation::bounded(&w.gateway_keys[1], deadline, deadline - 1).is_err());
            assert!(rotation::bounded(&w.gateway_keys[1], deadline - 1, deadline).is_err());
        }
        for mode in [
            "extend",
            "backdate",
            "crossowner",
            "unknown",
            "tamper",
            "stale",
        ] {
            let mut bad: OwnerFrame =
                serde_json::from_value(serde_json::to_value(&active).unwrap()).unwrap();
            if let EnvelopePayload::Welcome(w) = &mut bad.envelope.payload {
                match mode {
                    "extend" => w.gateway_keys[1].not_after = Some(deadline + 1),
                    "backdate" => w.gateway_keys[0].not_before -= 1,
                    "crossowner" => w.gateway_keys[0].tenant_id.push('x'),
                    "unknown" => w.gateway_keys[0].signing_key_id.push('x'),
                    _ => (),
                }
            }
            if mode == "stale" {
                bad.envelope.ts_unix_ms -= 1;
            }
            bad.sign(&n).unwrap();
            if mode == "tamper" {
                bad.signature = "00".repeat(64);
            }
            assert!(refresh(d.path(), &p, &bad).is_err(), "{mode}");
            assert!(std::fs::read(d.path().join(NAME)).unwrap() == saved);
        }
    }
    #[test]
    fn repeated_successors_keep_authenticated_history_and_all_retirement_deadlines() {
        let (d, p, root) = fixture();
        let now = now_ms();
        let mut signer = root;
        let mut entries = vec![entry(&p, now)];
        let first = entries[0].clone();
        for round in 0..3 {
            let secret = SigningKey::from_bytes(&[73 + round as u8; 32]);
            let mut successor = first.clone();
            successor.signing_key_id = format!("successor-{round}");
            successor.public_key = hex::encode(secret.verifying_key().as_bytes());
            successor.status = "overlapping".into();
            successor.not_before = now - 850 + round * 100;
            entries.push(successor.clone());
            let at = now - 800 + round * 100;
            let mut preparation = frame(&p, &signer, at, entries[0].clone());
            if let EnvelopePayload::Welcome(w) = &mut preparation.envelope.payload {
                w.gateway_public_key = entries[0].public_key.clone();
                w.gateway_keys = entries.clone();
            }
            preparation.sign(&signer).unwrap();
            refresh(d.path(), &p, &preparation)
                .expect("all cycles learn successor under current authenticated authority");
            let mut old = entries.remove(0);
            old.status = "retired".into();
            old.not_after = Some(at + 1 + 604_800_000);
            entries.pop();
            successor.status = "active".into();
            successor.not_before = at + 1;
            entries.insert(0, old);
            entries.insert(0, successor);
            let mut activated = frame(&p, &secret, at + 2, entries[0].clone());
            if let EnvelopePayload::Welcome(w) = &mut activated.envelope.payload {
                w.gateway_public_key = entries[0].public_key.clone();
                w.gateway_keys = entries.clone();
            }
            activated.sign(&secret).unwrap();
            refresh(d.path(), &p, &activated)
                .expect("successive activation keeps original authenticated history");
            check_cached(d.path(), &p, None).unwrap();
            signer = secret;
            if round == 0 {
                let cache = d.path().join(NAME);
                let mut legacy: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(&cache).unwrap()).unwrap();
                legacy["anchor_welcome"] = legacy["history"][0].clone();
                legacy.as_object_mut().unwrap().remove("history");
                std::fs::write(&cache, serde_json::to_vec(&legacy).unwrap()).unwrap();
                check_cached(d.path(), &p, None).unwrap();
            }
        }
        let cached = load(d.path(), &p).unwrap().unwrap();
        let original = std::fs::read(d.path().join(NAME)).unwrap();
        for mode in ["signature", "missing", "crossowner", "reorder"] {
            let mut value: serde_json::Value = serde_json::from_slice(&original).unwrap();
            match mode {
                "signature" => {
                    value["history"][0]["signature"] = serde_json::json!("00".repeat(64))
                }
                "missing" => {
                    value["history"].as_array_mut().unwrap().remove(0);
                }
                "crossowner" => {
                    value["history"][0]["owner"]["subject"] = serde_json::json!("other")
                }
                _ => value["history"].as_array_mut().unwrap().swap(0, 1),
            }
            let snapshot: Snapshot = serde_json::from_value(value).unwrap();
            assert!(rotation::authenticate(&snapshot, &p).is_err(), "{mode}");
        }
        // Deterministic future metadata proof, not elapsed wall-clock testing.
        let future = entries.iter().filter_map(|k| k.not_after).max().unwrap() + 1;
        let mut cleaned = frame(&p, &signer, future, entries[0].clone());
        if let EnvelopePayload::Welcome(w) = &mut cleaned.envelope.payload {
            w.gateway_public_key = entries[0].public_key.clone();
        }
        cleaned.sign(&signer).unwrap();
        let mut history = cached.history;
        history.push(serde_json::to_value(&cached.frame).unwrap());
        let mut snapshot = Snapshot {
            v: 1,
            context: context(&p).unwrap(),
            welcome: serde_json::to_value(&cleaned).unwrap(),
            anchor_welcome: None,
            history: Some(history),
        };
        rotation::authenticate(&snapshot, &p).expect(
            "expired older metadata can leave live roster without changing historical proof",
        );
        let mut resurrected = frame(&p, &signer, future + 2, entries[0].clone());
        if let EnvelopePayload::Welcome(w) = &mut resurrected.envelope.payload {
            w.gateway_public_key = entries[0].public_key.clone();
            let mut prior = first;
            prior.status = "overlapping".into();
            prior.not_before = future + 1;
            w.gateway_keys.push(prior);
        }
        resurrected.sign(&signer).unwrap();
        snapshot
            .history
            .as_mut()
            .unwrap()
            .push(serde_json::to_value(&cleaned).unwrap());
        snapshot.welcome = serde_json::to_value(&resurrected).unwrap();
        assert!(
            rotation::authenticate(&snapshot, &p).is_err(),
            "expired historical key must never reenter as fresh successor"
        );
        assert!(std::fs::read(d.path().join(NAME)).unwrap() == original);
    }
}
