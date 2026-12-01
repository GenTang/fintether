//! Authenticated Welcome history, rooted in original immutable pairing pins.
use super::*;
use std::collections::HashSet;
fn roster(f: &OwnerFrame) -> Result<&Vec<GatewayKey>> {
    match &f.envelope.payload {
        EnvelopePayload::Welcome(w) => Ok(&w.gateway_keys),
        _ => bail!("Welcome required"),
    }
}
fn same(a: &GatewayKey, b: &GatewayKey) -> bool {
    a.signing_key_id == b.signing_key_id
        && a.public_key == b.public_key
        && a.tenant_id == b.tenant_id
        && a.algorithm == b.algorithm
}
fn verify_public(f: &OwnerFrame, p: &PairingPins, public: &str, at: i64) -> Result<()> {
    let raw: [u8; 32] = hex::decode(public)?
        .try_into()
        .map_err(|_| anyhow!("public key"))?;
    let key = VerifyingKey::from_bytes(&raw)?;
    f.verify(
        &key,
        Role::Gateway,
        p.gateway_origin(),
        p.owner(),
        p.device_id(),
        2,
        at,
    )?;
    Ok(())
}
pub(super) fn history(snapshot: &Snapshot) -> Result<Vec<serde_json::Value>> {
    anyhow::ensure!(
        snapshot.history.is_none() || snapshot.anchor_welcome.is_none(),
        "ambiguous trust histories"
    );
    Ok(snapshot
        .history
        .clone()
        .unwrap_or_else(|| snapshot.anchor_welcome.clone().into_iter().collect()))
}
fn step(
    previous: &OwnerFrame,
    current: &OwnerFrame,
    p: &PairingPins,
    seen: &mut HashSet<String>,
) -> Result<GatewayKey> {
    let old = key_from(previous, p)?;
    let key = key_from(current, p)?;
    let before = roster(previous)?;
    let after = roster(current)?;
    anyhow::ensure!(
        current.envelope.ts_unix_ms >= previous.envelope.ts_unix_ms,
        "roster history rollback"
    );
    let changed = key.signing_key_id != old.signing_key_id;
    if changed {
        anyhow::ensure!(
            old.status == "active" && key.status == "active" && key.not_after.is_none(),
            "retired or revoked authority cannot activate"
        );
        let learned = before
            .iter()
            .find(|k| k.signing_key_id == key.signing_key_id && k.status == "overlapping")
            .ok_or_else(|| anyhow!("unknown or retired successor"))?;
        anyhow::ensure!(
            same(learned, &key)
                && key.not_before >= learned.not_before
                && key.not_before >= previous.envelope.ts_unix_ms,
            "activation backdated or rebound"
        );
        verify_public(current, p, &learned.public_key, current.envelope.ts_unix_ms)?;
    } else {
        anyhow::ensure!(
            same(&old, &key)
                && key.not_before == old.not_before
                && (key.status == old.status
                    || (old.status == "active" && key.status == "revoked"))
                && old
                    .not_after
                    .map_or(true, |end| key.not_after.is_some_and(|next| next <= end)),
            "current authority resurrected or widened"
        );
        verify_public(current, p, &old.public_key, current.envelope.ts_unix_ms)?;
    }
    for prior in before {
        if changed && prior.signing_key_id == key.signing_key_id {
            continue;
        }
        let next = after
            .iter()
            .find(|k| k.signing_key_id == prior.signing_key_id);
        if changed && prior.signing_key_id == old.signing_key_id {
            let retired = next.ok_or_else(|| anyhow!("previous current key dropped"))?;
            anyhow::ensure!(
                same(prior, retired)
                    && retired.status == "retired"
                    && retired.not_before == prior.not_before
                    && key.not_before.checked_add(604_800_000) == retired.not_after
                    && prior
                        .not_after
                        .map_or(true, |end| retired.not_after.is_some_and(|new| new <= end)),
                "retirement deadline changed"
            );
        } else if prior.signing_key_id != old.signing_key_id {
            anyhow::ensure!(
                next == Some(prior)
                    || (next.is_none()
                        && prior.status == "retired"
                        && prior
                            .not_after
                            .is_some_and(|end| current.envelope.ts_unix_ms >= end)),
                "learned key dropped or changed before retirement expiry"
            );
        }
    }
    for added in after.iter().filter(|k| {
        !before
            .iter()
            .any(|old| old.signing_key_id == k.signing_key_id)
    }) {
        anyhow::ensure!(
            !changed
                && added.status == "overlapping"
                && added.not_after.is_none()
                && added.not_before >= old.not_before
                && !seen.contains(&added.signing_key_id)
                && !seen.contains(&added.public_key),
            "unknown activation or historical key resurrection"
        );
        seen.insert(added.signing_key_id.clone());
        seen.insert(added.public_key.clone());
    }
    anyhow::ensure!(
        after.iter().filter(|k| k.status == "overlapping").count() <= 1,
        "one pending manual successor required"
    );
    Ok(key)
}
fn authenticate_values(
    history: &[serde_json::Value],
    current: &serde_json::Value,
    p: &PairingPins,
) -> Result<(OwnerFrame, GatewayKey, HashSet<String>)> {
    let mut previous: Option<OwnerFrame> = None;
    let mut seen = HashSet::new();
    let mut key = None;
    for value in history.iter().chain(std::iter::once(current)) {
        let f: OwnerFrame = serde_json::from_value(value.clone())?;
        let k = if let Some(prior) = &previous {
            step(prior, &f, p, &mut seen)?
        } else {
            verify(&f, p, f.envelope.ts_unix_ms)?;
            let k = key_from(&f, p)?;
            anyhow::ensure!(
                k.public_key == p.gateway_public_key(),
                "original trust proof required"
            );
            for k in roster(&f)? {
                seen.insert(k.signing_key_id.clone());
                seen.insert(k.public_key.clone());
            }
            k
        };
        key = Some(k);
        previous = Some(f);
    }
    Ok((
        previous.ok_or_else(|| anyhow!("missing proof"))?,
        key.ok_or_else(|| anyhow!("missing key"))?,
        seen,
    ))
}
pub(super) fn authenticate(
    snapshot: &Snapshot,
    p: &PairingPins,
) -> Result<(OwnerFrame, GatewayKey)> {
    let (f, k, _) = authenticate_values(&history(snapshot)?, &snapshot.welcome, p)?;
    Ok((f, k))
}
pub(super) fn activation(old: &Cached, f: &OwnerFrame, p: &PairingPins) -> Result<()> {
    let (_, _, mut seen) =
        authenticate_values(&old.history, &serde_json::to_value(&old.frame)?, p)?;
    let key = step(&old.frame, f, p, &mut seen)?;
    verify_public(f, p, &key.public_key, now_ms())
}
pub(super) fn proof(
    old: Option<&Cached>,
    f: &OwnerFrame,
    _p: &PairingPins,
) -> Result<Vec<serde_json::Value>> {
    let mut history = old.map(|c| c.history.clone()).unwrap_or_default();
    if let Some(c) = old {
        if roster(&c.frame)? != roster(f)? {
            history.push(serde_json::to_value(&c.frame)?);
        }
    }
    Ok(history)
}
pub(super) fn bounded(key: &GatewayKey, now: i64, issued: i64) -> Result<()> {
    anyhow::ensure!(
        key.status != "revoked"
            && now >= key.not_before
            && issued >= key.not_before
            && key.not_after.map_or(true, |end| now < end && issued < end),
        "gateway_key_stale: key expired/revoked or backdated"
    );
    Ok(())
}
pub(super) fn key(c: &Cached, id: Option<&str>, issued: i64) -> Result<VerifyingKey> {
    let keys = roster(&c.frame)?;
    let k = keys
        .iter()
        .find(|k| Some(k.signing_key_id.as_str()) == id)
        .ok_or_else(|| anyhow!("unknown gateway key"))?;
    bounded(k, now_ms(), issued)?;
    let raw: [u8; 32] = hex::decode(&k.public_key)?
        .try_into()
        .map_err(|_| anyhow!("public key"))?;
    Ok(VerifyingKey::from_bytes(&raw)?)
}
