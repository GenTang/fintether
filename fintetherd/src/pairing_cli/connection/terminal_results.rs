//! Bounded private terminal DATA outbox, never an execution/replay authority.
use super::*;
use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
const LIMIT: u64 = 2 * 1024 * 1024;
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    context: String,
    authorization: String,
    expires_at: i64,
    result: fintether_protocol::owner_read::ReadResult,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    v: u8,
    entries: BTreeMap<String, Entry>,
    checksum: String,
}
fn checksum(entries: &BTreeMap<String, Entry>) -> Result<String> {
    Ok(hex::encode(sha2::Sha256::digest(serde_json::to_vec(&(
        1u8, entries,
    ))?)))
}
fn load(dir: &Path) -> Result<BTreeMap<String, Entry>> {
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(dir.join("results.json"))
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(_) => bail!("private terminal data unavailable"),
    };
    let m = file.metadata()?;
    anyhow::ensure!(
        m.is_file()
            && m.nlink() == 1
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o777 == 0o600
            && m.len() <= LIMIT,
        "private bounded terminal data required"
    );
    let mut bytes = vec![];
    file.take(LIMIT + 1).read_to_end(&mut bytes)?;
    anyhow::ensure!(bytes.len() as u64 <= LIMIT, "terminal data bound");
    let snapshot: Snapshot = serde_json::from_slice(&bytes)?;
    anyhow::ensure!(
        snapshot.v == 1
            && snapshot.entries.len() <= 256
            && snapshot.checksum == checksum(&snapshot.entries)?,
        "terminal data integrity"
    );
    for (id, e) in &snapshot.entries {
        anyhow::ensure!(
            id == &e.result.call_id
                && e.result.approval.is_none()
                && serde_json::to_vec(&e.result)?.len() <= 8192
                && e.context.len() == 64
                && e.authorization.len() == 64,
            "terminal data shape"
        );
    }
    Ok(snapshot.entries)
}
fn save(dir: &Path, entries: BTreeMap<String, Entry>) -> Result<()> {
    let checksum = checksum(&entries)?;
    let bytes = serde_json::to_vec(&Snapshot {
        v: 1,
        entries,
        checksum,
    })?;
    anyhow::ensure!(bytes.len() as u64 <= LIMIT, "terminal data capacity");
    let path = dir.join(format!(".terminal-{:032x}.tmp", rand::random::<u128>()));
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let cleanup = Cleanup(path);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&cleanup.0)?;
    f.write_all(&bytes)?;
    f.sync_all()?;
    std::fs::rename(&cleanup.0, dir.join("results.json"))?;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(dir)?
        .sync_all()?;
    Ok(())
}
fn access<T>(
    parent: &Path,
    f: impl FnOnce(&mut BTreeMap<String, Entry>) -> Result<T>,
) -> Result<T> {
    let dir = parent.join("terminal-results");
    let _lock = private_identity::prepare(&dir)?;
    let mut entries = load(&dir)?;
    entries.retain(|_, e| e.expires_at >= now_ms());
    let result = f(&mut entries)?;
    save(&dir, entries)?;
    Ok(result)
}
pub(super) fn put(
    parent: &Path,
    context: String,
    authorization: String,
    expires_at: i64,
    result: fintether_protocol::owner_read::ReadResult,
) -> Result<()> {
    anyhow::ensure!(
        expires_at >= now_ms()
            && expires_at <= now_ms().saturating_add(600000)
            && result.approval.is_none(),
        "bounded terminal expiry"
    );
    access(parent, |entries| {
        anyhow::ensure!(
            entries.len() < 256 || entries.contains_key(&result.call_id),
            "terminal data capacity"
        );
        entries.insert(
            result.call_id.clone(),
            Entry {
                context,
                authorization,
                expires_at,
                result,
            },
        );
        Ok(())
    })
}
pub(super) fn get(
    parent: &Path,
    context: &str,
    authorization: &str,
    call: &fintether_protocol::owner_read::ReadCall,
) -> Result<Option<fintether_protocol::owner_read::ReadResult>> {
    access(parent, |entries| {
        Ok(entries
            .get(&call.call_id)
            .filter(|e| {
                e.context == context && e.authorization == authorization && e.result.matches(call)
            })
            .map(|e| e.result.clone()))
    })
}
pub(super) fn ack(
    parent: &Path,
    context: &str,
    ack: &fintether_protocol::owner_read::ResultAck,
) -> Result<()> {
    access(parent, |entries| {
        if let Some(e) = entries.get(&ack.call_id) {
            anyhow::ensure!(
                e.context == context
                    && e.result.request_digest == ack.request_digest
                    && e.result.digest()? == ack.result_digest,
                "terminal ACK binding"
            );
            entries.remove(&ack.call_id);
        }
        Ok(())
    })
}
pub(super) fn prune(parent: &Path) -> Result<()> {
    if parent.join("terminal-results").exists() {
        access(parent, |_| Ok(()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    fn sample() -> fintether_protocol::owner_read::ReadResult {
        fintether_protocol::owner_read::ReadResult {
            call_id: "00000000-0000-0000-0000-000000000001".into(),
            request_digest: format!("sha256:{}", "a".repeat(64)),
            result: Some(serde_json::json!({"content":"PRIVATE_TEST_RESULT"})),
            error_code: None,
            approval: None,
        }
    }
    #[test]
    fn private_bounded_terminal_data_ack_expiry_and_corruption_are_not_execution_authority() {
        let parent = tempfile::tempdir().unwrap();
        let result = sample();
        let context = "b".repeat(64);
        let authorization = "c".repeat(64);
        // Successful content must NEVER gain the expired-negative exception.
        assert!(put(
            parent.path(),
            context.clone(),
            authorization.clone(),
            now_ms() - 1,
            result.clone()
        )
        .is_err());
        assert!(put(
            parent.path(),
            context.clone(),
            authorization.clone(),
            now_ms() + 610000,
            result.clone()
        )
        .is_err());
        assert!(!parent.path().join("terminal-results").exists());
        put(
            parent.path(),
            context.clone(),
            authorization.clone(),
            now_ms() + 60000,
            result.clone(),
        )
        .unwrap();
        let dir = parent.path().join("terminal-results");
        let original = std::fs::read(dir.join("results.json")).unwrap();
        let mut wrong = result.ack().unwrap();
        wrong.result_digest = "wrong".into();
        assert!(ack(parent.path(), &context, &wrong).is_err());
        assert!(std::fs::read(dir.join("results.json")).unwrap() == original);
        for bad in ["a".repeat(64), "d".repeat(64)] {
            assert!(access(parent.path(), |e| Ok(e.values().all(|v| v.context != bad))).unwrap());
        }
        assert!(access(parent.path(), |e| Ok(e.len() == 1)).unwrap());
        let good = result.ack().unwrap();
        ack(parent.path(), &context, &good).unwrap();
        ack(parent.path(), &context, &good).unwrap();
        assert!(access(parent.path(), |e| Ok(e.is_empty())).unwrap());
        put(
            parent.path(),
            context.clone(),
            authorization.clone(),
            now_ms() + 60000,
            result,
        )
        .unwrap();
        {
            let _lock = private_identity::prepare(&dir).unwrap();
            let mut e = load(&dir).unwrap();
            e.values_mut().next().unwrap().expires_at = 1;
            save(&dir, e).unwrap();
        }
        prune(parent.path()).unwrap();
        assert!(access(parent.path(), |e| Ok(e.is_empty())).unwrap());
        let valid = std::fs::read(dir.join("results.json")).unwrap();
        for mode in ["corrupt", "broad", "symlink", "hardlink", "oversize"] {
            std::fs::write(dir.join("results.json"), &valid).unwrap();
            // Each hostile fixture starts private: test its own guard, not prior 0644.
            std::fs::set_permissions(
                dir.join("results.json"),
                std::fs::Permissions::from_mode(0o600),
            )
            .unwrap();
            match mode {
                "corrupt" => std::fs::write(dir.join("results.json"), b"{").unwrap(),
                "broad" => std::fs::set_permissions(
                    dir.join("results.json"),
                    std::fs::Permissions::from_mode(0o644),
                )
                .unwrap(),
                "symlink" => {
                    std::fs::remove_file(dir.join("results.json")).unwrap();
                    std::os::unix::fs::symlink(
                        parent.path().join("outside"),
                        dir.join("results.json"),
                    )
                    .unwrap();
                }
                "hardlink" => {
                    std::fs::hard_link(dir.join("results.json"), dir.join("extra")).unwrap()
                }
                "oversize" => std::fs::OpenOptions::new()
                    .write(true)
                    .open(dir.join("results.json"))
                    .unwrap()
                    .set_len(LIMIT + 1)
                    .unwrap(),
                _ => unreachable!(),
            }
            assert!(prune(parent.path()).is_err(), "{mode}");
            std::fs::remove_file(dir.join("results.json")).unwrap();
            let _ = std::fs::remove_file(dir.join("extra"));
        }
    }
}
