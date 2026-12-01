//! Offline recovery is OS-operator authority, never an owner/agent HTTP API.
mod terminal;
use crate::local_owner::LocalOwnerStore;
use anyhow::{ensure, Result};
use std::{
    fs::{File, OpenOptions},
    io::IsTerminal,
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawFd,
    },
    path::Path,
};

/// Cooperative lifecycle lock shared by normal protected gateway and console.
/// Private file/UID guards are the OS-owner boundary, not resistance to operator.
pub fn lock(dir: &Path, origin: &str) -> Result<File> {
    let path = dir.join("owner.sqlite3");
    let _validated = LocalOwnerStore::open(&path, origin)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(&path)?;
    let m = file.metadata()?;
    ensure!(
        m.is_file()
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o077 == 0
            && m.nlink() == 1,
        "private OS-owner state required"
    );
    // On macOS a flock on the DB inode prevents SQLite BEGIN IMMEDIATE.
    // Keep equally strict OS-owner checks, but exclude lifecycle operations on
    // a dedicated private inode, never on SQLite's own locking domain.
    drop(file);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(dir.join("owner-lifecycle.lock"))?;
    let m = file.metadata()?;
    ensure!(
        m.is_file()
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o077 == 0
            && m.nlink() == 1,
        "private OS-owner lifecycle lock required"
    );
    ensure!(
        unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
        "stop the protected gateway before console recovery"
    );
    Ok(file)
}
pub async fn run(dir: &Path, origin: &str) -> Result<()> {
    ensure!(
        std::io::stdin().is_terminal(),
        "recovery requires an interactive terminal"
    );
    ensure!(
        dir.join("owner.sqlite3").is_file(),
        "recovery requires existing owner state"
    );
    let _lock = lock(dir, origin)?;
    let mut store = LocalOwnerStore::open(dir.join("owner.sqlite3"), origin)?;
    ensure!(
        store.principal()?.is_some(),
        "recovery requires provisioned owner"
    );
    let terminal = terminal::Cancellation::new()?;
    println!("Offline recovery preserves owner/device identity, revokes all agent grants/token families and cancels pending approvals. No rollback of effects. Fresh sign-in/client authorization required.");
    let confirm = terminal
        .prompt("Type RESET to continue: ", false, 8)
        .await?;
    ensure!(confirm == "RESET", "recovery cancelled");
    let password = terminal.prompt("New owner password: ", true, 1024).await?;
    let confirmation = terminal
        .prompt("Confirm new owner password: ", true, 1024)
        .await?;
    ensure!(
        !terminal.stop.load(std::sync::atomic::Ordering::Acquire),
        "recovery cancelled"
    );
    store.recover_password(&password, &confirmation)?;
    println!("Owner recovered; restart the protected gateway and sign in again.");
    Ok(())
}

/// Emergency revocation ONLY, not password/account recovery or pin replacement.
/// Operator control is inside the Standard TCB. A new anchor still requires the
/// independent owner UI + explicit device re-enrollment flow from §2.7:356.
pub async fn revoke_gateway_key(dir: &Path, origin: &str) -> Result<()> {
    ensure!(
        std::io::stdin().is_terminal(),
        "revocation requires an interactive terminal"
    );
    ensure!(
        dir.join("owner.sqlite3").is_file(),
        "revocation requires existing owner state"
    );
    let _lock = lock(dir, origin)?;
    let store = LocalOwnerStore::open(dir.join("owner.sqlite3"), origin)?;
    let owner = store
        .principal()?
        .ok_or_else(|| anyhow::anyhow!("provisioned owner required"))?;
    let terminal = terminal::Cancellation::new()?;
    let password = terminal
        .prompt("Current owner password: ", true, 1024)
        .await?;
    ensure!(
        store.verify_password(&password)? == Some(owner.clone()),
        "fresh owner authentication required"
    );
    println!("Emergency gateway signing revocation only. No new key, pin replacement, device transfer or rollback of effects. Independent owner UI unpair and explicit re-enrollment are still required; old-key signatures cannot authorize recovery.");
    ensure!(
        terminal
            .prompt("Type REVOKE to stop this gateway key signing: ", false, 16)
            .await?
            == "REVOKE",
        "revocation cancelled"
    );
    ensure!(
        !terminal.stop.load(std::sync::atomic::Ordering::Acquire),
        "revocation cancelled"
    );
    let path = dir.join("gateway-signing.key");
    ensure!(path.is_file(), "existing gateway signing state required");
    let signer = crate::gateway_signer::FileGatewaySigner::open(path)?;
    let at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis()
        .try_into()?;
    crate::owner_web::audit_gateway_revocation(dir, &owner, "fresh_owner_confirmed_attempt")?;
    signer.revoke_current(&owner, at)?;
    crate::owner_web::audit_gateway_revocation(
        dir,
        &owner,
        "durably_revoked_no_recovery_authority",
    )?;
    println!("Gateway signing key durably revoked; no application trust reset or re-enrollment has occurred.");
    Ok(())
}

/// New Standard authority after emergency, never old-key-authorized rotation.
pub async fn recover_gateway_key(dir: &Path, origin: &str) -> Result<()> {
    ensure!(
        std::io::stdin().is_terminal(),
        "recovery requires an interactive terminal"
    );
    ensure!(
        dir.join("owner.sqlite3").is_file(),
        "existing owner state required"
    );
    let _lock = lock(dir, origin)?;
    let mut store = LocalOwnerStore::open(dir.join("owner.sqlite3"), origin)?;
    let owner = store
        .principal()?
        .ok_or_else(|| anyhow::anyhow!("provisioned owner required"))?;
    let terminal = terminal::Cancellation::new()?;
    let password = terminal
        .prompt("Current owner password: ", true, 1024)
        .await?;
    ensure!(
        store.verify_password(&password)? == Some(owner.clone()),
        "fresh owner authentication required"
    );
    println!("Only after fresh independent owner UI unpairs every device. Create a NEW gateway authority, retaining all revoked roots, trust history and ledgers. Every device needs a NEW private pairing context and fresh owner code/confirmation. No old-key signature authorizes recovery.");
    ensure!(
        terminal
            .prompt(
                "Type REKEY to create independent gateway authority: ",
                false,
                16
            )
            .await?
            == "REKEY",
        "recovery cancelled"
    );
    ensure!(
        !terminal.stop.load(std::sync::atomic::Ordering::Acquire),
        "recovery cancelled"
    );
    ensure!(
        dir.join("gateway-signing.key").is_file(),
        "existing revoked signing state required"
    );
    let signer = crate::gateway_signer::FileGatewaySigner::open(dir.join("gateway-signing.key"))?;
    ensure!(
        crate::gateway_signer::GatewaySigner::successor_public_roster(&signer, &owner)?
            .first()
            .is_some_and(|k| k.status == "revoked"),
        "current authority must already be revoked"
    );
    let at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis()
        .try_into()?;
    crate::owner_web::audit_gateway_recovery(dir, &owner, "fresh_owner_confirmed_attempt")?;
    // Invalidation commits before any new authority publication. A later IO failure
    // leaves the old authority revoked, never partially restores its credentials.
    store.prepare_gateway_recovery(&owner, at)?;
    signer.recover_current(&owner, at)?;
    crate::owner_web::audit_gateway_recovery(
        dir,
        &owner,
        "independent_authority_published_reenrollment_required",
    )?;
    println!("Independent gateway authority published. Restart and use a fresh owner UI code with explicit pair into a NEW private device directory; old trust is NOT replaced automatically.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};
    #[test]
    fn lifecycle_lock_allows_sqlite_but_excludes_second_gateway_and_reset() {
        let d = tempfile::tempdir().unwrap();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let origin = "https://localhost:49991";
        let held = lock(d.path(), origin).unwrap();
        assert!(
            LocalOwnerStore::open(d.path().join("owner.sqlite3"), origin).is_ok(),
            "lifecycle exclusion must not lock the SQLite database inode"
        );
        assert!(
            lock(d.path(), origin).is_err(),
            "another gateway/reset must be excluded"
        );
        drop(held);
        assert!(
            lock(d.path(), origin).is_ok(),
            "normal restart releases lifecycle exclusion"
        );
    }
    #[test]
    fn lifecycle_lock_refuses_private_file_substitution() {
        let d = tempfile::tempdir().unwrap();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let origin = "https://localhost:49992";
        drop(lock(d.path(), origin).unwrap());
        let p = d.path().join("owner-lifecycle.lock");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(lock(d.path(), origin).is_err());
        std::fs::remove_file(&p).unwrap();
        symlink(d.path().join("owner.sqlite3"), &p).unwrap();
        assert!(lock(d.path(), origin).is_err());
    }
}
