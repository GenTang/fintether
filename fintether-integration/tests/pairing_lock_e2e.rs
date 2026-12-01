//! F-18: the real `fintetherd` binary refuses a data directory whose
//! `.pairing.lock` is held by another process, and says so distinctly.
#![cfg(unix)]

#[path = "harness/bin_util.rs"]
#[allow(dead_code, unused_imports)]
mod bin_util;

use std::{
    fs::{self, OpenOptions},
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, OpenOptionsExt},
    },
    path::Path,
    process::{Command, Output, Stdio},
};

const IN_PROGRESS: &str = "pairing in progress";

fn connect(dir: &Path) -> anyhow::Result<Output> {
    Ok(Command::new(bin_util::bin("fintetherd")?)
        .arg("connect")
        .arg("--data-dir")
        .arg(dir)
        .env_clear()
        .stdin(Stdio::null())
        .output()?)
}

#[test]
fn second_process_is_refused_the_held_pairing_lock() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let dir = root.path().join("device");
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC)
        .open(dir.join(".pairing.lock"))?;
    anyhow::ensure!(
        unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
        "test could not take the lock"
    );

    let held = connect(&dir)?;
    let stderr = String::from_utf8_lossy(&held.stderr);
    anyhow::ensure!(!held.status.success(), "connect ran under a held lock");
    anyhow::ensure!(
        stderr.contains(IN_PROGRESS) && stderr.contains("device key unchanged"),
        "held lock not reported as pairing in progress: {stderr}"
    );

    unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_UN) };
    drop(lock);
    // Still fails here (the directory was never paired), but not for the lock.
    let free = connect(&dir)?;
    let stderr = String::from_utf8_lossy(&free.stderr);
    anyhow::ensure!(
        !stderr.contains(IN_PROGRESS),
        "released lock still reported as pairing in progress: {stderr}"
    );
    Ok(())
}
