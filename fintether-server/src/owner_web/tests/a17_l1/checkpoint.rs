//! Durable A-17 volume checkpoints (versioned, atomic replace).

use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

pub(super) const ENV_PATH: &str = "FINTETHER_A17_CHECKPOINT";
pub(super) const ENV_RESUME: &str = "FINTETHER_A17_RESUME";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Checkpoint {
    version: u32,
    seed: u64,
    target: u64,
    pub(super) completed: u64,
    pub(super) steps: u64,
}

impl Checkpoint {
    pub(super) fn at_progress(seed: u64, target: u64, completed: u64, steps: u64) -> Self {
        Self {
            version: 1,
            seed,
            target,
            completed,
            steps,
        }
    }

    pub(super) fn validate(&self, seed: u64, target: u64) -> Result<()> {
        ensure!(self.version == 1, "unsupported A-17 checkpoint version");
        ensure!(self.seed == seed, "A-17 checkpoint seed mismatch");
        ensure!(self.target == target, "A-17 checkpoint target mismatch");
        ensure!(self.completed <= target, "invalid A-17 checkpoint progress");
        Ok(())
    }
}

pub(super) fn resume_requested() -> Result<bool> {
    match std::env::var(ENV_RESUME) {
        Ok(value) if value == "1" => Ok(true),
        Ok(_) => bail!("{ENV_RESUME} must be 1 or unset"),
        Err(std::env::VarError::NotPresent) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn checkpoint_path() -> Option<PathBuf> {
    std::env::var_os(ENV_PATH).map(PathBuf::from)
}

pub(super) fn load(path: &Path, seed: u64, target: u64) -> Result<Checkpoint> {
    let bytes =
        fs::read(path).with_context(|| format!("read A-17 checkpoint {}", path.display()))?;
    let saved: Checkpoint = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse A-17 checkpoint {}", path.display()))?;
    saved.validate(seed, target)?;
    Ok(saved)
}

pub(super) fn save(path: &Path, checkpoint: &Checkpoint) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temp = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("create A-17 checkpoint beside {}", path.display()))?;
    serde_json::to_writer(temp.as_file_mut(), checkpoint)?;
    temp.as_file_mut().write_all(b"\n")?;
    temp.as_file().sync_all()?;
    temp.persist(path)
        .map_err(|error| error.error)
        .with_context(|| format!("replace A-17 checkpoint {}", path.display()))?;
    Ok(())
}

pub(super) fn remove_completed(path: &Path) -> Result<()> {
    if path.exists() {
        fs::remove_file(path)
            .with_context(|| format!("remove completed A-17 checkpoint {}", path.display()))?;
    }
    Ok(())
}
