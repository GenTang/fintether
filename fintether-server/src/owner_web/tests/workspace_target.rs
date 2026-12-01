//! Resolve the workspace `target/` directory when `CARGO_TARGET_DIR` is unset.

use std::path::PathBuf;

pub(super) fn workspace_target_dir() -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .expect("workspace root")
                .join("target")
        })
}
