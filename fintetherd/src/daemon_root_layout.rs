//! Fail-closed layout checks: device secrets (`data_dir`) and FinSafe policy material
//! must not sit inside configured read/write tool roots (canonical path comparison).

use std::path::{Path, PathBuf};

use crate::finsafe::canonicalize_policy_root;

#[derive(Debug, Clone)]
pub struct ToolRootLayout {
    pub data_dir: PathBuf,
    pub policy_dir: PathBuf,
    pub read_root: PathBuf,
    pub write_root: PathBuf,
}

/// `child` is the same path as `ancestor` or a proper path suffix under it.
pub fn path_is_under_or_equal(ancestor: &Path, child: &Path) -> bool {
    let ancestor = canonicalize_policy_root(ancestor);
    let child = canonicalize_policy_root(child);
    if child == ancestor {
        return true;
    }
    child
        .strip_prefix(&ancestor)
        .map(|tail| !tail.as_os_str().is_empty())
        .unwrap_or(false)
}

pub fn ensure_sensitive_dirs_outside_tool_roots(layout: &ToolRootLayout) -> anyhow::Result<()> {
    for (label, dir) in [
        ("data directory", &layout.data_dir),
        ("finsafe policy directory", &layout.policy_dir),
    ] {
        for (root_label, root) in [("read", &layout.read_root), ("write", &layout.write_root)] {
            if path_is_under_or_equal(root, dir) {
                anyhow::bail!(
                    "{label} ({}) must not equal or lie inside the {root_label} root ({})",
                    dir.display(),
                    root.display()
                );
            }
        }
    }
    Ok(())
}

pub fn default_policy_dir(data_dir: &Path, explicit: Option<&Path>) -> PathBuf {
    explicit
        .map(Path::to_path_buf)
        .unwrap_or_else(|| data_dir.join("finsafe-policies"))
}

#[cfg(unix)]
pub fn walk_rejects_symlink_prefix(path: &Path) -> Result<(), ()> {
    use std::path::Component;

    let mut cursor = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => continue,
            Component::ParentDir => return Err(()),
            other => cursor.push(other.as_os_str()),
        }
        let md = match std::fs::symlink_metadata(&cursor) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(_) => return Err(()),
        };
        if !md.file_type().is_symlink() {
            continue;
        }
        let link_path = cursor.clone();
        let resolved = std::fs::canonicalize(&link_path).map_err(|_| ())?;
        let rest = path.strip_prefix(&link_path).map_err(|_| ())?;
        let Some(next) = rest.components().next() else {
            return Err(());
        };
        let mut probe = resolved.clone();
        match next {
            Component::Normal(name) => probe.push(name),
            Component::CurDir => continue,
            _ => return Err(()),
        }
        if !probe.exists() {
            return Err(());
        }
        cursor = resolved;
    }
    Ok(())
}

#[cfg(not(unix))]
pub fn walk_rejects_symlink_prefix(_path: &Path) -> Result<(), ()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::symlink;

    #[test]
    fn outside_layout_is_allowed() {
        let base = tempfile::tempdir().unwrap();
        let data = base.path().join("data");
        let policy = data.join("finsafe-policies");
        let read = base.path().join("read");
        let write = base.path().join("write");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(&policy).unwrap();
        std::fs::create_dir_all(&read).unwrap();
        std::fs::create_dir_all(&write).unwrap();
        ensure_sensitive_dirs_outside_tool_roots(&ToolRootLayout {
            data_dir: data,
            policy_dir: policy,
            read_root: read,
            write_root: write,
        })
        .unwrap();
    }

    #[test]
    fn data_inside_read_root_refused() {
        let base = tempfile::tempdir().unwrap();
        let read = base.path().join("read");
        let data = read.join("nested-data");
        std::fs::create_dir_all(&data).unwrap();
        let err = ensure_sensitive_dirs_outside_tool_roots(&ToolRootLayout {
            data_dir: data,
            policy_dir: base.path().join("policy"),
            read_root: read.clone(),
            write_root: read,
        })
        .unwrap_err();
        assert!(err.to_string().contains("data directory"));
    }

    #[test]
    fn policy_dir_equal_write_root_refused() {
        let base = tempfile::tempdir().unwrap();
        let write = base.path().join("write");
        std::fs::create_dir_all(&write).unwrap();
        let err = ensure_sensitive_dirs_outside_tool_roots(&ToolRootLayout {
            data_dir: base.path().join("data"),
            policy_dir: write.clone(),
            read_root: base.path().join("read"),
            write_root: write,
        })
        .unwrap_err();
        assert!(err.to_string().contains("policy directory"));
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_read_root_resolves_for_overlap() {
        let base = tempfile::tempdir().unwrap();
        let target = base.path().join("target-read");
        let link = base.path().join("read-link");
        std::fs::create_dir_all(&target).unwrap();
        symlink(&target, &link).unwrap();
        let data = target.join("device-home");
        std::fs::create_dir_all(&data).unwrap();
        let err = ensure_sensitive_dirs_outside_tool_roots(&ToolRootLayout {
            data_dir: data,
            policy_dir: base.path().join("policies"),
            read_root: link,
            write_root: base.path().join("write"),
        })
        .unwrap_err();
        assert!(err.to_string().contains("data directory"));
    }

    #[cfg(unix)]
    #[test]
    fn walk_rejects_symlink_in_policy_path() {
        let base = tempfile::tempdir().unwrap();
        let target = base.path().join("real");
        let link = base.path().join("bad");
        std::fs::create_dir_all(&target).unwrap();
        symlink(&target, &link).unwrap();
        assert!(walk_rejects_symlink_prefix(&link.join("finsafe-policies")).is_err());
    }
}
