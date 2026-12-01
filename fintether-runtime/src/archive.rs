use anyhow::{bail, ensure, Context, Result};
use std::{
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::{self, Read},
    path::{Component, Path, PathBuf},
};

const MAX_FILES: usize = 100_000;
const MAX_EXPANDED: u64 = 1_500_000_000;
const MAX_FILE: u64 = 300_000_000;

fn relative(path: &Path) -> Result<PathBuf> {
    ensure!(!path.as_os_str().is_empty(), "empty archive path");
    // Check the raw entry before Path::components. On Windows `\` is a
    // separator, so a later per-component scan never sees it.
    portable_text(path)?;
    let mut result = PathBuf::new();
    for c in path.components() {
        match c {
            Component::Normal(n) => {
                let s = n.to_str().context("non UTF-8 archive path")?;
                ensure!(
                    !s.contains(['\\', ':']) && !s.ends_with(['.', ' ']),
                    "nonportable archive path"
                );
                let stem = s.split('.').next().unwrap_or("").to_ascii_uppercase();
                ensure!(
                    !matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
                        && !(stem.len() == 4
                            && (stem.starts_with("COM") || stem.starts_with("LPT"))
                            && stem.ends_with(|c: char| c.is_ascii_digit())),
                    "reserved archive path"
                );
                result.push(n);
            }
            _ => bail!("unsafe archive path"),
        }
    }
    Ok(result)
}

fn under_root(path: &Path, root: &str) -> Result<PathBuf> {
    let p = relative(path)?;
    ensure!(p.starts_with(root), "archive contains another root");
    Ok(p)
}

fn parent_dirs(base: &Path, path: &Path) -> Result<()> {
    let mut current = base.to_path_buf();
    for c in path.parent().unwrap_or(Path::new("")).components() {
        current.push(c);
        match fs::symlink_metadata(&current) {
            Ok(m) => ensure!(
                m.is_dir() && !m.file_type().is_symlink(),
                "unsafe archive parent"
            ),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&current)?;
                #[cfg(windows)]
                crate::apply_private_dacl(&current)?;
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

fn copy_file(
    base: &Path,
    path: &Path,
    source: impl Read,
    size: u64,
    executable: bool,
) -> Result<()> {
    ensure!(size <= MAX_FILE, "archive file too large");
    parent_dirs(base, path)?;
    let mut out = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(base.join(path))?;
    ensure!(
        io::copy(&mut source.take(size + 1), &mut out)? == size,
        "archive size mismatch"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        out.set_permissions(fs::Permissions::from_mode(if executable {
            0o700
        } else {
            0o600
        }))?;
    }
    #[cfg(windows)]
    {
        let _ = executable;
        crate::apply_private_dacl(&base.join(path))?;
    }
    #[cfg(not(any(unix, windows)))]
    let _ = executable;
    Ok(())
}

/// Resolve an archive symlink lexically before creating it. Links are installed
/// last, so no regular entry is ever written through a symlink/hardlink.
fn portable_text(path: &Path) -> Result<()> {
    let raw = path.to_str().context("non UTF-8 archive path")?;
    ensure!(!raw.contains(['\\', ':']), "nonportable archive path");
    Ok(())
}

fn link_target(path: &Path, target: &Path, root: &str) -> Result<PathBuf> {
    portable_text(target)?;
    ensure!(!target.is_absolute(), "absolute archive link");
    let mut resolved = path.parent().context("link parent")?.to_path_buf();
    for c in target.components() {
        match c {
            Component::Normal(n) => {
                relative(Path::new(n))?;
                resolved.push(n);
            }
            Component::CurDir => {}
            Component::ParentDir => {
                ensure!(resolved.pop(), "archive link escape");
            }
            _ => bail!("unsafe archive link"),
        }
    }
    // `path` was already admitted and each target component was checked above.
    // Native separators introduced by PathBuf::push are not raw archive text.
    ensure!(resolved.starts_with(root), "archive link escape");
    Ok(resolved)
}

pub(crate) fn extract(archive: &Path, dest: &Path, format: &str, root: &str) -> Result<()> {
    // Runtime packages are native platform layouts, not portable workspaces.
    // Linux terminfo, for example, legitimately contains both `a` and `A`.
    // Probe the destination: a Linux process may be using a case-insensitive
    // filesystem mounted from a Mac host.
    let case_sensitive = case_sensitive(dest)?;
    let mut seen = HashSet::new();
    let mut total = 0u64;
    let mut admit = |path: &Path, size: u64| -> Result<PathBuf> {
        let p = under_root(path, root)?;
        let key = if case_sensitive {
            p.to_string_lossy().into_owned()
        } else {
            p.to_string_lossy().to_lowercase()
        };
        ensure!(
            seen.insert(key),
            "duplicate/case-colliding archive path: {} (destination case-sensitive: {case_sensitive})", p.display()
        );
        ensure!(seen.len() <= MAX_FILES, "too many archive entries");
        total = total.checked_add(size).context("archive size overflow")?;
        ensure!(total <= MAX_EXPANDED, "expanded archive too large");
        Ok(p)
    };
    match format {
        "tar_gz" => {
            let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(File::open(archive)?));
            let mut links = Vec::new();
            for e in tar.entries()? {
                let mut e = e?;
                let p = admit(&e.path()?, e.size())?;
                let ty = e.header().entry_type();
                if ty.is_dir() {
                    parent_dirs(dest, &p.join("placeholder"))?;
                } else if ty.is_file() {
                    let size = e.size();
                    let executable = e.header().mode()? & 0o111 != 0;
                    copy_file(dest, &p, &mut e, size, executable)?;
                } else if ty.is_symlink() || ty.is_hard_link() {
                    let target = e
                        .link_name()?
                        .context("missing archive link target")?
                        .into_owned();
                    let resolved = if ty.is_symlink() {
                        link_target(&p, &target, root)?
                    } else {
                        under_root(&target, root)?
                    };
                    links.push((p, target, resolved, ty.is_hard_link()));
                } else {
                    bail!("unsupported archive entry type");
                }
            }
            // Packages may contain chains. Iterate, requiring each final
            // canonical target to be an existing object inside the package.
            let canonical_root = dest.join(root).canonicalize()?;
            while !links.is_empty() {
                let before = links.len();
                let mut deferred = Vec::new();
                for (p, target, resolved, hard) in links {
                    let Ok(actual) = dest.join(&resolved).canonicalize() else {
                        deferred.push((p, target, resolved, hard));
                        continue;
                    };
                    ensure!(actual.starts_with(&canonical_root), "archive link escape");
                    parent_dirs(dest, &p)?;
                    if hard {
                        ensure!(actual.is_file(), "hardlink must target file");
                        fs::hard_link(actual, dest.join(p))?;
                    } else {
                        #[cfg(unix)]
                        std::os::unix::fs::symlink(target, dest.join(p))?;
                        #[cfg(windows)]
                        {
                            // Windows packages should not require Developer Mode
                            // or elevation to create symbolic links.
                            ensure!(
                                actual.is_file(),
                                "directory links unsupported in Windows runtime packages"
                            );
                            fs::copy(actual, dest.join(p))?;
                        }
                    }
                }
                ensure!(deferred.len() < before, "unresolved/cyclic archive links");
                links = deferred;
            }
        }
        "zip" => {
            let mut zip = zip::ZipArchive::new(File::open(archive)?)?;
            ensure!(zip.len() <= MAX_FILES, "too many archive entries");
            for i in 0..zip.len() {
                let mut e = zip.by_index(i)?;
                let p = admit(Path::new(e.name()), e.size())?;
                let mode = e.unix_mode().unwrap_or(0);
                ensure!(
                    mode & 0o170000 == 0 || mode & 0o170000 == 0o100000 || e.is_dir(),
                    "unsupported zip entry type"
                );
                if e.is_dir() {
                    parent_dirs(dest, &p.join("placeholder"))?;
                } else {
                    let size = e.size();
                    copy_file(dest, &p, &mut e, size, mode & 0o111 != 0)?;
                }
            }
        }
        _ => bail!("unknown archive format"),
    }
    Ok(())
}

fn case_sensitive(dest: &Path) -> Result<bool> {
    let probe = dest.join(".fintether-case-probe-a");
    let file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&probe)?;
    let result = !dest.join(".FINTETHER-CASE-PROBE-A").try_exists()?;
    drop(file);
    fs::remove_file(probe)?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn rejects_portable_path_and_link_escapes() {
        for s in [
            "../evil",
            "/tmp/evil",
            "python/../../evil",
            "C:/evil",
            "python/a\\b",
            "python/NUL.txt",
            "python/x:stream",
            "python/trailing.",
        ] {
            assert!(under_root(Path::new(s), "python").is_err(), "{s}");
        }
        assert!(link_target(
            Path::new("python/bin/python3"),
            Path::new("../../outside"),
            "python"
        )
        .is_err());
        assert_eq!(
            link_target(
                Path::new("python/bin/python3"),
                Path::new("../lib/python3"),
                "python"
            )
            .unwrap(),
            Path::new("python/lib/python3")
        );
    }

    #[test]
    fn zip_refuses_traversal_and_respects_destination_case_behavior() {
        for names in [vec!["../outside"], vec!["node/file", "node/FILE"]] {
            let temp = tempfile::tempdir().unwrap();
            let path = temp.path().join("archive.zip");
            let mut zip = zip::ZipWriter::new(File::create(&path).unwrap());
            let traversal = names[0] == "../outside";
            for n in names {
                zip.start_file(n, zip::write::SimpleFileOptions::default())
                    .unwrap();
                zip.write_all(b"x").unwrap();
            }
            zip.finish().unwrap();
            let dest = temp.path().join("out");
            fs::create_dir(&dest).unwrap();
            let should_fail = traversal || !case_sensitive(&dest).unwrap();
            assert_eq!(extract(&path, &dest, "zip", "node").is_err(), should_fail);
            assert!(!temp.path().join("outside").exists());
        }
    }

    #[test]
    fn tar_refuses_duplicate_entries_and_links_outside_package() {
        for link in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let path = temp.path().join("archive.tar.gz");
            let gzip = flate2::write::GzEncoder::new(
                File::create(&path).unwrap(),
                flate2::Compression::default(),
            );
            let mut tar = tar::Builder::new(gzip);
            let mut header = tar::Header::new_gnu();
            header.set_mode(0o600);
            if link {
                header.set_path("python/link").unwrap();
                header.set_entry_type(tar::EntryType::Symlink);
                header.set_link_name("../../outside").unwrap();
                header.set_size(0);
                header.set_cksum();
                tar.append(&header, std::io::empty()).unwrap();
            } else {
                header.set_path("python/file").unwrap();
                header.set_size(1);
                header.set_cksum();
                tar.append(&header, &b"a"[..]).unwrap();
                tar.append(&header, &b"b"[..]).unwrap();
            }
            tar.into_inner().unwrap().finish().unwrap();
            let dest = temp.path().join("out");
            fs::create_dir(&dest).unwrap();
            assert!(extract(&path, &dest, "tar_gz", "python").is_err());
            assert!(!temp.path().join("outside").exists());
        }
    }
}
