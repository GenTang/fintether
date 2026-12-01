//! Standard owner transport (`pair` / `connect` / `bootstrap-proof`) execution backend.
//! Accepts exactly `builtin` or `finsafe`; fail-closed with no silent fallback.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::finsafe::ShellFinSafeInvoker;
use sha2::{Digest, Sha256};

pub const REFUSAL: &str = "owner execution backend unavailable; no fallback";

/// Minimum FinShield CLI version supported on the owner path (develop on pin v0.11.19).
const MIN_FINSAFE: (u32, u32, u32) = (0, 11, 19);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnerBackendKind {
    Builtin,
    Finsafe,
}

impl OwnerBackendKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Builtin => "builtin",
            Self::Finsafe => "finsafe",
        }
    }
}

#[derive(Clone, Debug)]
pub struct OwnerBackendSelection {
    pub kind: OwnerBackendKind,
    pub finsafe_bin: Option<PathBuf>,
    pub finsafe_policy_dir: Option<PathBuf>,
    pub finsafe_cli_version: Option<String>,
    pub finsafe_bin_digest: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct OwnerBackendCliFlags {
    pub execution_backend: Option<String>,
    pub finsafe_bin: Option<PathBuf>,
    pub finsafe_policy_dir: Option<PathBuf>,
}

fn parse_semver_triple(s: &str) -> Option<(u32, u32, u32)> {
    let core = s.split(&['-', '+'][..]).next()?;
    let mut parts = core.split('.');
    let a: u32 = parts.next()?.parse().ok()?;
    let b: u32 = parts.next()?.parse().ok()?;
    let c: u32 = parts.next().unwrap_or("0").parse().ok()?;
    Some((a, b, c))
}

fn normalize_backend(raw: &str) -> Option<OwnerBackendKind> {
    match raw {
        "builtin" => Some(OwnerBackendKind::Builtin),
        "finsafe" => Some(OwnerBackendKind::Finsafe),
        _ => None,
    }
}

fn parse_backend_os(value: &std::ffi::OsStr) -> Option<OwnerBackendKind> {
    let text = value.to_str()?;
    normalize_backend(text)
}

fn take_flag_value(it: &mut std::vec::IntoIter<OsString>, _name: &str) -> Result<OsString, ()> {
    it.next().ok_or(())
}

/// Remove owner-backend flags from argv; remainder is safe for `pair`/`connect` parsers.
pub fn strip_owner_backend_flags(
    values: Vec<OsString>,
) -> Result<(Vec<OsString>, OwnerBackendCliFlags), ()> {
    let mut out = Vec::new();
    let mut cli = OwnerBackendCliFlags::default();
    let mut seen_backend = false;
    let mut it = values.into_iter();
    while let Some(arg) = it.next() {
        if arg == "--execution-backend" {
            if seen_backend {
                return Err(());
            }
            seen_backend = true;
            let v = take_flag_value(&mut it, "--execution-backend")?;
            cli.execution_backend = Some(v.to_str().ok_or(())?.to_owned());
        } else if arg == "--finsafe-bin" {
            cli.finsafe_bin = Some(PathBuf::from(take_flag_value(&mut it, "--finsafe-bin")?));
        } else if arg == "--finsafe-policy-dir" {
            cli.finsafe_policy_dir = Some(PathBuf::from(take_flag_value(
                &mut it,
                "--finsafe-policy-dir",
            )?));
        } else {
            out.push(arg);
        }
    }
    Ok((out, cli))
}

pub fn resolve_owner_backend(
    cli: &OwnerBackendCliFlags,
    env_backend: Option<&std::ffi::OsStr>,
) -> Result<OwnerBackendSelection, ()> {
    let env_choice = env_backend.and_then(parse_backend_os);
    if env_backend.is_some() && env_choice.is_none() {
        return Err(());
    }
    let cli_choice = cli.execution_backend.as_deref().and_then(normalize_backend);
    if cli.execution_backend.is_some() && cli_choice.is_none() {
        return Err(());
    }
    let kind = match (env_choice, cli_choice) {
        (None, None) => OwnerBackendKind::Builtin,
        (Some(k), None) => k,
        (None, Some(k)) => k,
        (Some(a), Some(b)) if a == b => a,
        (Some(_), Some(_)) => return Err(()),
    };
    let finsafe_bin = cli
        .finsafe_bin
        .clone()
        .or_else(|| std::env::var_os("FINSAFE_BIN").map(PathBuf::from));
    let finsafe_policy_dir = cli
        .finsafe_policy_dir
        .clone()
        .or_else(|| std::env::var_os("FINSAFE_POLICY_DIR").map(PathBuf::from));
    Ok(OwnerBackendSelection {
        kind,
        finsafe_bin,
        finsafe_policy_dir,
        finsafe_cli_version: None,
        finsafe_bin_digest: None,
    })
}

pub fn parse_finsafe_version(stdout: &[u8], stderr: &[u8]) -> Option<String> {
    for bytes in [stdout, stderr] {
        let text = String::from_utf8_lossy(bytes);
        for token in text.split_whitespace() {
            if token.chars().next().is_some_and(|c| c.is_ascii_digit())
                && parse_semver_triple(token).is_some()
            {
                return Some(token.to_string());
            }
        }
    }
    None
}

fn semver_at_least(have: &str, min: (u32, u32, u32)) -> bool {
    parse_semver_triple(have).map(|h| h >= min).unwrap_or(false)
}

/// Execute `finsafe --version` and require a supported semver (fail-closed).
pub fn probe_finsafe_cli(bin: &Path) -> Result<String, ()> {
    let out = Command::new(bin)
        .arg("--version")
        .output()
        .map_err(|_| ())?;
    if !out.status.success() {
        return Err(());
    }
    let version = parse_finsafe_version(&out.stdout, &out.stderr).ok_or(())?;
    if !semver_at_least(&version, MIN_FINSAFE) {
        return Err(());
    }
    Ok(version)
}

#[cfg(unix)]
fn locate_finsafe_candidate(explicit: Option<PathBuf>) -> Result<PathBuf, ()> {
    let Some(p) = explicit else {
        return std::env::var_os("FINSAFE_BIN").map(PathBuf::from).ok_or(());
    };
    if p.as_os_str().is_empty() {
        return Err(());
    }
    if p.components().count() == 1 {
        let name = p;
        if let Ok(cwd) = std::env::current_dir() {
            let local = cwd.join(&name);
            if local.is_file() {
                return Ok(local);
            }
        }
        for dir in std::env::split_paths(
            std::env::var_os("PATH")
                .as_ref()
                .unwrap_or(&OsString::new()),
        ) {
            let candidate = dir.join(&name);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
        return Err(());
    }
    Ok(p)
}

#[cfg(not(unix))]
fn locate_finsafe_candidate(explicit: Option<PathBuf>) -> Result<PathBuf, ()> {
    explicit
        .or_else(|| std::env::var_os("FINSAFE_BIN").map(PathBuf::from))
        .ok_or(())
}

#[cfg(unix)]
fn validate_finsafe_executable(path: &Path) -> Result<(PathBuf, String), ()> {
    let meta = std::fs::symlink_metadata(path).map_err(|_| ())?;
    if meta.file_type().is_symlink() {
        return Err(());
    }
    use std::os::unix::fs::MetadataExt;
    let mode = meta.mode();
    if mode & 0o111 == 0 || mode & 0o022 != 0 {
        return Err(());
    }
    let uid = unsafe { libc::geteuid() };
    if meta.uid() != uid {
        return Err(());
    }
    let canonical = std::fs::canonicalize(path).map_err(|_| ())?;
    let bytes = std::fs::read(&canonical).map_err(|_| ())?;
    let mut h = Sha256::new();
    h.update(bytes);
    Ok((canonical, format!("sha256:{}", hex::encode(h.finalize()))))
}

#[cfg(not(unix))]
fn validate_finsafe_executable(path: &Path) -> Result<(PathBuf, String), ()> {
    if !path.is_file() {
        return Err(());
    }
    let canonical = std::fs::canonicalize(path).map_err(|_| ())?;
    Ok((canonical, String::new()))
}

pub fn resolve_validated_finsafe_bin(explicit: Option<PathBuf>) -> Result<(PathBuf, String), ()> {
    let candidate = locate_finsafe_candidate(explicit)?;
    validate_finsafe_executable(&candidate)
}

#[cfg(unix)]
fn create_policy_dir_component(path: &Path) -> Result<(), ()> {
    use std::fs::DirBuilder;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};

    crate::daemon_root_layout::walk_rejects_symlink_prefix(path).map_err(|_| ())?;
    if path.exists() {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            create_policy_dir_component(parent).map_err(|_| ())?;
        }
    }
    let mut builder = DirBuilder::new();
    builder.mode(0o700);
    builder.create(path).map_err(|_| ())?;
    let md = std::fs::symlink_metadata(path).map_err(|_| ())?;
    if md.file_type().is_symlink() || !md.is_dir() {
        return Err(());
    }
    if md.mode() & 0o077 != 0 {
        return Err(());
    }
    let uid = unsafe { libc::geteuid() };
    if md.uid() != uid {
        return Err(());
    }
    Ok(())
}

#[cfg(unix)]
pub fn validate_finsafe_policy_dir(path: &Path) -> Result<PathBuf, ()> {
    use std::os::unix::fs::MetadataExt;

    crate::daemon_root_layout::walk_rejects_symlink_prefix(path).map_err(|_| ())?;
    match std::fs::symlink_metadata(path) {
        Ok(md) if md.file_type().is_symlink() => return Err(()),
        Ok(md) if !md.is_dir() => return Err(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            create_policy_dir_component(path).map_err(|_| ())?;
        }
        Err(_) => return Err(()),
        Ok(_) => {}
    }

    let md = std::fs::symlink_metadata(path).map_err(|_| ())?;
    if md.file_type().is_symlink() || !md.is_dir() {
        return Err(());
    }
    if md.mode() & 0o077 != 0 {
        return Err(());
    }
    let uid = unsafe { libc::geteuid() };
    if md.uid() != uid {
        return Err(());
    }
    std::fs::canonicalize(path).map_err(|_| ())
}

#[cfg(not(unix))]
pub fn validate_finsafe_policy_dir(path: &Path) -> Result<PathBuf, ()> {
    std::fs::create_dir_all(path).map_err(|_| ())?;
    std::fs::canonicalize(path).map_err(|_| ())
}

/// Preflight for `pair` / `bootstrap-proof` / early `connect` gate: probe when finsafe is selected.
pub fn preflight(selection: &OwnerBackendSelection) -> Result<OwnerBackendSelection, ()> {
    if selection.kind == OwnerBackendKind::Builtin {
        return Ok(selection.clone());
    }
    let (bin, sha) = resolve_validated_finsafe_bin(selection.finsafe_bin.clone())?;
    let version = probe_finsafe_cli(&bin)?;
    let mut s = selection.clone();
    s.finsafe_bin = Some(bin);
    s.finsafe_cli_version = Some(version);
    s.finsafe_bin_digest = Some(sha);
    Ok(s)
}

pub fn open_finsafe_invoker(
    selection: &OwnerBackendSelection,
    data_dir: &Path,
) -> Result<(std::sync::Arc<dyn crate::finsafe::FinSafeInvoker>, String), ()> {
    let bin = selection.finsafe_bin.clone().ok_or(())?;
    let version = selection
        .finsafe_cli_version
        .clone()
        .or_else(|| probe_finsafe_cli(&bin).ok())
        .ok_or(())?;
    let policy_dir = selection
        .finsafe_policy_dir
        .clone()
        .unwrap_or_else(|| data_dir.join("finsafe-policies"));
    let policy_dir = validate_finsafe_policy_dir(&policy_dir)?;
    let invoker = std::sync::Arc::new(ShellFinSafeInvoker::open(bin, policy_dir).map_err(|_| ())?)
        as std::sync::Arc<dyn crate::finsafe::FinSafeInvoker>;
    Ok((invoker, version))
}

pub fn backend_policy_suffix(kind: OwnerBackendKind, cli_version: Option<&str>) -> String {
    match kind {
        OwnerBackendKind::Builtin => String::new(),
        OwnerBackendKind::Finsafe => {
            let ver = cli_version.unwrap_or("unknown");
            format!("|backend=finsafe-{ver}")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn unset_defaults_builtin() {
        let (_, cli) = strip_owner_backend_flags(vec![]).unwrap();
        let s = resolve_owner_backend(&cli, None).unwrap();
        assert_eq!(s.kind, OwnerBackendKind::Builtin);
    }

    #[test]
    fn flag_env_conflict_refuses() {
        let (_, cli) =
            strip_owner_backend_flags(vec!["--execution-backend".into(), "finsafe".into()])
                .unwrap();
        assert!(resolve_owner_backend(&cli, Some(OsStr::new("builtin"))).is_err());
    }

    #[test]
    fn invalid_values_refuse() {
        for value in ["external", "", "Builtin", "builtin ", "unknown"] {
            assert!(resolve_owner_backend(
                &OwnerBackendCliFlags::default(),
                Some(OsStr::new(value))
            )
            .is_err());
        }
        assert!(resolve_owner_backend(&OwnerBackendCliFlags::default(), None).is_ok());
    }

    #[test]
    fn repeated_execution_backend_refuses() {
        assert!(strip_owner_backend_flags(vec![
            "--execution-backend".into(),
            "builtin".into(),
            "--execution-backend".into(),
            "builtin".into(),
        ])
        .is_err());
    }

    #[test]
    fn trailing_execution_backend_refuses() {
        assert!(strip_owner_backend_flags(vec!["--execution-backend".into()]).is_err());
    }

    #[test]
    #[cfg(unix)]
    fn non_utf8_execution_backend_refuses() {
        use std::os::unix::ffi::OsStringExt;
        let val = OsString::from_vec(vec![0xff, 0xfe]);
        assert!(strip_owner_backend_flags(vec!["--execution-backend".into(), val]).is_err());
    }

    #[test]
    #[cfg(unix)]
    fn preflight_refuses_when_cli_breaks_after_bin_check() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let script = tmp.path().join("finsafe-stub.sh");
        std::fs::write(&script, b"#!/bin/sh\nexit 0\n").unwrap();
        let mode = 0o700;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(mode)).unwrap();
        let sel = OwnerBackendSelection {
            kind: OwnerBackendKind::Finsafe,
            finsafe_bin: Some(script.clone()),
            finsafe_policy_dir: None,
            finsafe_cli_version: None,
            finsafe_bin_digest: None,
        };
        assert!(preflight(&sel).is_err());
    }

    #[test]
    #[cfg(unix)]
    fn validate_finsafe_policy_dir_creates_missing_default_path() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let policy_dir = tmp.path().join("finsafe-policies");
        assert!(!policy_dir.exists());
        let canonical = validate_finsafe_policy_dir(&policy_dir).expect("create policy dir");
        assert!(canonical.is_dir());
        let mode = std::fs::metadata(&canonical).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }

    #[test]
    fn resolves_workspace_finsafe_fake_when_built() {
        let workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("workspace")
            .to_path_buf();
        let bin = workspace.join("target/debug/finsafe_fake");
        if !bin.is_file() {
            return;
        }
        let validated = resolve_validated_finsafe_bin(Some(bin.clone()));
        assert!(
            validated.is_ok(),
            "validate fake finsafe at {:?}: {:?}",
            bin,
            validated
        );
        assert!(preflight(&OwnerBackendSelection {
            kind: OwnerBackendKind::Finsafe,
            finsafe_bin: Some(bin),
            finsafe_policy_dir: None,
            finsafe_cli_version: None,
            finsafe_bin_digest: None,
        })
        .is_ok());
    }

    #[test]
    fn policy_version_suffix_bounded() {
        let suffix = backend_policy_suffix(OwnerBackendKind::Finsafe, Some("0.11.19"));
        assert!(suffix.starts_with("|backend=finsafe-"));
        assert!(suffix.len() < 64);
    }
}
