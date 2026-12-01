//! Resolve sibling crate binaries for process/MCP e2e tests.
// Shared by several test binaries; each one uses only part of it.
#![allow(dead_code)]

pub const INTEGRATION_ADMIN_TOKEN: &str = "integration-test-admin-token-32-chars-min!!";

pub fn admin_bearer() -> String {
    format!("Bearer {INTEGRATION_ADMIN_TOKEN}")
}

pub fn apply_device_token(cmd: &mut Command, token: &str) {
    cmd.env("FINTETHER_DEVICE_TOKEN", token);
}

/// Executable paths embedded in `tools.toml` must use forward slashes so TOML quoting is safe on Windows.
pub fn path_for_toml(path: &Path) -> String {
    path.display().to_string().replace('\\', "/")
}

pub fn write_private_file(path: &std::path::Path, body: &str) -> std::io::Result<()> {
    std::fs::write(path, body)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus};
use std::time::Duration;

/// Per-integration-test wall clock (override with `FINTETHER_E2E_TEST_TIMEOUT_SECS`).
pub async fn with_e2e_timeout<F, T>(f: F) -> T
where
    F: std::future::Future<Output = T>,
{
    let limit = e2e_test_timeout();
    tokio::time::timeout(limit, f)
        .await
        .unwrap_or_else(|_| panic!("e2e test exceeded {}s wall clock", limit.as_secs()))
}

pub fn e2e_test_timeout() -> Duration {
    std::env::var("FINTETHER_E2E_TEST_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|s| *s > 0)
        .map(Duration::from_secs)
        .unwrap_or(Duration::from_secs(180))
}

pub async fn child_wait_timeout(mut child: Child) -> anyhow::Result<ExitStatus> {
    let limit = e2e_test_timeout();
    let pid = child.id();
    let handle = std::thread::spawn(move || child.wait());
    match tokio::time::timeout(limit, tokio::task::spawn_blocking(move || handle.join())).await {
        Ok(Ok(Ok(Ok(status)))) => Ok(status),
        Ok(Ok(Ok(Err(e)))) => Err(anyhow::anyhow!("child wait: {e}")),
        Ok(Ok(Err(e))) => Err(anyhow::anyhow!("wait thread join: {e:?}")),
        Ok(Err(e)) => Err(anyhow::anyhow!("async join: {e}")),
        Err(_) => {
            kill_child_pid(pid);
            anyhow::bail!(
                "child pid {:?} exceeded {}s e2e timeout",
                pid,
                limit.as_secs()
            );
        }
    }
}

fn kill_child_pid(pid: u32) {
    #[cfg(unix)]
    unsafe {
        let _ = libc::kill(pid as i32, libc::SIGKILL);
    }
    #[cfg(windows)]
    {
        let _ = Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn usable_bin(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path) {
            if meta.permissions().mode() & 0o111 == 0 {
                let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755));
            }
        }
    }
    path.is_file()
}

fn crate_for_bin(name: &str) -> &str {
    match name {
        "fintether-gateway" => "fintether-server",
        "ftest_echo" | "ftest_sleep" | "ftest_large" | "ftest_tree" | "tiny_mcp_stdio"
        | "finsafe_fake" => "fintether-testkit",
        _ => name,
    }
}

fn find_in_build_out(
    target_dir: &Path,
    profile: &str,
    bin_name: &str,
    file: &str,
) -> Option<PathBuf> {
    let build_pkg = target_dir
        .join(profile)
        .join("build")
        .join(crate_for_bin(bin_name));
    let entries = std::fs::read_dir(build_pkg).ok()?;
    let stem = file.trim_end_matches(".exe");
    let underscored_name = stem.replace('-', "_");
    let mut newest: Option<(std::time::SystemTime, PathBuf)> = None;
    for ent in entries.flatten() {
        let out_dir = ent.path().join("out");
        if !out_dir.is_dir() {
            continue;
        }
        for candidate in [out_dir.join(file), out_dir.join(&underscored_name)] {
            if !usable_bin(&candidate) {
                continue;
            }
            let Ok(modified) = candidate.metadata().and_then(|m| m.modified()) else {
                continue;
            };
            if newest.as_ref().map(|(t, _)| modified > *t).unwrap_or(true) {
                newest = Some((modified, candidate));
            }
        }
    }
    newest.map(|(_, p)| p)
}

pub fn bin(name: &str) -> anyhow::Result<PathBuf> {
    let env_key = format!("CARGO_BIN_EXE_{name}");
    if let Ok(p) = std::env::var(&env_key) {
        let path = PathBuf::from(&p);
        if usable_bin(&path) {
            return Ok(path);
        }
    }

    #[cfg(windows)]
    let file = format!("{name}.exe");
    #[cfg(not(windows))]
    let file = name.to_string();

    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let target_dir = std::env::var("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| manifest.join("..").join("target"));
    for profile in ["debug", "release"] {
        let candidate = target_dir.join(profile).join(&file);
        if usable_bin(&candidate) {
            return Ok(candidate);
        }
        if let Some(p) = find_in_build_out(&target_dir, profile, name, &file) {
            return Ok(p);
        }
    }

    if let Ok(exe) = std::env::current_exe() {
        let mut dir = exe.parent().map(|p| p.to_path_buf());
        for _ in 0..12 {
            let Some(mut d) = dir else {
                break;
            };
            for profile in ["debug", "release"] {
                let candidate = d.join(profile).join(&file);
                if usable_bin(&candidate) {
                    return Ok(candidate);
                }
            }
            let candidate = d.join(&file);
            if usable_bin(&candidate) {
                return Ok(candidate);
            }
            if !d.pop() {
                break;
            }
            dir = Some(d);
        }
    }

    anyhow::bail!(
        "binary {name} not found (build gateway/daemon/cli with per-crate: cargo build -p fintether-server --bin fintether-gateway; cargo build -p fintetherd --bin fintetherd; cargo build -p fintether-cli --bin fintether-cli)"
    )
}

/// Dev-only cleartext for existing WS/HTTP e2e (gateway refuses plain listen without this or TLS).
#[allow(dead_code)]
pub fn allow_insecure_plaintext(cmd: &mut Command) {
    cmd.env("FINTETHER_ALLOW_INSECURE_PLAINTEXT", "1");
}

pub fn gateway_pubkey_hex_from_enroll(enroll: &serde_json::Value) -> anyhow::Result<String> {
    enroll
        .get("gateway_public_key")
        .and_then(|v| v.as_str())
        .map(String::from)
        .ok_or_else(|| anyhow::anyhow!("enroll response missing gateway_public_key"))
}

pub fn pin_gateway_pubkey(cmd: &mut Command, enroll: &serde_json::Value) -> anyhow::Result<()> {
    cmd.env(
        "FINTETHER_GATEWAY_PUBKEY_HEX",
        gateway_pubkey_hex_from_enroll(enroll)?,
    );
    Ok(())
}

/// `GET /v1/devices/online` returns device objects (`device_id`, `display_name`, …); legacy tests used plain id strings.
pub fn online_devices_include(payload: &serde_json::Value, device_id: &str) -> bool {
    payload
        .get("devices")
        .and_then(|d| d.as_array())
        .is_some_and(|a| {
            a.iter().any(|entry| {
                entry.as_str() == Some(device_id)
                    || entry.get("device_id").and_then(|id| id.as_str()) == Some(device_id)
            })
        })
}
