use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ed25519_dalek::VerifyingKey;
use rand::Rng;
use serde::{Deserialize, Serialize};

use fintether_protocol::{
    WS_CLOSE_DEVICE_REVOKED, WS_CLOSE_DUPLICATE_SESSION, WS_CLOSE_KEY_COPIED,
};

use crate::agent::{Agent, AgentConfig, AgentHosts};
use crate::transport::{KeyCopiedDisconnect, PeerClose, Transport};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ConnectionCountState {
    pub next_count: u64,
}

pub fn connection_count_path(key_file: &Path) -> std::path::PathBuf {
    key_file.with_extension("connection.json")
}

pub fn load_connection_count(key_file: &Path) -> anyhow::Result<u64> {
    let path = connection_count_path(key_file);
    if path.exists() {
        let text = std::fs::read_to_string(&path)?;
        let state: ConnectionCountState = serde_json::from_str(&text)?;
        Ok(state.next_count.max(1))
    } else {
        Ok(1)
    }
}

pub fn save_connection_count(key_file: &Path, next: u64) -> anyhow::Result<()> {
    let path = connection_count_path(key_file);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let state = ConnectionCountState { next_count: next };
    let body = serde_json::to_string_pretty(&state)?;
    let mut last_err = None;
    for attempt in 0..3 {
        match write_connection_count_file(&path, &body) {
            Ok(()) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
                }
                return Ok(());
            }
            Err(e) => {
                let retry = e
                    .downcast_ref::<std::io::Error>()
                    .map(|io| io.kind() == std::io::ErrorKind::PermissionDenied)
                    .unwrap_or(false)
                    && attempt + 1 < 3;
                last_err = Some(e);
                if retry {
                    std::thread::sleep(Duration::from_millis(25 * (attempt as u64 + 1)));
                } else {
                    break;
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("save_connection_count failed")))
}

fn write_connection_count_file(path: &Path, body: &str) -> anyhow::Result<()> {
    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)?;
    file.write_all(body.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

pub fn duplicate_session_retry_window() -> Duration {
    std::env::var("FINTETHER_DUPLICATE_SESSION_RETRY_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|s| *s > 0)
        .map(Duration::from_secs)
        .unwrap_or(Duration::from_secs(95))
}

#[derive(Debug, thiserror::Error)]
#[error("duplicate session retry window exhausted")]
pub struct DuplicateSessionExhausted;

pub async fn run_with_reconnect<T: Transport + 'static>(
    mut base_config: AgentConfig,
    hosts: AgentHosts,
    transport: Arc<T>,
    key_file: &Path,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let mut attempt: u32 = 0;
    let mut duplicate_rejected_since: Option<Instant> = None;
    let duplicate_window = duplicate_session_retry_window();
    loop {
        if *shutdown.borrow() {
            break;
        }
        let count = load_connection_count(key_file)?;
        save_connection_count(key_file, count.saturating_add(1))?;
        base_config.connection_count = count;
        let config = base_config.clone();
        let handle = match Agent::run_with_transport(config, hosts.clone(), transport.clone()).await
        {
            Ok(h) => h,
            Err(e) => {
                tracing::warn!("gateway connect failed: {e}");
                attempt += 1;
                let backoff_ms = backoff_with_jitter(attempt);
                tokio::select! {
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() { break; }
                    }
                    _ = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
                }
                continue;
            }
        };
        let mut join = handle.join;
        let shutdown_trigger = handle.shutdown;
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    let _ = shutdown_trigger.send(true);
                    let _ = join.await;
                    break;
                }
            }
            res = &mut join => {
                match res {
                    Ok(Ok(())) => {
                        duplicate_rejected_since = None;
                        tracing::info!("agent session ended cleanly");
                    }
                    Ok(Err(e)) => {
                        if let Some(pc) = e.downcast_ref::<PeerClose>() {
                            if pc.code == WS_CLOSE_DEVICE_REVOKED || pc.is_device_revoked() {
                                tracing::error!(
                                    code = pc.code,
                                    reason = ?pc.reason,
                                    "gateway rejected connection: device permanently revoked; not reconnecting"
                                );
                                return Err(crate::transport::DeviceRevokedDisconnect.into());
                            }
                            if pc.code == WS_CLOSE_KEY_COPIED {
                                tracing::error!(
                                    code = pc.code,
                                    "gateway rejected connection: device key copied or revoked; not reconnecting"
                                );
                                return Err(KeyCopiedDisconnect.into());
                            }
                            if pc.code == WS_CLOSE_DUPLICATE_SESSION {
                                let since = duplicate_rejected_since
                                    .get_or_insert_with(Instant::now);
                                if since.elapsed() >= duplicate_window {
                                    tracing::error!(
                                        code = pc.code,
                                        "duplicate session rejected past retry window; giving up"
                                    );
                                    return Err(DuplicateSessionExhausted.into());
                                }
                                tracing::info!(
                                    code = pc.code,
                                    "duplicate session rejected; backing off and retrying"
                                );
                            } else {
                                duplicate_rejected_since = None;
                            }
                        }
                        if e.downcast_ref::<KeyCopiedDisconnect>().is_some()
                            || e.downcast_ref::<crate::transport::DeviceRevokedDisconnect>()
                                .is_some()
                        {
                            return Err(e);
                        }
                        tracing::warn!("agent session error: {e}");
                    }
                    Err(e) => tracing::warn!("agent task join error: {e}"),
                }
            }
        }

        if *shutdown.borrow() {
            break;
        }

        attempt += 1;
        let backoff_ms = backoff_with_jitter(attempt);
        tracing::info!(
            attempt,
            backoff_ms,
            next_connection_count = count + 1,
            "reconnecting to gateway"
        );
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() { break; }
            }
            _ = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
        }
    }
    Ok(())
}

fn backoff_with_jitter(attempt: u32) -> u64 {
    let base = 500u64;
    let cap = 30_000u64;
    let exp = attempt.min(6);
    let mut ms = (base * 2u64.saturating_pow(exp)).min(cap);
    let jitter = rand::thread_rng().gen_range(0..=ms / 4);
    ms = ms.saturating_add(jitter);
    ms.min(cap)
}

pub fn parse_gateway_pubkey(hex: &str) -> Option<VerifyingKey> {
    let bytes = hex::decode(hex).ok()?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    VerifyingKey::from_bytes(&arr).ok()
}
