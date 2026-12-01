use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use ed25519_dalek::{SigningKey, VerifyingKey};
use fintether_protocol::envelope::now_ms;
use fintether_protocol::keys::device_id_from_public;
use parking_lot::Mutex;
use rand::Rng;
use serde::{Deserialize, Serialize};

use crate::device_names::{enroll_display_name, resolve_device_ref};
use crate::security::{constant_time_eq, hash_device_token};
use crate::traits::{
    Authority, DeviceRecord, DeviceSummary, DeviceToken, EnrollRequest, EnrollResponse, McpCaller,
};
use fintether_protocol::device_name::validate_display_name;

fn device_token_ttl() -> Duration {
    std::env::var("FINTETHER_DEVICE_TOKEN_TTL_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .map(Duration::from_secs)
        .unwrap_or_else(|| Duration::from_secs(60 * 60))
}
const CODE_TTL: Duration = Duration::from_secs(600);

#[derive(Serialize, Deserialize)]
struct PersistedDevice {
    device_id: String,
    user_id: String,
    public_key_hex: String,
    enrolled_at_ms: i64,
    revoked: bool,
    max_connection_count: u64,
    #[serde(default = "default_display_name")]
    display_name: String,
    #[serde(default = "default_platform")]
    platform: String,
}

fn default_display_name() -> String {
    "device".into()
}

fn default_platform() -> String {
    "unknown".into()
}

#[derive(Clone, Serialize, Deserialize)]
struct PersistedToken {
    device_id: String,
    user_id: String,
    expires_at_ms: i64,
    #[serde(default)]
    token_hash: String,
    /// legacy plaintext storage (migrated on load)
    #[serde(default, skip_serializing)]
    raw: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
struct EnrollmentCode {
    user_id: String,
    expires_at_ms: i64,
}

#[derive(Serialize, Deserialize)]
struct PersistedState {
    gateway_signing_key_hex: String,
    codes: HashMap<String, EnrollmentCode>,
    devices: HashMap<String, PersistedDevice>,
    /// token_hash -> record
    tokens: HashMap<String, PersistedToken>,
    by_device: HashMap<String, String>,
}

pub struct FileAuthority {
    path: PathBuf,
    gateway_signing: SigningKey,
    inner: Mutex<PersistedState>,
}

impl FileAuthority {
    pub fn open(path: impl AsRef<Path>) -> anyhow::Result<Self> {
        let path = path.as_ref().to_path_buf();
        if path.exists() {
            let text = std::fs::read_to_string(&path)?;
            let state: PersistedState = serde_json::from_str(&text)?;
            let seed = hex::decode(&state.gateway_signing_key_hex)?;
            let arr: [u8; 32] = seed
                .try_into()
                .map_err(|_| anyhow::anyhow!("bad gateway key"))?;
            let gateway_signing = SigningKey::from_bytes(&arr);
            Ok(Self {
                path,
                gateway_signing,
                inner: Mutex::new(state),
            })
        } else {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let gateway_signing = SigningKey::generate(&mut rand::rngs::OsRng);
            let state = PersistedState {
                gateway_signing_key_hex: hex::encode(gateway_signing.to_bytes()),
                codes: HashMap::new(),
                devices: HashMap::new(),
                tokens: HashMap::new(),
                by_device: HashMap::new(),
            };
            let authority = Self {
                path,
                gateway_signing,
                inner: Mutex::new(state),
            };
            authority.persist()?;
            Ok(authority)
        }
    }

    pub fn open_or_from_env(path: impl AsRef<Path>) -> anyhow::Result<Self> {
        let mut authority = Self::open(path)?;
        if let Ok(hex_key) = std::env::var("FINTETHER_GATEWAY_KEY_HEX") {
            let seed = hex::decode(hex_key.trim())?;
            let arr: [u8; 32] = seed
                .try_into()
                .map_err(|_| anyhow::anyhow!("bad gateway key"))?;
            authority.gateway_signing = SigningKey::from_bytes(&arr);
            authority.inner.lock().gateway_signing_key_hex =
                hex::encode(authority.gateway_signing.to_bytes());
            authority.persist()?;
        }
        Ok(authority)
    }

    fn persist(&self) -> anyhow::Result<()> {
        let state = self.inner.lock();
        let text = serde_json::to_string_pretty(&*state)?;
        let tmp = self.path.with_extension("json.tmp");
        {
            use std::fs::OpenOptions;
            use std::io::Write;
            #[cfg(unix)]
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let mut file = OpenOptions::new();
            file.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                file.mode(0o600);
            }
            let mut file = file.open(&tmp)?;
            file.write_all(text.as_bytes())?;
            file.sync_all()?;
            #[cfg(unix)]
            {
                let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
            }
        }
        std::fs::rename(tmp, &self.path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    fn mint_device_token() -> (String, String) {
        let secret: [u8; 32] = rand::random();
        let raw = format!("ft_dev_{}", hex::encode(secret));
        let hash = hash_device_token(&raw);
        (raw, hash)
    }

    fn device_record(d: &PersistedDevice) -> anyhow::Result<DeviceRecord> {
        let pk_bytes = hex::decode(&d.public_key_hex)?;
        let arr: [u8; 32] = pk_bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("bad public key"))?;
        Ok(DeviceRecord {
            device_id: d.device_id.clone(),
            user_id: d.user_id.clone(),
            public_key: VerifyingKey::from_bytes(&arr)?,
            enrolled_at_ms: d.enrolled_at_ms,
            revoked: d.revoked,
            display_name: d.display_name.clone(),
            platform: d.platform.clone(),
        })
    }

    fn lookup_token_record(
        &self,
        token: &str,
        reject_revoked: bool,
    ) -> anyhow::Result<(DeviceToken, bool)> {
        let hash = hash_device_token(token);
        let state = self.inner.lock();
        let t = state
            .tokens
            .get(&hash)
            .cloned()
            .or_else(|| {
                state
                    .tokens
                    .values()
                    .find(|rec| {
                        rec.raw
                            .as_ref()
                            .is_some_and(|r| constant_time_eq(r.as_bytes(), token.as_bytes()))
                    })
                    .cloned()
            })
            .ok_or_else(|| anyhow::anyhow!("unknown token"))?;
        let expired = t.expires_at_ms < now_ms();
        if reject_revoked {
            if let Some(d) = state.devices.get(&t.device_id) {
                if d.revoked {
                    anyhow::bail!("device revoked");
                }
            }
        }
        Ok((
            DeviceToken {
                device_id: t.device_id,
                user_id: t.user_id,
                expires_at_ms: t.expires_at_ms,
                raw: token.to_string(),
            },
            expired,
        ))
    }
}

#[async_trait]
impl Authority for FileAuthority {
    async fn mint_enrollment_code(&self, user_id: &str) -> anyhow::Result<String> {
        let code: String = rand::thread_rng()
            .sample_iter(&rand::distributions::Alphanumeric)
            .take(32)
            .map(char::from)
            .collect();
        {
            let mut state = self.inner.lock();
            state.codes.insert(
                code.clone(),
                EnrollmentCode {
                    user_id: user_id.to_string(),
                    expires_at_ms: now_ms() + CODE_TTL.as_millis() as i64,
                },
            );
        }
        self.persist()?;
        Ok(code)
    }

    async fn enroll(&self, req: EnrollRequest) -> anyhow::Result<EnrollResponse> {
        let user_id = {
            let mut state = self.inner.lock();
            let code = state
                .codes
                .remove(&req.one_time_code)
                .ok_or_else(|| anyhow::anyhow!("invalid or expired enrollment code"))?;
            if code.expires_at_ms < now_ms() {
                anyhow::bail!("invalid or expired enrollment code");
            }
            code.user_id
        };
        let pk_bytes = hex::decode(&req.public_key_hex)?;
        let arr: [u8; 32] = pk_bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("bad public key length"))?;
        let pk = VerifyingKey::from_bytes(&arr)?;
        let device_id = device_id_from_public(&pk);
        let pk_hex = hex::encode(pk.as_bytes());
        {
            let state = self.inner.lock();
            if let Some(existing) = state.devices.get(&device_id) {
                if existing.revoked {
                    anyhow::bail!("device permanently revoked; re-enrollment denied");
                }
            }
            for d in state.devices.values() {
                if d.public_key_hex == pk_hex && d.revoked {
                    anyhow::bail!("public key denylisted after revoke");
                }
            }
        }
        let (raw, token_hash) = Self::mint_device_token();
        let token = PersistedToken {
            device_id: device_id.clone(),
            user_id: user_id.clone(),
            expires_at_ms: now_ms() + device_token_ttl().as_millis() as i64,
            token_hash: token_hash.clone(),
            raw: None,
        };
        let taken: std::collections::HashSet<String> = {
            let state = self.inner.lock();
            state
                .devices
                .values()
                .filter(|d| d.user_id == user_id)
                .map(|d| d.display_name.clone())
                .collect()
        };
        let display_name = enroll_display_name(req.display_name.clone(), &taken)?;
        let device = PersistedDevice {
            device_id: device_id.clone(),
            user_id,
            public_key_hex: pk_hex,
            enrolled_at_ms: now_ms(),
            revoked: false,
            max_connection_count: 0,
            display_name: display_name.clone(),
            platform: req.platform.clone(),
        };
        {
            let mut state = self.inner.lock();
            state.devices.insert(device_id.clone(), device);
            state
                .by_device
                .insert(device_id.clone(), token_hash.clone());
            state.tokens.insert(token_hash, token);
        }
        self.persist()?;
        Ok(EnrollResponse {
            device_id,
            device_token: raw,
            gateway_public_key: hex::encode(self.gateway_verifying_key().as_bytes()),
            display_name,
        })
    }

    async fn device_public_key(&self, device_id: &str) -> anyhow::Result<VerifyingKey> {
        let state = self.inner.lock();
        let d = state
            .devices
            .get(device_id)
            .ok_or_else(|| anyhow::anyhow!("unknown device"))?;
        Self::device_record(d).map(|r| r.public_key)
    }

    async fn extend_device_token(&self, device_id: &str) -> anyhow::Result<()> {
        {
            let mut state = self.inner.lock();
            let hash = state
                .by_device
                .get(device_id)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("unknown device"))?;
            if let Some(t) = state.tokens.get_mut(&hash) {
                t.expires_at_ms = now_ms() + device_token_ttl().as_millis() as i64;
            }
        }
        self.persist()?;
        Ok(())
    }

    async fn verify_device_token(&self, token: &str) -> anyhow::Result<DeviceToken> {
        let (t, expired) = self.lookup_token_record(token, true)?;
        if expired {
            anyhow::bail!("token expired");
        }
        Ok(t)
    }

    async fn lookup_device_token_for_hello(&self, token: &str) -> anyhow::Result<DeviceToken> {
        let (t, _expired) = self.lookup_token_record(token, false)?;
        Ok(t)
    }

    async fn revoke_device(&self, device_id: &str) -> anyhow::Result<()> {
        {
            let mut state = self.inner.lock();
            if let Some(d) = state.devices.get_mut(device_id) {
                d.revoked = true;
            }
        }
        self.persist()?;
        Ok(())
    }

    async fn device_connection_count(&self, device_id: &str) -> anyhow::Result<u64> {
        let state = self.inner.lock();
        Ok(state
            .devices
            .get(device_id)
            .map(|d| d.max_connection_count)
            .unwrap_or(0))
    }

    async fn set_device_connection_count(&self, device_id: &str, count: u64) -> anyhow::Result<()> {
        {
            let mut state = self.inner.lock();
            if let Some(d) = state.devices.get_mut(device_id) {
                d.max_connection_count = d.max_connection_count.max(count);
            }
        }
        self.persist()?;
        Ok(())
    }

    fn gateway_signing_key(&self) -> SigningKey {
        self.gateway_signing.clone()
    }

    async fn device_user_id(&self, device_id: &str) -> anyhow::Result<String> {
        let state = self.inner.lock();
        let d = state
            .devices
            .get(device_id)
            .ok_or_else(|| anyhow::anyhow!("unknown device"))?;
        Ok(d.user_id.clone())
    }

    async fn device_is_revoked(&self, device_id: &str) -> anyhow::Result<bool> {
        let state = self.inner.lock();
        Ok(state
            .devices
            .get(device_id)
            .map(|d| d.revoked)
            .unwrap_or(false))
    }

    async fn list_devices_for_user(&self, user_id: &str) -> anyhow::Result<Vec<DeviceSummary>> {
        let state = self.inner.lock();
        Ok(state
            .devices
            .values()
            .filter(|d| d.user_id == user_id && !d.revoked)
            .map(|d| DeviceSummary {
                device_id: d.device_id.clone(),
                user_id: d.user_id.clone(),
                enrolled_at_ms: d.enrolled_at_ms,
                revoked: d.revoked,
                display_name: d.display_name.clone(),
                platform: d.platform.clone(),
                policy_version: None,
            })
            .collect())
    }

    async fn resolve_device_for_user(
        &self,
        user_id: &str,
        device_id_or_name: &str,
    ) -> anyhow::Result<String> {
        let devices = self.list_devices_for_user(user_id).await?;
        resolve_device_ref(&devices, device_id_or_name)
    }

    async fn rename_device(
        &self,
        user_id: &str,
        device_id: &str,
        display_name: &str,
    ) -> anyhow::Result<String> {
        let canonical = self.resolve_device_for_user(user_id, device_id).await?;
        let name = validate_display_name(display_name)?;
        {
            let state = self.inner.lock();
            let conflict = state.devices.values().any(|d| {
                d.user_id == user_id
                    && !d.revoked
                    && d.device_id != canonical
                    && d.display_name.eq_ignore_ascii_case(&name)
            });
            if conflict {
                anyhow::bail!("display_name already in use");
            }
        }
        let mut state = self.inner.lock();
        let d = state
            .devices
            .get_mut(&canonical)
            .ok_or_else(|| anyhow::anyhow!("unknown device"))?;
        if d.user_id != user_id {
            anyhow::bail!("forbidden: device not owned by user");
        }
        d.display_name = name.clone();
        drop(state);
        self.persist()?;
        Ok(name)
    }

    async fn verify_mcp_access_token(&self, token: &str) -> anyhow::Result<McpCaller> {
        let mut map = HashMap::new();
        if let Ok(raw) = std::env::var("FINTETHER_MCP_TOKENS_JSON") {
            if let Ok(parsed) = serde_json::from_str::<HashMap<String, String>>(&raw) {
                map = parsed;
            }
        }
        if let Ok(single) = std::env::var("FINTETHER_MCP_ACCESS_TOKEN") {
            let uid =
                std::env::var("FINTETHER_MCP_USER_ID").unwrap_or_else(|_| "mcp-dev-user".into());
            if !single.is_empty() {
                map.insert(single, uid);
            }
        }
        let user_id = map
            .get(token)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("invalid mcp access token"))?;
        Ok(McpCaller {
            user_id,
            token_label: "mcp_access".into(),
        })
    }

    fn gateway_verifying_key(&self) -> VerifyingKey {
        self.gateway_signing.verifying_key()
    }
}

#[cfg(test)]
mod token_tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn minted_device_token_is_high_entropy_and_unique() {
        let mut seen = HashSet::new();
        for _ in 0..32 {
            let (raw, hash) = FileAuthority::mint_device_token();
            assert!(raw.starts_with("ft_dev_"));
            assert!(raw.len() >= 40, "raw len {}", raw.len());
            let suffix = raw.strip_prefix("ft_dev_").unwrap();
            assert_eq!(suffix.len(), 64, "expected 32-byte hex");
            assert!(suffix.chars().all(|c| c.is_ascii_hexdigit()));
            assert!(!hash.is_empty());
            assert!(seen.insert(raw));
        }
    }
}
