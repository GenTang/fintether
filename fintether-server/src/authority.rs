use std::collections::HashMap;
use std::time::Duration;

use async_trait::async_trait;
use ed25519_dalek::{SigningKey, VerifyingKey};
use fintether_protocol::envelope::now_ms;
use fintether_protocol::keys::device_id_from_public;
use parking_lot::Mutex;
use rand::Rng;

use crate::device_names::{enroll_display_name, resolve_device_ref};
use crate::security::{constant_time_eq, hash_device_token};
use crate::traits::{
    Authority, DeviceRecord, DeviceSummary, DeviceToken, EnrollRequest, EnrollResponse, McpCaller,
};
use fintether_protocol::device_name::validate_display_name;

fn mint_device_token() -> (String, String) {
    let secret: [u8; 32] = rand::random();
    let raw = format!("ft_dev_{}", hex::encode(secret));
    let hash = hash_device_token(&raw);
    (raw, hash)
}

const TOKEN_TTL: Duration = Duration::from_secs(600);

pub struct DevAuthority {
    gateway_signing: SigningKey,
    codes: Mutex<HashMap<String, String>>, // code -> user_id
    devices: Mutex<HashMap<String, DeviceRecord>>,
    tokens: Mutex<HashMap<String, DeviceToken>>, // raw token -> DeviceToken
    by_device: Mutex<HashMap<String, String>>,   // device_id -> token raw
    connection_counts: Mutex<HashMap<String, u64>>,
    mcp_tokens: Mutex<HashMap<String, String>>, // bearer -> user_id
}

impl DevAuthority {
    pub fn new(gateway_signing: SigningKey) -> Self {
        let mut mcp_tokens = HashMap::new();
        if let Ok(raw) = std::env::var("FINTETHER_MCP_TOKENS_JSON") {
            if let Ok(map) = serde_json::from_str::<HashMap<String, String>>(&raw) {
                mcp_tokens = map;
            }
        }
        if let Ok(single) = std::env::var("FINTETHER_MCP_ACCESS_TOKEN") {
            let uid =
                std::env::var("FINTETHER_MCP_USER_ID").unwrap_or_else(|_| "mcp-dev-user".into());
            if !single.is_empty() {
                mcp_tokens.insert(single, uid);
            }
        }
        Self {
            gateway_signing,
            codes: Mutex::new(HashMap::new()),
            devices: Mutex::new(HashMap::new()),
            tokens: Mutex::new(HashMap::new()),
            by_device: Mutex::new(HashMap::new()),
            connection_counts: Mutex::new(HashMap::new()),
            mcp_tokens: Mutex::new(mcp_tokens),
        }
    }

    fn lookup_token(
        &self,
        token: &str,
        reject_revoked: bool,
    ) -> anyhow::Result<(DeviceToken, bool)> {
        let hash = hash_device_token(token);
        let t = self
            .tokens
            .lock()
            .get(&hash)
            .cloned()
            .or_else(|| {
                self.tokens
                    .lock()
                    .values()
                    .find(|t| constant_time_eq(t.raw.as_bytes(), token.as_bytes()))
                    .cloned()
            })
            .ok_or_else(|| anyhow::anyhow!("unknown token"))?;
        let expired = t.expires_at_ms < now_ms();
        if reject_revoked {
            if let Some(d) = self.devices.lock().get(&t.device_id) {
                if d.revoked {
                    anyhow::bail!("device revoked");
                }
            }
        }
        Ok((t, expired))
    }
}

#[async_trait]
impl Authority for DevAuthority {
    async fn mint_enrollment_code(&self, user_id: &str) -> anyhow::Result<String> {
        let code: String = rand::thread_rng()
            .sample_iter(&rand::distributions::Alphanumeric)
            .take(16)
            .map(char::from)
            .collect();
        self.codes.lock().insert(code.clone(), user_id.to_string());
        Ok(code)
    }

    async fn enroll(&self, req: EnrollRequest) -> anyhow::Result<EnrollResponse> {
        let user_id = self
            .codes
            .lock()
            .remove(&req.one_time_code)
            .ok_or_else(|| anyhow::anyhow!("invalid or expired enrollment code"))?;
        let pk_bytes = hex::decode(&req.public_key_hex)?;
        let arr: [u8; 32] = pk_bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("bad public key length"))?;
        let pk = VerifyingKey::from_bytes(&arr)?;
        let device_id = device_id_from_public(&pk);
        if let Some(existing) = self.devices.lock().get(&device_id) {
            if existing.revoked {
                anyhow::bail!("device permanently revoked");
            }
        }
        let taken: std::collections::HashSet<String> = self
            .devices
            .lock()
            .values()
            .filter(|d| d.user_id == user_id)
            .map(|d| d.display_name.clone())
            .collect();
        let display_name = enroll_display_name(req.display_name.clone(), &taken)?;
        self.devices.lock().insert(
            device_id.clone(),
            DeviceRecord {
                device_id: device_id.clone(),
                user_id: user_id.clone(),
                public_key: pk,
                enrolled_at_ms: now_ms(),
                revoked: false,
                display_name: display_name.clone(),
                platform: req.platform.clone(),
            },
        );
        let (raw, hash) = mint_device_token();
        let token = DeviceToken {
            device_id: device_id.clone(),
            user_id,
            expires_at_ms: now_ms() + TOKEN_TTL.as_millis() as i64,
            raw: raw.clone(),
        };
        self.tokens.lock().insert(hash.clone(), token.clone());
        self.by_device.lock().insert(device_id.clone(), hash);
        Ok(EnrollResponse {
            device_id,
            device_token: raw,
            gateway_public_key: hex::encode(self.gateway_verifying_key().as_bytes()),
            display_name,
        })
    }

    async fn device_public_key(&self, device_id: &str) -> anyhow::Result<VerifyingKey> {
        let d = self
            .devices
            .lock()
            .get(device_id)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("unknown device"))?;
        Ok(d.public_key)
    }

    async fn extend_device_token(&self, device_id: &str) -> anyhow::Result<()> {
        let raw = self
            .by_device
            .lock()
            .get(device_id)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("unknown device"))?;
        if let Some(t) = self.tokens.lock().get_mut(&raw) {
            t.expires_at_ms = now_ms() + TOKEN_TTL.as_millis() as i64;
        }
        Ok(())
    }

    async fn verify_device_token(&self, token: &str) -> anyhow::Result<DeviceToken> {
        let (t, expired) = self.lookup_token(token, true)?;
        if expired {
            anyhow::bail!("token expired");
        }
        Ok(t)
    }

    async fn lookup_device_token_for_hello(&self, token: &str) -> anyhow::Result<DeviceToken> {
        let (t, _) = self.lookup_token(token, false)?;
        Ok(t)
    }

    async fn revoke_device(&self, device_id: &str) -> anyhow::Result<()> {
        if let Some(d) = self.devices.lock().get_mut(device_id) {
            d.revoked = true;
        }
        Ok(())
    }

    async fn device_connection_count(&self, device_id: &str) -> anyhow::Result<u64> {
        Ok(*self.connection_counts.lock().get(device_id).unwrap_or(&0))
    }

    async fn set_device_connection_count(&self, device_id: &str, count: u64) -> anyhow::Result<()> {
        let mut counts = self.connection_counts.lock();
        let seen = counts.entry(device_id.to_string()).or_insert(0);
        *seen = (*seen).max(count);
        Ok(())
    }

    async fn device_user_id(&self, device_id: &str) -> anyhow::Result<String> {
        let d = self
            .devices
            .lock()
            .get(device_id)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("unknown device"))?;
        Ok(d.user_id)
    }

    async fn device_is_revoked(&self, device_id: &str) -> anyhow::Result<bool> {
        Ok(self
            .devices
            .lock()
            .get(device_id)
            .map(|d| d.revoked)
            .unwrap_or(false))
    }

    async fn list_devices_for_user(&self, user_id: &str) -> anyhow::Result<Vec<DeviceSummary>> {
        Ok(self
            .devices
            .lock()
            .values()
            .filter(|d| d.user_id == user_id)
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
        let conflict = self.devices.lock().values().any(|d| {
            d.user_id == user_id
                && !d.revoked
                && d.device_id != canonical
                && d.display_name.eq_ignore_ascii_case(&name)
        });
        if conflict {
            anyhow::bail!("display_name already in use");
        }
        {
            let mut devices = self.devices.lock();
            let d = devices
                .get_mut(&canonical)
                .ok_or_else(|| anyhow::anyhow!("unknown device"))?;
            if d.user_id != user_id {
                anyhow::bail!("forbidden: device not owned by user");
            }
            d.display_name = name.clone();
        }
        Ok(name)
    }

    async fn verify_mcp_access_token(&self, token: &str) -> anyhow::Result<McpCaller> {
        let user_id = self
            .mcp_tokens
            .lock()
            .get(token)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("invalid mcp access token"))?;
        Ok(McpCaller {
            user_id,
            token_label: "mcp_access".into(),
        })
    }

    fn gateway_signing_key(&self) -> SigningKey {
        self.gateway_signing.clone()
    }

    fn gateway_verifying_key(&self) -> VerifyingKey {
        self.gateway_signing.verifying_key()
    }
}
