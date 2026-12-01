use async_trait::async_trait;
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

pub use fintether_protocol::enroll::{EnrollRequest, EnrollResponse};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceRecord {
    pub device_id: String,
    pub user_id: String,
    pub public_key: VerifyingKey,
    pub enrolled_at_ms: i64,
    pub revoked: bool,
    pub display_name: String,
    pub platform: String,
}

#[derive(Debug, Clone)]
pub struct DeviceToken {
    pub device_id: String,
    pub user_id: String,
    pub expires_at_ms: i64,
    pub raw: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceSummary {
    pub device_id: String,
    pub user_id: String,
    pub enrolled_at_ms: i64,
    pub revoked: bool,
    pub display_name: String,
    pub platform: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_version: Option<String>,
}

#[derive(Debug, Clone)]
pub struct McpCaller {
    pub user_id: String,
    pub token_label: String,
}

#[async_trait]
pub trait Authority: Send + Sync {
    async fn mint_enrollment_code(&self, user_id: &str) -> anyhow::Result<String>;
    async fn enroll(&self, req: EnrollRequest) -> anyhow::Result<EnrollResponse>;
    async fn verify_device_token(&self, token: &str) -> anyhow::Result<DeviceToken>;
    async fn lookup_device_token_for_hello(&self, token: &str) -> anyhow::Result<DeviceToken>;
    async fn extend_device_token(&self, device_id: &str) -> anyhow::Result<()>;
    async fn device_public_key(&self, device_id: &str) -> anyhow::Result<VerifyingKey>;
    async fn revoke_device(&self, device_id: &str) -> anyhow::Result<()>;
    async fn device_connection_count(&self, device_id: &str) -> anyhow::Result<u64>;
    async fn set_device_connection_count(&self, device_id: &str, count: u64) -> anyhow::Result<()>;
    async fn device_user_id(&self, device_id: &str) -> anyhow::Result<String>;
    async fn device_is_revoked(&self, device_id: &str) -> anyhow::Result<bool>;
    async fn list_devices_for_user(&self, user_id: &str) -> anyhow::Result<Vec<DeviceSummary>>;
    /// Resolve `device_id` or per-user `display_name` to canonical `device_id`.
    async fn resolve_device_for_user(
        &self,
        user_id: &str,
        device_id_or_name: &str,
    ) -> anyhow::Result<String>;
    async fn rename_device(
        &self,
        user_id: &str,
        device_id: &str,
        display_name: &str,
    ) -> anyhow::Result<String>;
    async fn verify_mcp_access_token(&self, token: &str) -> anyhow::Result<McpCaller>;
    fn gateway_signing_key(&self) -> SigningKey;
    fn gateway_verifying_key(&self) -> VerifyingKey;
}

#[async_trait]
pub trait PresenceStore: Send + Sync {
    async fn mark_online(&self, device_id: &str, user_id: &str) -> anyhow::Result<()>;
    async fn refresh(&self, device_id: &str) -> anyhow::Result<()>;
    async fn mark_offline(&self, device_id: &str) -> anyhow::Result<()>;
    async fn is_online(&self, device_id: &str) -> anyhow::Result<bool>;
    async fn list_online(&self, user_id: Option<&str>) -> anyhow::Result<Vec<String>>;
}

#[async_trait]
pub trait Notifier: Send + Sync {
    async fn device_offline(&self, device_id: &str, call_id: &str) -> anyhow::Result<()>;
    async fn key_copied(&self, device_id: &str) -> anyhow::Result<()>;
    async fn duplicate_session_alert(&self, device_id: &str, user_id: &str) -> anyhow::Result<()>;
}

#[async_trait]
pub trait AuditSink: Send + Sync {
    async fn record_event(&self, kind: &str, fields: serde_json::Value) -> anyhow::Result<()>;
}
