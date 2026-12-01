//! Optional gateway extension hooks (trait contracts only).
//!
//! The Standard gateway installs none of these. A process embedding the
//! owner gateway may install its own implementations through
//! `OwnerApp::install_operator_hooks`.

use async_trait::async_trait;
use fintether_protocol::Principal;
use std::sync::Arc;

/// Hooks consulted by the owner gateway when an embedding process installs them.
pub struct OperatorHooks {
    pub gateway_instance_id: String,
    pub connection_router: Arc<dyn ConnectionRouter>,
    pub rate_limiter: Arc<dyn RateLimiter>,
    pub notifications: Arc<dyn OwnerNotificationAdapter>,
}

/// Device session admission hook, called when a device connects and disconnects.
#[async_trait]
pub trait ConnectionRouter: Send + Sync {
    /// Returns `true` when this gateway process should accept the device session.
    async fn claim_device_session(
        &self,
        tenant_id: &str,
        device_id: &str,
        gateway_instance_id: &str,
    ) -> anyhow::Result<bool>;

    async fn release_device_session(&self, device_id: &str) -> anyhow::Result<()>;
}

/// Additional rate-limit check for selected owner actions.
#[async_trait]
pub trait RateLimiter: Send + Sync {
    async fn check(&self, tenant_id: &str, bucket: &str, limit: u32) -> anyhow::Result<()>;
}

/// Called when a new owner approval is pending.
#[async_trait]
pub trait OwnerNotificationAdapter: Send + Sync {
    async fn enqueue_approval_notification(
        &self,
        tenant_id: &str,
        owner: &Principal,
        request_id: &str,
        approval_url: &str,
        expires_at_ms: i64,
    ) -> anyhow::Result<()>;
}
