use async_trait::async_trait;

use crate::hosts::PolicySource;

/// Static allowlist when no PolicySource is configured.
pub struct StaticAllowlist {
    pub tools: Vec<String>,
    pub version: Option<String>,
}

#[async_trait]
impl PolicySource for StaticAllowlist {
    async fn policy_version(&self) -> anyhow::Result<Option<String>> {
        Ok(self.version.clone())
    }

    async fn allowed_tools(&self) -> anyhow::Result<Vec<String>> {
        Ok(self.tools.clone())
    }
}
