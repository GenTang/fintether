use async_trait::async_trait;

use fintether_agent::hosts::PolicySource;

use crate::declared_tools::CompositeToolProvider;
use crate::reloading_policy::ReloadingPolicyApproval;

pub struct DevicePolicySource {
    pub approval: std::sync::Arc<ReloadingPolicyApproval>,
    pub composite: Option<std::sync::Arc<CompositeToolProvider>>,
    pub fallback_tools: Vec<String>,
}

#[async_trait]
impl PolicySource for DevicePolicySource {
    async fn policy_version(&self) -> anyhow::Result<Option<String>> {
        let policy = self.approval.policy_version();
        let version = if let Some(c) = &self.composite {
            format!("{policy}:{}", c.tools_version())
        } else {
            policy
        };
        Ok(Some(version))
    }

    async fn allowed_tools(&self) -> anyhow::Result<Vec<String>> {
        Ok(if let Some(c) = &self.composite {
            c.tool_names()
        } else {
            self.fallback_tools.clone()
        })
    }
}
