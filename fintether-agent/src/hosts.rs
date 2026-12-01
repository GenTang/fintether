use std::sync::Arc;

use async_trait::async_trait;
use fintether_protocol::task::{TaskProgress, TaskResult};
use fintether_protocol::tool::{ToolCallRequest, ToolDescriptor};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalDecision {
    Approved,
    Denied,
    TimedOut,
}

#[derive(Debug, Clone)]
pub struct BotTask {
    pub call_id: String,
    pub bot: String,
    pub goal: String,
    pub scope: fintether_protocol::task::TaskScope,
    pub deadline_unix_ms: i64,
}

#[derive(Debug, Clone)]
pub struct AuditRecord {
    pub call_id: String,
    pub kind: String,
    pub args_hash: String,
    pub result_hash: Option<String>,
    pub decision: String,
    pub tool: Option<String>,
    pub intent: Option<String>,
    pub path: Option<String>,
    pub tenant: Option<String>,
    pub detail: Option<String>,
    pub exit_code: Option<i32>,
    pub output_bytes: Option<u64>,
    pub duration_ms: Option<u64>,
    pub timed_out: Option<bool>,
    pub resolved_command: Option<String>,
    pub execution_backend: Option<String>,
    pub policy_digest: Option<String>,
    pub selected_backend: Option<String>,
}

impl AuditRecord {
    pub fn decision(
        call_id: impl Into<String>,
        kind: impl Into<String>,
        decision: impl Into<String>,
    ) -> Self {
        Self::base(call_id, kind, decision)
    }

    pub fn base(
        call_id: impl Into<String>,
        kind: impl Into<String>,
        decision: impl Into<String>,
    ) -> Self {
        Self {
            call_id: call_id.into(),
            kind: kind.into(),
            args_hash: String::new(),
            result_hash: None,
            decision: decision.into(),
            tool: None,
            intent: None,
            path: None,
            tenant: None,
            detail: None,
            exit_code: None,
            output_bytes: None,
            duration_ms: None,
            timed_out: None,
            resolved_command: None,
            execution_backend: None,
            policy_digest: None,
            selected_backend: None,
        }
    }
}

pub trait ApprovalDetail: Send + Sync {
    fn approval_summary(
        &self,
        request: &fintether_protocol::tool::ToolCallRequest,
    ) -> Option<String>;

    /// Resolved argv for approval UI (declared command tools).
    fn resolved_invocation(
        &self,
        request: &fintether_protocol::tool::ToolCallRequest,
    ) -> Option<String> {
        let _ = request;
        None
    }
}

#[async_trait]
pub trait ToolProvider: Send + Sync {
    async fn list_tools(&self) -> anyhow::Result<Vec<ToolDescriptor>>;
    async fn call_tool(
        &self,
        request: &ToolCallRequest,
        cancel: tokio::sync::watch::Receiver<bool>,
    ) -> anyhow::Result<Value>;
}

#[async_trait]
pub trait BotRunner: Send + Sync {
    async fn list_bots(&self) -> anyhow::Result<Vec<String>>;
    async fn run_task(
        &self,
        task: BotTask,
        progress: Arc<dyn Fn(TaskProgress) + Send + Sync>,
        cancel: tokio::sync::watch::Receiver<bool>,
    ) -> anyhow::Result<TaskResult>;
}

#[async_trait]
pub trait ApprovalUi: Send + Sync {
    /// Non-interactive local deny gate, checked for EVERY ToolCallRequest effective intent,
    /// including reads, before any prompt or execution. `true` is not approval:
    /// ordinary intent/allowlist/root/backend checks and request() still apply.
    /// UI-only legacy hosts have no local policy; this is not governance.
    fn permits_intent(&self, _intent: fintether_protocol::tool::ToolIntent) -> bool {
        true
    }

    async fn request(
        &self,
        call_id: &str,
        summary: &str,
        intent: fintether_protocol::tool::ToolIntent,
        deadline_unix_ms: i64,
    ) -> ApprovalDecision;
}

#[async_trait]
pub trait KeyStore: Send + Sync {
    fn public_key(&self) -> ed25519_dalek::VerifyingKey;
    fn sign(&self, bytes: &[u8]) -> Vec<u8>;
}

#[async_trait]
pub trait AuditSink: Send + Sync {
    async fn append(&self, record: AuditRecord) -> anyhow::Result<String>;
}

#[async_trait]
pub trait PolicySource: Send + Sync {
    async fn policy_version(&self) -> anyhow::Result<Option<String>>;
    async fn allowed_tools(&self) -> anyhow::Result<Vec<String>>;
}

/// Optional hook to list bot names for `delegate_task` (long-running declared tools).
#[async_trait]
pub trait DelegateCatalog: Send + Sync {
    async fn list_delegate_targets(&self) -> anyhow::Result<Vec<String>>;
    async fn run_delegate(
        &self,
        call_id: &str,
        bot: &str,
        goal: &str,
        deadline_unix_ms: i64,
        cancel: tokio::sync::watch::Receiver<bool>,
    ) -> anyhow::Result<TaskResult>;
}
