use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::tool::ToolIntent;

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct TaskScope {
    #[serde(default)]
    pub mandate_id: Option<String>,
    #[serde(default)]
    pub ticket_id: Option<String>,
    pub intent_max: ToolIntent,
    #[serde(default)]
    pub tools_allow: Vec<String>,
    #[serde(default)]
    pub paths_allow: Vec<String>,
    #[serde(default)]
    pub egress_allow: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct DelegateTaskParams {
    pub v: u32,
    pub call_id: String,
    pub bot: String,
    pub goal: String,
    pub scope: TaskScope,
    pub deadline_unix_ms: i64,
    #[serde(default)]
    pub max_steps: Option<u32>,
    /// Optional cloud-declared intent; when absent the device uses the bot tool's declared tier.
    #[serde(default)]
    pub caller_intent: Option<ToolIntent>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TaskProgressPhase {
    Accepted,
    AwaitingApproval,
    Running,
    Step,
    Finalizing,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct TaskProgress {
    pub call_id: String,
    pub seq: u64,
    pub phase: TaskProgressPhase,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub pct: Option<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    Succeeded,
    Failed,
    Denied,
    TimedOut,
    Cancelled,
    DeviceOffline,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct TaskResult {
    pub call_id: String,
    pub status: TaskStatus,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub outputs: Vec<Value>,
    #[serde(default)]
    pub local_audit_refs: Vec<String>,
    #[serde(default)]
    pub steps_n: Option<u32>,
}

/// Immediate MCP-style acceptance for async delegate_task.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct TaskAccepted {
    pub call_id: String,
    pub status: String,
}
