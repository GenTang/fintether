use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ToolIntent {
    Read,
    Write,
    Destructive,
    Human,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ToolDescriptor {
    pub name: String,
    pub description: String,
    pub intent: ToolIntent,
    #[serde(default)]
    pub input_schema: Value,
    /// Async tool: immediate acceptance; result via task envelopes / `get_task`.
    #[serde(default)]
    pub long_running: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ToolCallRequest {
    pub call_id: String,
    pub tool: String,
    pub arguments: Value,
    pub intent: ToolIntent,
    #[serde(default)]
    pub deadline_unix_ms: Option<i64>,
    #[serde(default)]
    pub tenant: Option<String>,
    #[serde(default)]
    pub caller_user_id: Option<String>,
    /// When set (delegate / MCP async), policy or approval denials emit `TaskResult`.
    #[serde(default)]
    pub report_task_on_deny: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ToolCallResponse {
    pub call_id: String,
    pub ok: bool,
    #[serde(default)]
    pub result: Option<Value>,
    #[serde(default)]
    pub error_code: Option<String>,
    #[serde(default)]
    pub error_message: Option<String>,
}
