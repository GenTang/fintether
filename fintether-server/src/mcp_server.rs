use std::sync::Arc;

use fintether_protocol::envelope::now_ms;
use fintether_protocol::task::TaskScope;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{
    CallToolResult, ContentBlock, Implementation, ProtocolVersion, ServerCapabilities, ServerConfig,
};
use rmcp::schemars::JsonSchema;
use rmcp::service::RequestContext;
use rmcp::tool;
use rmcp::tool_handler;
use rmcp::tool_router;
use rmcp::ErrorData as McpError;
use rmcp::{RoleServer, ServerHandler};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::gateway::Gateway;
use crate::mcp_auth::McpCallerExt;

#[derive(Clone)]
pub struct FintetherMcp {
    gateway: Arc<Gateway>,
}

impl FintetherMcp {
    pub fn new(gateway: Arc<Gateway>) -> Self {
        Self { gateway }
    }

    fn caller(ctx: &RequestContext<RoleServer>) -> Result<String, McpError> {
        ctx.extensions
            .get::<axum::http::request::Parts>()
            .and_then(|p| p.extensions.get::<McpCallerExt>())
            .map(|c| c.0.user_id.clone())
            .or_else(|| {
                ctx.extensions
                    .get::<McpCallerExt>()
                    .map(|c| c.0.user_id.clone())
            })
            .ok_or_else(|| McpError::invalid_request("missing MCP caller context", None))
    }

    fn tool_result_json(value: Value) -> Result<CallToolResult, McpError> {
        Ok(CallToolResult::success(vec![ContentBlock::text(
            serde_json::to_string_pretty(&value)
                .map_err(|e| McpError::internal_error(e.to_string(), None))?,
        )]))
    }

    fn tool_result_err(code: &str, message: &str) -> Result<CallToolResult, McpError> {
        Ok(CallToolResult::success(vec![ContentBlock::text(
            serde_json::json!({
                "ok": false,
                "error_code": code,
                "error_message": message,
            })
            .to_string(),
        )]))
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
struct CallDeviceToolArgs {
    device_id: String,
    tool: String,
    #[serde(default)]
    args: Value,
    #[serde(default = "default_intent")]
    intent: String,
}

fn default_intent() -> String {
    "read".into()
}

#[derive(Debug, Deserialize, JsonSchema)]
struct DelegateTaskArgs {
    device_id: String,
    bot: String,
    goal: String,
    /// Optional intent tier (`read`, `write`, `destructive`, `human`). Defaults to the bot's declared tier on the device.
    #[serde(default)]
    intent: Option<String>,
    #[serde(default)]
    scope: Option<Value>,
}

fn tool_intent_wire(i: fintether_protocol::tool::ToolIntent) -> &'static str {
    match i {
        fintether_protocol::tool::ToolIntent::Read => "read",
        fintether_protocol::tool::ToolIntent::Write => "write",
        fintether_protocol::tool::ToolIntent::Destructive => "destructive",
        fintether_protocol::tool::ToolIntent::Human => "human",
    }
}

fn parse_delegate_intent(s: &str) -> Option<fintether_protocol::tool::ToolIntent> {
    match s.to_ascii_lowercase().as_str() {
        "read" => Some(fintether_protocol::tool::ToolIntent::Read),
        "write" => Some(fintether_protocol::tool::ToolIntent::Write),
        "destructive" => Some(fintether_protocol::tool::ToolIntent::Destructive),
        "human" => Some(fintether_protocol::tool::ToolIntent::Human),
        _ => None,
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
struct GetTaskArgs {
    call_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct CancelTaskArgs {
    call_id: String,
}

#[tool_router]
impl FintetherMcp {
    #[tool(description = "List devices visible to this MCP caller with online state")]
    async fn list_devices(
        &self,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let user_id = Self::caller(&ctx)?;
        let router = self.gateway.router();
        let devices = router
            .authority
            .list_devices_for_user(&user_id)
            .await
            .map_err(|e| McpError::internal_error(e.to_string(), None))?;
        let mut out = Vec::new();
        for d in devices {
            if d.revoked {
                continue;
            }
            let online = router
                .presence
                .is_online(&d.device_id)
                .await
                .unwrap_or(false);
            let callable = online
                && self
                    .gateway
                    .state
                    .sessions
                    .lock()
                    .contains_key(&d.device_id);
            let policy_version = self
                .gateway
                .state
                .device_policy_version
                .lock()
                .get(&d.device_id)
                .cloned();
            out.push(json!({
                "device_id": d.device_id,
                "display_name": d.display_name,
                "platform": d.platform,
                "user_id": d.user_id,
                "online": online,
                "callable": callable,
                "enrolled_at_ms": d.enrolled_at_ms,
                "policy_version": policy_version,
            }));
        }
        Self::tool_result_json(json!({ "devices": out }))
    }

    #[tool(
        description = "Invoke a tool on a connected device (allowlist/tier/approval enforced on device)"
    )]
    async fn call_device_tool(
        &self,
        Parameters(args): Parameters<CallDeviceToolArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let user_id = Self::caller(&ctx)?;
        let call_id = ulid::Ulid::new().to_string();
        let router = self.gateway.router();
        let _ = router.register_task_caller(&call_id, &user_id, &args.device_id);
        match router
            .call_tool_for_user(
                &user_id,
                &args.device_id,
                &args.tool,
                args.args,
                &args.intent,
                call_id.clone(),
                None,
            )
            .await
        {
            Ok(v) => {
                let accepted = v.get("status").and_then(|s| s.as_str()) == Some("accepted");
                if !accepted {
                    router.release_task_caller(&call_id);
                }
                Self::tool_result_json(json!({ "ok": true, "result": v, "call_id": call_id }))
            }
            Err(e) => {
                router.release_task_caller(&call_id);
                let msg = e.to_string();
                let code = if msg.contains("device_offline") {
                    "device_offline"
                } else if msg.contains("forbidden") {
                    "forbidden"
                } else if msg.contains("timed out") {
                    "timed_out"
                } else {
                    "error"
                };
                Self::tool_result_err(code, &msg)
            }
        }
    }

    #[tool(description = "Delegate a task to a device bot; returns accepted + call_id immediately")]
    async fn delegate_task(
        &self,
        Parameters(args): Parameters<DelegateTaskArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let user_id = Self::caller(&ctx)?;
        let call_id = ulid::Ulid::new().to_string();
        let intent_max = args
            .intent
            .as_deref()
            .and_then(parse_delegate_intent)
            .unwrap_or(fintether_protocol::tool::ToolIntent::Read);
        let scope: TaskScope = if let Some(v) = args.scope {
            serde_json::from_value(v).unwrap_or_else(|_| TaskScope {
                mandate_id: None,
                ticket_id: None,
                intent_max,
                tools_allow: vec![args.bot.clone()],
                paths_allow: vec![],
                egress_allow: vec![],
            })
        } else {
            TaskScope {
                mandate_id: None,
                ticket_id: None,
                intent_max,
                tools_allow: vec![args.bot.clone()],
                paths_allow: vec![],
                egress_allow: vec![],
            }
        };
        let caller_intent = args.intent.as_deref().and_then(parse_delegate_intent);
        let mut arguments = json!({
            "v": 1,
            "call_id": call_id,
            "bot": args.bot,
            "goal": args.goal,
            "scope": scope,
            "deadline_unix_ms": now_ms() + 120_000,
        });
        if let Some(i) = caller_intent {
            arguments["caller_intent"] = serde_json::to_value(i).unwrap_or(Value::Null);
        }
        let router = self.gateway.router();
        let intent_wire = tool_intent_wire(intent_max);
        match router
            .call_tool_for_user(
                &user_id,
                &args.device_id,
                "delegate_task",
                arguments,
                intent_wire,
                call_id.clone(),
                None,
            )
            .await
        {
            Ok(v) => Self::tool_result_json(json!({
                "call_id": call_id,
                "accepted": v,
            })),
            Err(e) => Self::tool_result_err("error", &e.to_string()),
        }
    }

    #[tool(description = "Fetch async task status/result by call_id")]
    async fn get_task(
        &self,
        Parameters(args): Parameters<GetTaskArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let user_id = Self::caller(&ctx)?;
        let router = self.gateway.router();
        router
            .ensure_task_caller(&user_id, &args.call_id)
            .map_err(|e| McpError::invalid_request(e.to_string(), None))?;
        if router.task_device_for_call(&args.call_id).is_none() {
            return Self::tool_result_err("not_found", "task not found");
        }
        match router.get_task(&args.call_id) {
            Some(task) => Self::tool_result_json(serde_json::to_value(task).unwrap_or(json!({}))),
            None => {
                let registered = router.state.task_callers.lock().contains_key(&args.call_id);
                if registered {
                    Self::tool_result_json(json!({
                        "call_id": args.call_id,
                        "status": "accepted",
                    }))
                } else {
                    Self::tool_result_err("not_found", "task not found")
                }
            }
        }
    }

    #[tool(description = "Cancel an in-flight delegated task on a device by call_id")]
    async fn cancel_task(
        &self,
        Parameters(args): Parameters<CancelTaskArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let user_id = Self::caller(&ctx)?;
        let router = self.gateway.router();
        router
            .ensure_task_caller(&user_id, &args.call_id)
            .map_err(|e| McpError::invalid_request(e.to_string(), None))?;
        let device_id = router
            .task_device_for_call(&args.call_id)
            .ok_or_else(|| McpError::invalid_request("task not found", None))?;
        let cancel_id = ulid::Ulid::new().to_string();
        match router
            .call_tool_for_user(
                &user_id,
                &device_id,
                "cancel_task",
                json!({ "call_id": args.call_id }),
                "read",
                cancel_id,
                None,
            )
            .await
        {
            Ok(v) => Self::tool_result_json(json!({
                "call_id": args.call_id,
                "result": v,
            })),
            Err(e) => Self::tool_result_err("error", &e.to_string()),
        }
    }
}

#[tool_handler]
impl ServerHandler for FintetherMcp {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::from_build_env())
            .with_protocol_version(ProtocolVersion::V_2024_11_05)
            .with_instructions(
                "FinTether cloud MCP: list_devices, call_device_tool, delegate_task, get_task, cancel_task."
                    .to_string(),
            )
    }
}
