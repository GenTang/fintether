use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{json, Value};

use fintether_audit::{hash_json, ChainedJsonl, JsonlOptions};

use crate::traits::AuditSink;

pub struct JsonlGatewayAudit {
    chain: Arc<ChainedJsonl>,
}

impl JsonlGatewayAudit {
    pub fn open(path: PathBuf, opts: JsonlOptions) -> anyhow::Result<Self> {
        Ok(Self {
            chain: Arc::new(ChainedJsonl::open(path, opts)?),
        })
    }

    pub fn chain(&self) -> Arc<ChainedJsonl> {
        self.chain.clone()
    }
}

#[async_trait]
impl AuditSink for JsonlGatewayAudit {
    async fn record_event(&self, kind: &str, fields: Value) -> anyhow::Result<()> {
        self.chain.append(kind, fields)?;
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
pub fn call_fields(
    call_id: &str,
    device_id: &str,
    tool: &str,
    user_id: Option<&str>,
    tenant: Option<&str>,
    tier: Option<&str>,
    decision: &str,
    status: &str,
    duration_ms: Option<u64>,
    args: Option<&Value>,
    capture_redacted: bool,
) -> Value {
    let mut fields = json!({
        "call_id": call_id,
        "device_id": device_id,
        "tool": tool,
        "decision": decision,
        "status": status,
    });
    if let Some(u) = user_id {
        fields["user_id"] = json!(u);
    }
    if let Some(t) = tenant {
        fields["tenant"] = json!(t);
    }
    if let Some(tier) = tier {
        fields["tier"] = json!(tier);
    }
    if let Some(ms) = duration_ms {
        fields["duration_ms"] = json!(ms);
    }
    if let Some(a) = args {
        fields["args_hash"] = json!(hash_json(a));
        if capture_redacted {
            if let Ok(s) = std::env::var("FINTETHER_AUDIT_CAPTURE_REDACTED") {
                if s == "1" {
                    fields["args_redacted"] = a.clone();
                }
            }
        }
    }
    fields
}

pub fn event(kind: &str, fields: serde_json::Value) -> (String, serde_json::Value) {
    (kind.to_string(), fields)
}

pub fn delegate_fields(
    call_id: &str,
    device_id: &str,
    goal_hash: &str,
    user_id: Option<&str>,
    tenant: Option<&str>,
    status: &str,
    duration_ms: Option<u64>,
) -> Value {
    let mut fields = json!({
        "call_id": call_id,
        "device_id": device_id,
        "tool": "delegate_task",
        "goal_hash": goal_hash,
        "decision": status,
        "status": status,
    });
    if let Some(u) = user_id {
        fields["user_id"] = json!(u);
    }
    if let Some(t) = tenant {
        fields["tenant"] = json!(t);
    }
    if let Some(ms) = duration_ms {
        fields["duration_ms"] = json!(ms);
    }
    fields
}
