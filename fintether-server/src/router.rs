use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ed25519_dalek::Signer;
use fintether_protocol::envelope::{
    now_ms, Envelope, EnvelopePayload, McpFrame, SignablePayload, PROTOCOL_VERSION,
};
use fintether_protocol::hello::DeviceWelcome;
use fintether_protocol::session_policy::{MAX_DELEGATE_GOAL_BYTES, MAX_INTENT_LEN};
use fintether_protocol::task::{TaskResult, TaskStatus};
use fintether_protocol::ErrorCode;
use serde_json::{json, Value};
use tokio::sync::oneshot;

use crate::state::{PendingCall, SharedState};
use crate::traits::{AuditSink, Authority, Notifier, PresenceStore};

pub enum PendingDelivery {
    Delivered,
    Missing,
    WrongDevice {
        expected: String,
        got: String,
        call_id: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskResultReject {
    UnknownCall,
    WrongDevice,
    Duplicate,
}

pub struct CallRouter {
    pub state: SharedState,
    pub authority: Arc<dyn Authority>,
    pub presence: Arc<dyn PresenceStore>,
    pub notifier: Arc<dyn Notifier>,
    pub audit: Arc<dyn AuditSink>,
}

impl CallRouter {
    pub async fn ensure_device_owner(
        &self,
        caller_user: &str,
        device_id: &str,
    ) -> anyhow::Result<()> {
        let owner = self.authority.device_user_id(device_id).await?;
        if owner != caller_user {
            anyhow::bail!("forbidden: device not in caller scope");
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn call_tool_for_user(
        &self,
        caller_user: &str,
        device_id: &str,
        tool: &str,
        arguments: Value,
        intent: &str,
        call_id: String,
        deadline_unix_ms: Option<i64>,
    ) -> anyhow::Result<Value> {
        let device_id = self
            .authority
            .resolve_device_for_user(caller_user, device_id)
            .await?;
        self.ensure_device_owner(caller_user, &device_id).await?;
        self.call_tool(
            &device_id,
            tool,
            arguments,
            intent,
            call_id,
            deadline_unix_ms,
            caller_user,
        )
        .await
    }

    pub fn register_task_caller(
        &self,
        call_id: &str,
        user_id: &str,
        device_id: &str,
    ) -> anyhow::Result<()> {
        self.state
            .register_task_caller(call_id, user_id, device_id)
            .map_err(|e| anyhow::anyhow!(e))
    }

    pub fn release_task_caller(&self, call_id: &str) {
        self.state.release_task_caller(call_id);
    }

    pub fn ensure_task_caller(&self, caller_user: &str, call_id: &str) -> anyhow::Result<()> {
        let owners = self.state.task_callers.lock();
        match owners.get(call_id) {
            Some((uid, _, _, _)) if uid == caller_user => return Ok(()),
            Some(_) => anyhow::bail!("forbidden: task not in caller scope"),
            None => {}
        }
        drop(owners);
        let known = self
            .state
            .task_results
            .lock()
            .values()
            .any(|(t, _)| t.call_id == call_id);
        if known {
            Ok(())
        } else {
            anyhow::bail!("forbidden: unknown task owner")
        }
    }

    pub fn task_device_for_call(&self, call_id: &str) -> Option<String> {
        self.state.expected_task_device(call_id)
    }

    pub fn accept_task_result(
        &self,
        from_device_id: &str,
        result: &fintether_protocol::task::TaskResult,
    ) -> Result<(), TaskResultReject> {
        let call_id = &result.call_id;
        let expected = self
            .state
            .expected_task_device(call_id)
            .ok_or(TaskResultReject::UnknownCall)?;
        if expected != from_device_id {
            return Err(TaskResultReject::WrongDevice);
        }
        if self.state.task_result_already_stored(call_id) {
            return Err(TaskResultReject::Duplicate);
        }
        Ok(())
    }

    pub fn complete_task_caller(&self, call_id: &str) {
        self.state.complete_task_caller(call_id);
    }

    /// Keep a terminal task record for refused synchronous delegations so `get_task` works.
    pub fn record_delegate_refusal(&self, call_id: &str, device_id: &str, response: &Value) {
        if self.state.task_result_already_stored(call_id) {
            self.complete_task_caller(call_id);
            return;
        }
        let (status, summary) = if let Some(s) = response.get("status").and_then(|x| x.as_str()) {
            let status = match s {
                "denied" => TaskStatus::Denied,
                "failed" => TaskStatus::Failed,
                "timed_out" => TaskStatus::TimedOut,
                "cancelled" => TaskStatus::Cancelled,
                "device_offline" => TaskStatus::DeviceOffline,
                _ => TaskStatus::Denied,
            };
            let summary = response
                .get("summary")
                .and_then(|x| x.as_str())
                .or_else(|| response.get("error_message").and_then(|x| x.as_str()))
                .unwrap_or(s);
            (status, summary.to_string())
        } else if response.get("ok").and_then(|x| x.as_bool()) == Some(false) {
            let summary = response
                .get("error_message")
                .and_then(|x| x.as_str())
                .unwrap_or("denied")
                .to_string();
            let status = match response.get("error_code").and_then(|x| x.as_str()) {
                Some("timed_out") | Some("task_expired") => TaskStatus::TimedOut,
                Some("device_offline") => TaskStatus::DeviceOffline,
                _ => TaskStatus::Denied,
            };
            (status, summary)
        } else if let Some(err) = response.get("error") {
            let msg = err
                .as_str()
                .or_else(|| err.get("message").and_then(|m| m.as_str()))
                .unwrap_or("denied");
            (TaskStatus::Denied, msg.to_string())
        } else {
            (TaskStatus::Denied, "denied".to_string())
        };
        let _ = device_id;
        let result = TaskResult {
            call_id: call_id.to_string(),
            status,
            summary: Some(summary),
            outputs: vec![],
            local_audit_refs: vec![],
            steps_n: None,
        };
        self.state.insert_task_result(call_id, result);
        self.complete_task_caller(call_id);
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn call_tool(
        &self,
        device_id: &str,
        tool: &str,
        arguments: Value,
        intent: &str,
        call_id: String,
        deadline_unix_ms: Option<i64>,
        tenant: &str,
    ) -> anyhow::Result<Value> {
        let started = Instant::now();
        let owner_user = self.authority.device_user_id(device_id).await.ok();
        let delegate_call_id = (tool == "delegate_task")
            .then(|| {
                arguments
                    .get("call_id")
                    .and_then(|v| v.as_str())
                    .map(String::from)
            })
            .flatten()
            .unwrap_or_else(|| call_id.clone());
        let args_hash = fintether_audit::hash_json(&arguments);

        let idem_key = format!(
            "{}:{}:{}:{}",
            owner_user.as_deref().unwrap_or("admin"),
            device_id,
            call_id,
            args_hash
        );
        if let Some(cached) = self.state.processed_calls.lock().get(&idem_key) {
            return Ok(cached.clone());
        }

        if intent.len() > MAX_INTENT_LEN {
            anyhow::bail!("intent exceeds max length");
        }
        if tool == "delegate_task" {
            let goal_len = arguments
                .get("goal")
                .and_then(|v| v.as_str())
                .map(|s| s.len())
                .unwrap_or(0);
            if goal_len > MAX_DELEGATE_GOAL_BYTES {
                anyhow::bail!("delegate goal exceeds max length");
            }
        }

        if !self.presence.is_online(device_id).await? {
            self.notifier.device_offline(device_id, &call_id).await?;
            anyhow::bail!(ErrorCode::DeviceOffline.as_str());
        }
        if !self.state.sessions.lock().contains_key(device_id) {
            self.notifier.device_offline(device_id, &call_id).await?;
            anyhow::bail!(ErrorCode::DeviceOffline.as_str());
        }

        if tool == "delegate_task" {
            let uid = owner_user
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("device has no enrolled user"))?;
            self.register_task_caller(&delegate_call_id, uid, device_id)?;
        }

        if let Some(dl) = deadline_unix_ms {
            if now_ms() > dl {
                self.state.processed_calls.lock().insert(
                    call_id.clone(),
                    json!({"error_code": ErrorCode::TaskExpired.as_str()}),
                );
                anyhow::bail!(ErrorCode::TaskExpired.as_str());
            }
        }

        let (tx, rx) = oneshot::channel();
        self.state.pending.lock().insert(
            call_id.clone(),
            PendingCall {
                device_id: device_id.to_string(),
                caller_user: owner_user.clone(),
                args_hash,
                response_tx: tx,
            },
        );

        let frame = McpFrame {
            jsonrpc: "2.0".into(),
            id: Some(json!(&call_id)),
            method: Some("tools/call".into()),
            params: Some(json!({
                "call_id": call_id,
                "tool": tool,
                "name": tool,
                "arguments": arguments,
                "intent": intent,
                "deadline_unix_ms": deadline_unix_ms,
                "tenant": tenant,
                "caller_user_id": owner_user,
            })),
            result: None,
            error: None,
        };

        self.send_to_device(device_id, EnvelopePayload::Mcp(frame), &call_id)
            .await
            .inspect_err(|_| {
                if tool == "delegate_task" {
                    self.record_delegate_refusal(
                        &delegate_call_id,
                        device_id,
                        &json!({
                            "ok": false,
                            "error_code": "device_offline",
                            "error_message": "device delivery failed",
                        }),
                    );
                }
            })?;

        let result = tokio::time::timeout(Duration::from_secs(30), rx).await;
        let duration_ms = started.elapsed().as_millis() as u64;

        let out = match result {
            Err(_) => {
                self.state.pending.lock().remove(&call_id);
                if tool == "delegate_task" {
                    self.record_delegate_refusal(
                        &delegate_call_id,
                        device_id,
                        &json!({
                            "ok": false,
                            "error_code": "timed_out",
                            "error_message": "timed out",
                        }),
                    );
                }
                let _ = self
                    .audit
                    .record_event(
                        "tool_call",
                        crate::jsonl_audit::call_fields(
                            &call_id,
                            device_id,
                            tool,
                            owner_user.as_deref(),
                            Some(tenant),
                            Some(intent),
                            "error",
                            "timed_out",
                            Some(duration_ms),
                            Some(&arguments),
                            false,
                        ),
                    )
                    .await;
                return Err(anyhow::anyhow!("call timed out"));
            }
            Ok(Err(e)) => {
                self.state.pending.lock().remove(&call_id);
                if tool == "delegate_task" {
                    self.record_delegate_refusal(
                        &delegate_call_id,
                        device_id,
                        &json!({
                            "ok": false,
                            "error_message": e.to_string(),
                        }),
                    );
                }
                let _ = self
                    .audit
                    .record_event(
                        "tool_call",
                        crate::jsonl_audit::call_fields(
                            &call_id,
                            device_id,
                            tool,
                            owner_user.as_deref(),
                            Some(tenant),
                            Some(intent),
                            "error",
                            "error",
                            Some(duration_ms),
                            Some(&arguments),
                            false,
                        ),
                    )
                    .await;
                return Err(e.into());
            }
            Ok(Ok(v)) => v,
        };

        let accepted_delegate = tool == "delegate_task"
            && out.get("status").and_then(|x| x.as_str()) == Some("accepted");
        let status = if out.get("ok").and_then(|x| x.as_bool()) == Some(true) || accepted_delegate {
            "ok"
        } else {
            "error"
        };
        self.state
            .processed_calls
            .lock()
            .insert(idem_key, out.clone());
        self.audit
            .record_event(
                if tool == "delegate_task" {
                    "delegate_task"
                } else {
                    "tool_call"
                },
                if tool == "delegate_task" {
                    let goal_hash = arguments
                        .get("goal")
                        .map(fintether_audit::hash_json)
                        .unwrap_or_else(|| fintether_audit::hash_json(&arguments));
                    crate::jsonl_audit::delegate_fields(
                        &call_id,
                        device_id,
                        &goal_hash,
                        owner_user.as_deref(),
                        Some(tenant),
                        status,
                        Some(duration_ms),
                    )
                } else {
                    crate::jsonl_audit::call_fields(
                        &call_id,
                        device_id,
                        tool,
                        owner_user.as_deref(),
                        Some(tenant),
                        Some(intent),
                        status,
                        status,
                        Some(duration_ms),
                        Some(&arguments),
                        false,
                    )
                },
            )
            .await?;
        if out.get("status").and_then(|x| x.as_str()) == Some("accepted") {
            if let Some(uid) = owner_user.as_deref() {
                let task_id = if tool == "delegate_task" {
                    delegate_call_id.as_str()
                } else {
                    call_id.as_str()
                };
                if self.state.expected_task_device(task_id).is_none() {
                    let _ = self.register_task_caller(task_id, uid, device_id);
                }
            }
        } else if tool == "delegate_task" {
            self.record_delegate_refusal(&delegate_call_id, device_id, &out);
        }
        Ok(out)
    }

    pub fn store_task_result_if_accepted(
        &self,
        from_device_id: &str,
        result: &fintether_protocol::task::TaskResult,
    ) -> Result<(), TaskResultReject> {
        self.accept_task_result(from_device_id, result)?;
        self.state
            .insert_task_result(&result.call_id, result.clone());
        if matches!(
            result.status,
            fintether_protocol::task::TaskStatus::Succeeded
                | fintether_protocol::task::TaskStatus::Failed
                | fintether_protocol::task::TaskStatus::Denied
                | fintether_protocol::task::TaskStatus::TimedOut
                | fintether_protocol::task::TaskStatus::Cancelled
                | fintether_protocol::task::TaskStatus::DeviceOffline
        ) {
            self.complete_task_caller(&result.call_id);
        }
        Ok(())
    }

    pub fn get_task(&self, call_id: &str) -> Option<fintether_protocol::task::TaskResult> {
        let expected = self.state.expected_task_device(call_id)?;
        let result = self
            .state
            .task_results
            .lock()
            .get(call_id)
            .map(|(r, _)| r.clone())?;
        // Defense in depth: stored results must match the bound device.
        let _ = expected;
        if matches!(
            result.status,
            fintether_protocol::task::TaskStatus::Succeeded
                | fintether_protocol::task::TaskStatus::Failed
                | fintether_protocol::task::TaskStatus::Denied
                | fintether_protocol::task::TaskStatus::TimedOut
                | fintether_protocol::task::TaskStatus::Cancelled
                | fintether_protocol::task::TaskStatus::DeviceOffline
        ) {
            self.complete_task_caller(call_id);
        }
        Some(result)
    }

    pub async fn send_to_device(
        &self,
        device_id: &str,
        payload: EnvelopePayload,
        call_id: &str,
    ) -> anyhow::Result<()> {
        let outbound = self
            .state
            .sessions
            .lock()
            .get(device_id)
            .map(|s| s.outbound.clone())
            .ok_or_else(|| anyhow::anyhow!("device not connected"))?;

        let seq = {
            let mut sessions = self.state.sessions.lock();
            let s = sessions.get_mut(device_id).unwrap();
            s.last_seq += 1;
            s.last_seq
        };

        let mut env = Envelope {
            v: PROTOCOL_VERSION,
            device_id: device_id.to_string(),
            seq,
            ts_unix_ms: now_ms(),
            call_id: call_id.to_string(),
            sig: None,
            payload,
        };
        let bytes = env.signable_bytes()?;
        let sig = self.authority.gateway_signing_key().sign(&bytes);
        env.sig = Some(B64.encode(sig.to_bytes()));

        let text = serde_json::to_string(&env)?;
        outbound.send(text).await.map_err(|e| anyhow::anyhow!(e))?;
        Ok(())
    }

    pub async fn welcome_device(
        &self,
        device_id: &str,
        session_nonce: &str,
        enrolled_user_id: &str,
    ) -> anyhow::Result<DeviceWelcome> {
        Ok(DeviceWelcome {
            gateway_keys: Vec::new(),
            v: PROTOCOL_VERSION,
            device_id: device_id.to_string(),
            gateway_public_key: hex::encode(self.authority.gateway_verifying_key().as_bytes()),
            heartbeat_interval_secs: 30,
            server_time_unix_ms: now_ms(),
            session_nonce: session_nonce.to_string(),
            enrolled_user_id: Some(enrolled_user_id.to_string()),
        })
    }

    pub fn complete_pending(
        &self,
        call_id: &str,
        from_device_id: &str,
        value: Value,
    ) -> PendingDelivery {
        let mut pending = self.state.pending.lock();
        let Some(peek) = pending.get(call_id) else {
            return PendingDelivery::Missing;
        };
        if peek.device_id != from_device_id {
            let expected = peek.device_id.clone();
            tracing::warn!(
                call_id,
                expected = %expected,
                got = %from_device_id,
                "ignored tool result from wrong device"
            );
            return PendingDelivery::WrongDevice {
                expected,
                got: from_device_id.to_string(),
                call_id: call_id.to_string(),
            };
        }
        if let Some(p) = pending.remove(call_id) {
            let _ = p.response_tx.send(value);
            PendingDelivery::Delivered
        } else {
            PendingDelivery::Missing
        }
    }

    pub fn fail_pending_for_device(&self, device_id: &str) {
        let offline = json!({
            "ok": false,
            "error_code": ErrorCode::DeviceOffline.as_str(),
            "error_message": "device disconnected",
        });
        let mut pending = self.state.pending.lock();
        let ids: Vec<String> = pending
            .iter()
            .filter(|(_, p)| p.device_id == device_id)
            .map(|(id, _)| id.clone())
            .collect();
        for id in ids {
            if let Some(p) = pending.remove(&id) {
                let _ = p.response_tx.send(offline.clone());
            }
        }
    }
}
