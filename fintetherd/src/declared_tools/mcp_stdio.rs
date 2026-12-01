use std::collections::HashMap;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;

use super::config::ToolDecl;
use crate::finsafe::{policy_for_mcp_server, FinSafeInvoker, FinSafeRunRequest, PolicyRoots};
use fintether_audit::append_sidecar_jsonl;
use std::time::Duration;

pub(crate) fn audit_mcp_event(
    server: &str,
    decision: &str,
    detail: &str,
    policy_digest: Option<&str>,
) {
    let Ok(path) = std::env::var("FINTETHER_AUDIT_LOG") else {
        return;
    };
    let mut line = serde_json::json!({
        "kind": "mcp_stdio_finsafe",
        "decision": decision,
        "server": server,
        "detail": detail,
        "ts_unix_ms": fintether_protocol::envelope::now_ms(),
    });
    if let Some(d) = policy_digest {
        line["policy_digest"] = json!(d);
    }
    let _ = append_sidecar_jsonl(std::path::Path::new(&path), &line);
}

fn audit_rejected_mcp_tool_name(server: &str, tool: &str, reason: &str) {
    let Ok(path) = std::env::var("FINTETHER_AUDIT_LOG") else {
        return;
    };
    let line = serde_json::json!({
        "kind": "mcp_tool_name_rejected",
        "decision": "rejected",
        "tool": tool,
        "detail": reason,
        "server": server,
        "ts_unix_ms": fintether_protocol::envelope::now_ms(),
    });
    let _ = append_sidecar_jsonl(std::path::Path::new(&path), &line);
}

pub struct McpSession {
    prefix: String,
    child: Mutex<Option<Child>>,
    stdin: Mutex<Option<tokio::process::ChildStdin>>,
    pending: Mutex<HashMap<u64, tokio::sync::oneshot::Sender<Value>>>,
    next_id: AtomicU64,
    decl: ToolDecl,
    tools: Mutex<Vec<McpToolEntry>>,
    spawn_meta: Mutex<McpSpawnMeta>,
    finsafe: Option<Arc<dyn FinSafeInvoker>>,
    roots: Option<PolicyRoots>,
}

#[derive(Clone, Default)]
pub(crate) struct McpSpawnMeta {
    pub policy_digest: Option<String>,
    pub executed_via_finsafe: bool,
    pub resolved_spawn_command: Option<String>,
}

impl McpSession {
    pub async fn spawn_exec_meta(&self) -> McpSpawnMeta {
        self.spawn_meta.lock().await.clone()
    }
}

#[derive(Clone)]
pub struct McpToolEntry {
    pub full_name: String,
    pub mcp_name: String,
    pub description: String,
    pub input_schema: Value,
    pub intent: fintether_protocol::tool::ToolIntent,
}

async fn mcp_child_stderr_tail(child: &mut Child, max_bytes: usize) -> String {
    let Some(mut stderr) = child.stderr.take() else {
        return String::new();
    };
    let mut buf = vec![0u8; max_bytes];
    let n = stderr.read(&mut buf).await.unwrap_or(0);
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

async fn child_exited_before_mcp_init(child: &mut Child) -> Option<std::process::ExitStatus> {
    child.try_wait().ok().flatten()
}

async fn spawn_mcp_child(
    decl: &ToolDecl,
    finsafe: Option<&Arc<dyn FinSafeInvoker>>,
    roots: Option<&PolicyRoots>,
) -> anyhow::Result<(
    Child,
    Option<tokio::process::ChildStdin>,
    Option<String>,
    bool,
    Option<String>,
)> {
    if let Some(inv) = finsafe {
        let roots =
            roots.ok_or_else(|| anyhow::anyhow!("mcp_stdio finsafe spawn missing policy roots"))?;
        let policy = policy_for_mcp_server(roots, decl);
        let req = FinSafeRunRequest {
            program: decl.command.clone(),
            argv: decl.args_template.clone(),
            cwd: decl.cwd.as_ref().map(Into::into),
            env: decl
                .env
                .iter()
                .map(|p| (p.key.clone(), p.value.clone()))
                .collect(),
            policy,
            policy_name: format!("mcp-{}", decl.name),
            timeout: Duration::from_secs(decl.timeout_secs.max(1)),
            max_output_bytes: decl.max_output_bytes.max(1024),
        };
        match inv.spawn_stdio(req).await {
            Ok(mut spawned) => {
                let stdin = spawned.child.stdin.take();
                return Ok((
                    spawned.child,
                    stdin,
                    Some(spawned.policy_digest),
                    true,
                    Some(spawned.resolved_command),
                ));
            }
            Err(e) => {
                audit_mcp_event(&decl.name, "denied", &format!("{e:#}"), None);
                anyhow::bail!(
                    "mcp_stdio {} refused under finsafe backend: {e:#} (will not run unsandboxed)",
                    decl.name
                );
            }
        }
    }
    let mut cmd = Command::new(&decl.command);
    cmd.args(&decl.args_template);
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    cmd.env_clear();
    for pair in &decl.env {
        cmd.env(&pair.key, &pair.value);
    }
    #[cfg(unix)]
    {
        unsafe {
            cmd.pre_exec(|| {
                libc::setpgid(0, 0);
                Ok(())
            });
        }
    }
    let mut child = cmd.spawn()?;
    let stdin = child.stdin.take();
    Ok((child, stdin, None, false, None))
}

impl McpSession {
    pub fn server_name(&self) -> &str {
        &self.prefix
    }

    pub async fn spawn(
        decl: &ToolDecl,
        finsafe: Option<&Arc<dyn FinSafeInvoker>>,
        roots: &PolicyRoots,
    ) -> anyhow::Result<Arc<Self>> {
        let (mut child, stdin, policy_digest, executed_via_finsafe, resolved_spawn_command) =
            spawn_mcp_child(decl, finsafe, Some(roots)).await?;
        if let Some(status) = child_exited_before_mcp_init(&mut child).await {
            let stderr_tail = mcp_child_stderr_tail(&mut child, 1024).await;
            let detail = format!(
                "mcp server exited before initialize ({}); stderr_tail={stderr_tail}",
                status
            );
            audit_mcp_event(&decl.name, "denied", &detail, policy_digest.as_deref());
            anyhow::bail!("{detail}");
        }
        let stdout = child.stdout.take().expect("stdout");
        let finsafe_clone = finsafe.cloned();
        let roots_clone = finsafe.is_some().then(|| roots.clone());
        let this = Arc::new(Self {
            prefix: decl.name.clone(),
            child: Mutex::new(Some(child)),
            stdin: Mutex::new(stdin),
            pending: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
            decl: decl.clone(),
            tools: Mutex::new(vec![]),
            spawn_meta: Mutex::new(McpSpawnMeta {
                policy_digest,
                executed_via_finsafe,
                resolved_spawn_command,
            }),
            finsafe: finsafe_clone,
            roots: roots_clone,
        });
        this.spawn_reader(stdout);
        if let Err(e) = this.initialize().await {
            let mut guard = this.child.lock().await;
            let detail = if let Some(ref mut c) = *guard {
                let stderr_tail = mcp_child_stderr_tail(c, 1024).await;
                format!("{e:#}; stderr_tail={stderr_tail}")
            } else {
                format!("{e:#}")
            };
            audit_mcp_event(
                &decl.name,
                "denied",
                &detail,
                this.spawn_meta.lock().await.policy_digest.as_deref(),
            );
            return Err(e.context(detail));
        }
        this.refresh_tools().await?;
        Ok(this)
    }

    fn spawn_reader(self: &Arc<Self>, stdout: tokio::process::ChildStdout) {
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut reader = BufReader::new(stdout);
            loop {
                let mut len_line = String::new();
                if reader.read_line(&mut len_line).await.unwrap_or(0) == 0 {
                    break;
                }
                if !len_line.to_ascii_lowercase().starts_with("content-length:") {
                    continue;
                }
                let len: usize = len_line
                    .split(':')
                    .nth(1)
                    .and_then(|s| s.trim().parse().ok())
                    .unwrap_or(0);
                let mut hdr = String::new();
                let _ = reader.read_line(&mut hdr).await;
                let mut body = vec![0u8; len];
                if reader.read_exact(&mut body).await.is_err() {
                    break;
                }
                let Ok(msg) = serde_json::from_slice::<Value>(&body) else {
                    continue;
                };
                let Some(this) = weak.upgrade() else {
                    break;
                };
                if let Some(id) = msg.get("id").and_then(|v| v.as_u64()) {
                    let tx = this.pending.lock().await.remove(&id);
                    if let Some(tx) = tx {
                        let _ = tx.send(msg);
                    }
                }
            }
        });
    }

    async fn request(self: &Arc<Self>, method: &str, params: Value) -> anyhow::Result<Value> {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.pending.lock().await.insert(id, tx);
        let frame = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        self.write_frame(&frame).await?;
        let call_timeout = std::time::Duration::from_secs(self.decl.timeout_secs.max(1));
        let resp = tokio::time::timeout(call_timeout, rx).await??;
        if let Some(err) = resp.get("error") {
            anyhow::bail!("mcp error: {err}");
        }
        Ok(resp.get("result").cloned().unwrap_or(Value::Null))
    }

    async fn write_frame(self: &Arc<Self>, v: &Value) -> anyhow::Result<()> {
        let body = serde_json::to_vec(v)?;
        let header = format!("Content-Length: {}\r\n\r\n", body.len());
        let mut stdin = self.stdin.lock().await;
        if let Some(s) = stdin.as_mut() {
            s.write_all(header.as_bytes()).await?;
            s.write_all(&body).await?;
            s.flush().await?;
        }
        Ok(())
    }

    async fn initialize(self: &Arc<Self>) -> anyhow::Result<()> {
        let init = tokio::time::timeout(std::time::Duration::from_secs(15), async {
            self.request(
                "initialize",
                json!({
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "fintetherd", "version": "0.1.0"},
                }),
            )
            .await
        })
        .await
        .map_err(|_| anyhow::anyhow!("mcp initialize timed out"))??;
        let _ = init;
        self.write_frame(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
        }))
        .await?;
        Ok(())
    }

    pub async fn refresh_tools(self: &Arc<Self>) -> anyhow::Result<()> {
        let result = self.request("tools/list", json!({})).await?;
        let tools = result
            .get("tools")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let mut out = Vec::new();
        for t in tools {
            let name = t
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if let Err(e) = super::config::validate_mcp_advertised_name(&name) {
                let reason = format!("{e:#}");
                tracing::warn!(
                    server = %self.prefix,
                    tool = %name,
                    "rejecting mcp advertised tool: {reason}"
                );
                audit_rejected_mcp_tool_name(&self.prefix, &name, &reason);
                continue;
            }
            if !decl_matches(&self.decl, &name) {
                continue;
            }
            let full = format!("{}.{}", self.prefix, name);
            out.push(McpToolEntry {
                full_name: full,
                mcp_name: name,
                description: t
                    .get("description")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                input_schema: t.get("inputSchema").cloned().unwrap_or(json!({})),
                intent: self.decl.intent,
            });
        }
        *self.tools.lock().await = out;
        Ok(())
    }

    pub async fn list_tools(&self) -> Vec<McpToolEntry> {
        self.tools.lock().await.clone()
    }

    pub async fn is_alive(&self) -> bool {
        let mut child = self.child.lock().await;
        match child.as_mut() {
            Some(c) => matches!(c.try_wait(), Ok(None)),
            None => false,
        }
    }

    pub async fn respawn(self: &Arc<Self>) -> anyhow::Result<()> {
        self.kill().await;
        let (mut child, stdin, digest, executed, resolved) =
            spawn_mcp_child(&self.decl, self.finsafe.as_ref(), self.roots.as_ref()).await?;
        *self.spawn_meta.lock().await = McpSpawnMeta {
            policy_digest: digest,
            executed_via_finsafe: executed,
            resolved_spawn_command: resolved,
        };
        let stdout = child.stdout.take().expect("stdout");
        *self.child.lock().await = Some(child);
        *self.stdin.lock().await = stdin;
        self.spawn_reader(stdout);
        self.initialize().await?;
        self.refresh_tools().await?;
        Ok(())
    }

    pub async fn call_tool(
        self: &Arc<Self>,
        mcp_name: &str,
        arguments: Value,
    ) -> anyhow::Result<Value> {
        let result = self
            .request(
                "tools/call",
                json!({
                    "name": mcp_name,
                    "arguments": arguments,
                }),
            )
            .await?;
        Ok(result)
    }

    pub fn looks_like_dead_session(err: &anyhow::Error) -> bool {
        let s = format!("{err:#}").to_ascii_lowercase();
        s.contains("broken pipe")
            || s.contains("unexpected eof")
            || s.contains("connection reset")
            || s.contains("process exited")
    }

    pub async fn kill(&self) {
        let mut child = self.child.lock().await;
        if let Some(mut c) = child.take() {
            let pid = c.id();
            super::process::kill_tree(pid);
            let _ = c.start_kill();
        }
        *self.stdin.lock().await = None;
    }
}

fn decl_matches(decl: &ToolDecl, name: &str) -> bool {
    if !decl.include_tools.is_empty() && !decl.include_tools.iter().any(|i| i == name) {
        return false;
    }
    if decl.exclude_tools.iter().any(|i| i == name) {
        return false;
    }
    true
}
