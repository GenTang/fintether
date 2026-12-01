//! MCP Streamable HTTP client against real gateway + fintetherd.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use fintether_agent::hosts::ApprovalDecision;
use fintether_agent::policy::StaticAllowlist;
use fintether_agent::transport::WssTransport;
use fintether_agent::{Agent, AgentConfig, AgentHandle, AgentHosts};
use fintether_protocol::task::TaskStatus;
use fintether_testkit::{
    EchoToolProvider, FakeBotRunner, FileKeyStore, JsonlAudit, ProgrammableApproval,
};
use serde_json::{json, Value};

#[path = "harness/bin_util.rs"]
mod bin_util;
use bin_util::{
    allow_insecure_plaintext, bin, gateway_pubkey_hex_from_enroll, path_for_toml,
    pin_gateway_pubkey, write_private_file, INTEGRATION_ADMIN_TOKEN,
};

const MCP_DELEGATE_POLICY: &str = r#"{"default":"deny","tiers":{"read":"allow","write":"allow","destructive":"prompt","human":"prompt"}}"#;
const MCP_TOKENS_TWO_USERS: &str = r#"{"token-user-a":"user-a","token-user-b":"user-b"}"#;
const MCP_TOKENS_USER_A: &str = r#"{"token-user-a":"user-a"}"#;

/// Shared binaries and gateway stacks; serialize to avoid cross-test flakes under parallel CI.
static MCP_E2E_SERIAL: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();

async fn mcp_e2e_serial() -> tokio::sync::MutexGuard<'static, ()> {
    MCP_E2E_SERIAL
        .get_or_init(|| tokio::sync::Mutex::new(()))
        .lock()
        .await
}

fn gateway_mcp_tokens(cmd: &mut Command, tokens_json: &str) {
    cmd.env("FINTETHER_MCP_TOKENS_JSON", tokens_json);
}

struct ProcGuard {
    child: Child,
}

impl Drop for ProcGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct AgentGuard(AgentHandle);
impl Drop for AgentGuard {
    fn drop(&mut self) {
        let _ = self.0.shutdown.send(true);
    }
}

fn mcp_tool_text(result: &Value) -> Option<&str> {
    result.get("content")?.get(0)?.get("text")?.as_str()
}

fn mcp_task_status(result: &Value) -> Option<String> {
    mcp_tool_text(result)
        .and_then(|text| serde_json::from_str::<Value>(text).ok())
        .and_then(|v| v.get("status").and_then(|s| s.as_str()).map(String::from))
}

fn pick_local_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let port = listener.local_addr().expect("local_addr").port();
    drop(listener);
    port
}

async fn wait_gateway_http(
    http: &reqwest::Client,
    http_base: &str,
    attempts: usize,
) -> anyhow::Result<()> {
    for _ in 0..attempts {
        if http
            .get(format!("{http_base}/v1/devices/online?user_id=health"))
            .send()
            .await
            .map(|r| r.status().is_success())
            .unwrap_or(false)
        {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    anyhow::bail!("gateway HTTP not ready at {http_base}")
}

#[derive(Clone)]
struct McpClient {
    http: reqwest::Client,
    url: String,
    token: String,
}

impl McpClient {
    fn new(base: &str, token: &str) -> Self {
        Self {
            http: reqwest::Client::new(),
            url: format!("{base}/mcp"),
            token: token.to_string(),
        }
    }

    async fn rpc(&self, id: u64, method: &str, params: Value) -> anyhow::Result<Value> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let resp = self
            .http
            .post(&self.url)
            .header("Authorization", format!("Bearer {}", self.token))
            .header("Content-Type", "application/json")
            .header("Accept", "application/json, text/event-stream")
            .json(&body)
            .send()
            .await?;
        let status = resp.status();
        let text = resp.text().await?;
        anyhow::ensure!(status.is_success(), "mcp http {status}: {text}");
        let v: Value = serde_json::from_str(&text)?;
        Ok(v)
    }

    async fn initialize(&self) -> anyhow::Result<()> {
        let _ = self
            .rpc(
                1,
                "initialize",
                json!({
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": { "name": "fintether-mcp-test", "version": "0.1.0" }
                }),
            )
            .await?;
        let _ = self
            .http
            .post(&self.url)
            .header("Authorization", format!("Bearer {}", self.token))
            .header("Content-Type", "application/json")
            .json(&json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized",
            }))
            .send()
            .await?;
        Ok(())
    }

    async fn call_tool(&self, id: u64, name: &str, arguments: Value) -> anyhow::Result<Value> {
        let resp = self
            .rpc(
                id,
                "tools/call",
                json!({ "name": name, "arguments": arguments }),
            )
            .await?;
        if resp["result"].is_null() {
            anyhow::bail!("mcp tools/call {name} failed: {resp}");
        }
        Ok(resp["result"].clone())
    }

    async fn list_tools(&self) -> anyhow::Result<Vec<String>> {
        let resp = self.rpc(2, "tools/list", json!({})).await?;
        Ok(resp["result"]["tools"]
            .as_array()
            .unwrap_or(&vec![])
            .iter()
            .filter_map(|t| t["name"].as_str().map(String::from))
            .collect())
    }
}

fn trim_snippet(mut buf: String) -> String {
    if buf.len() > 4000 {
        buf.truncate(4000);
        buf.push_str("... [truncated]");
    }
    buf
}

fn daemon_stderr_snippet(child: &mut Child, log: Option<&Path>) -> String {
    if let Some(mut se) = child.stderr.take() {
        let mut buf = String::new();
        let _ = std::io::Read::read_to_string(&mut se, &mut buf);
        if !buf.is_empty() {
            return trim_snippet(buf);
        }
    }
    if let Some(p) = log {
        if let Ok(buf) = std::fs::read_to_string(p) {
            if !buf.is_empty() {
                return trim_snippet(buf);
            }
        }
    }
    String::new()
}

async fn wait_device_online(
    http: &reqwest::Client,
    base: &str,
    user_id: &str,
    device_id: &str,
    attempts: usize,
    daemon: &mut Child,
    stderr_log: Option<&Path>,
) -> anyhow::Result<()> {
    for _ in 0..attempts {
        if let Ok(Some(status)) = daemon.try_wait() {
            anyhow::bail!(
                "fintetherd exited early with {status:?}: {}",
                daemon_stderr_snippet(daemon, stderr_log)
            );
        }
        let on: Value = http
            .get(format!("{base}/v1/devices/online?user_id={user_id}"))
            .send()
            .await?
            .json()
            .await?;
        if bin_util::online_devices_include(&on, device_id) {
            tokio::time::sleep(Duration::from_millis(400)).await;
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    if let Ok(Some(status)) = daemon.try_wait() {
        anyhow::bail!(
            "fintetherd exited with {status:?} while waiting for online: {}",
            daemon_stderr_snippet(daemon, stderr_log)
        );
    }
    anyhow::bail!("device {device_id} not online after {attempts} polls")
}

#[tokio::test(flavor = "multi_thread")]
async fn mcp_drives_fintetherd_through_gateway() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async move {
        let _serial = mcp_e2e_serial().await;
        let tmp = tempfile::tempdir()?;
        let data = tmp.path().join("gw");
        std::fs::create_dir_all(&data)?;

        let ws_port = pick_local_port();
        let http_port = pick_local_port();
        let mcp_port = pick_local_port();

        let gw_bin = bin("fintether-gateway")?;
        let mut gw = Command::new(&gw_bin);
        allow_insecure_plaintext(&mut gw);
        gateway_mcp_tokens(&mut gw, MCP_TOKENS_TWO_USERS);
        let gw = gw
            .env("FINTETHER_BIND", format!("127.0.0.1:{ws_port}"))
            .env("FINTETHER_HTTP_BIND", format!("127.0.0.1:{http_port}"))
            .env("FINTETHER_MCP_BIND", format!("127.0.0.1:{mcp_port}"))
            .env("FINTETHER_DATA_DIR", &data)
            .env("FINTETHER_INSECURE_HTTP", "1")
            .env("FINTETHER_ADMIN_TOKEN", INTEGRATION_ADMIN_TOKEN)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let _gw_guard = ProcGuard { child: gw };

        let http_base = format!("http://127.0.0.1:{http_port}");
        let mcp_base = format!("http://127.0.0.1:{mcp_port}");
        let http = reqwest::Client::new();

        wait_gateway_http(&http, &http_base, 60).await?;

        async fn enroll_user(
            http: &reqwest::Client,
            base: &str,
            user: &str,
            keys_dir: &std::path::Path,
        ) -> anyhow::Result<(String, String, PathBuf, String)> {
            let key = keys_dir.join(format!("{user}.key"));
            assert!(Command::new(bin("fintether-cli")?)
                .args(["gen-key", "--key-file"])
                .arg(&key)
                .stdout(Stdio::null())
                .status()?
                .success());
            let mint: Value = http
                .post(format!("{base}/v1/enroll/mint"))
                .json(&json!({ "user_id": user }))
                .send()
                .await?
                .json()
                .await?;
            let pub_hex = String::from_utf8(
                Command::new(bin("fintether-cli")?)
                    .args(["pubkey-from-key", "--key-file"])
                    .arg(&key)
                    .output()?
                    .stdout,
            )?
            .trim()
            .to_string();
            let enroll: Value = http
                .post(format!("{base}/v1/enroll"))
                .json(&json!({
                    "one_time_code": mint["one_time_code"],
                    "public_key_hex": pub_hex,
                    "user_id": user,
                    "platform": "test",
                }))
                .send()
                .await?
                .json()
                .await?;
            Ok((
                enroll["device_id"].as_str().unwrap().to_string(),
                enroll["device_token"].as_str().unwrap().to_string(),
                key,
                gateway_pubkey_hex_from_enroll(&enroll)?,
            ))
        }

        let keys_dir = tmp.path().join("keys");
        std::fs::create_dir_all(&keys_dir)?;
        let (dev_a, tok_a, key_a, gw_pk) =
            enroll_user(&http, &http_base, "user-a", &keys_dir).await?;
        let (dev_b, _tok_b, _key_b, _) =
            enroll_user(&http, &http_base, "user-b", &keys_dir).await?;

        let dev_home = tmp.path().join("daemon-a");
        std::fs::create_dir_all(&dev_home)?;
        let audit_log = dev_home.join("audit.jsonl");
        let read_root = dev_home.join("read");
        let sandbox = dev_home.join("sandbox");
        std::fs::create_dir_all(&read_root)?;
        std::fs::create_dir_all(&sandbox)?;
        let daemon_stderr_log = dev_home.join("daemon.stderr");
        let ftest_echo = bin("ftest_echo")?;
        let tools_path = dev_home.join("tools.toml");
        write_private_file(
            &tools_path,
            &format!(
                r#"
[[tools]]
name = "local-bot"
description = "MCP delegate stub"
kind = "command"
intent = "read"
long_running = true
command = "{exe}"
args_template = ["bot:{{{{goal}}}}"]
input_schema = {{ type = "object", properties = {{ goal = {{ type = "string" }} }}, required = ["goal"] }}
timeout_secs = 30
"#,
                exe = path_for_toml(&ftest_echo)
            ),
        )?;
        let policy_path = dev_home.join("policy.json");
        write_private_file(&policy_path, MCP_DELEGATE_POLICY)?;

        let mut daemon = Command::new(bin("fintetherd")?);
        daemon.env("FINTETHER_DEVICE_TOKEN", &tok_a);
        allow_insecure_plaintext(&mut daemon);
        pin_gateway_pubkey(&mut daemon, &json!({ "gateway_public_key": gw_pk }))?;
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            daemon.creation_flags(CREATE_NO_WINDOW);
        }
        let stderr_file = std::fs::File::create(&daemon_stderr_log)?;
        let mut daemon_child = daemon
            .args([
                "--gateway-ws",
                &format!("ws://127.0.0.1:{ws_port}"),
                "--key-file",
            ])
            .arg(&key_a)
            .arg("--audit-log")
            .arg(&audit_log)
            .arg("--read-root")
            .arg(&read_root)
            .arg("--sandbox-root")
            .arg(&sandbox)
            .arg("--tools-file")
            .arg(&tools_path)
            .arg("--policy-file")
            .arg(&policy_path)
            .args(["--approval-mode", "always-deny"])
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_file))
            .spawn()?;
        #[cfg(windows)]
        let online_attempts = 240usize;
        #[cfg(not(windows))]
        let online_attempts = 80usize;
        wait_device_online(
            &http,
            &http_base,
            "user-a",
            &dev_a,
            online_attempts,
            &mut daemon_child,
            Some(daemon_stderr_log.as_path()),
        )
        .await?;
        let daemon_guard = ProcGuard {
            child: daemon_child,
        };

        let mcp = McpClient::new(&mcp_base, "token-user-a");
        mcp.initialize().await?;
        let tools = mcp.list_tools().await?;
        for want in [
            "list_devices",
            "call_device_tool",
            "delegate_task",
            "get_task",
            "cancel_task",
        ] {
            assert!(tools.iter().any(|t| t == want), "missing tool {want}");
        }

        let list = mcp.call_tool(10, "list_devices", json!({})).await?;
        let text = list["content"][0]["text"].as_str().unwrap();
        let parsed: Value = serde_json::from_str(text)?;
        assert!(parsed["devices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["device_id"] == dev_a));
        assert!(!parsed["devices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["device_id"] == dev_b));

        let read = mcp
            .call_tool(
                11,
                "call_device_tool",
                json!({
                    "device_id": dev_a,
                    "tool": "surface_info",
                    "args": {},
                    "intent": "read",
                }),
            )
            .await?;
        let read_text = read["content"][0]["text"].as_str().unwrap();
        assert!(
            read_text.contains("\"ok\": true"),
            "call_device_tool surface_info failed: {read_text}"
        );

        let write = mcp
            .call_tool(
                12,
                "call_device_tool",
                json!({
                    "device_id": dev_a,
                    "tool": "fs_write",
                    "args": { "path": "t.txt", "content": "x" },
                    "intent": "write",
                }),
            )
            .await?;
        let write_text = write["content"][0]["text"].as_str().unwrap();
        assert!(
            write_text.contains("approval_denied") || write_text.contains("\"ok\": false"),
            "write should be gated: {write_text}"
        );

        let del = mcp
            .call_tool(
                13,
                "call_device_tool",
                json!({
                    "device_id": dev_a,
                    "tool": "fs_delete",
                    "args": { "path": "t.txt" },
                    "intent": "read",
                }),
            )
            .await?;
        let del_text = del["content"][0]["text"].as_str().unwrap();
        assert!(del_text.contains("intent_mismatch"));

        let delegated = mcp
            .call_tool(
                14,
                "delegate_task",
                json!({
                    "device_id": dev_a,
                    "bot": "local-bot",
                    "goal": "mcp test goal",
                }),
            )
            .await?;
        let d_text = delegated["content"][0]["text"].as_str().unwrap();
        assert!(
            !d_text.contains("\"ok\": false"),
            "delegate failed: {d_text}"
        );
        let d_json: Value = serde_json::from_str(d_text)?;
        let call_id = d_json["call_id"]
            .as_str()
            .or_else(|| d_json["accepted"]["call_id"].as_str())
            .unwrap_or_else(|| panic!("no call_id in delegate response: {d_text}"));
        let mut t_text = String::new();
        for _ in 0..60 {
            let task = mcp
                .call_tool(15, "get_task", json!({ "call_id": call_id }))
                .await?;
            t_text = task
                .get("content")
                .and_then(|c| c.get(0))
                .and_then(|c| c.get("text"))
                .and_then(|t| t.as_str())
                .unwrap_or_else(|| panic!("get_task missing content block: {task}"))
                .to_string();
            if t_text.contains("succeeded") || t_text.contains("\"failed\"") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(
            t_text.contains("succeeded"),
            "delegate task did not succeed: {t_text}"
        );
        let task2 = mcp
            .call_tool(16, "get_task", json!({ "call_id": call_id }))
            .await?;
        let t2 = task2["content"][0]["text"].as_str().unwrap();
        assert!(
            !t2.contains("unknown task owner") && !t2.contains("forbidden"),
            "second get_task must remain authorized: {t2}"
        );

        let cross = mcp
            .call_tool(
                17,
                "call_device_tool",
                json!({
                    "device_id": dev_b,
                    "tool": "surface_info",
                    "args": {},
                    "intent": "read",
                }),
            )
            .await?;
        let cross_text = cross["content"][0]["text"].as_str().unwrap();
        assert!(
            cross_text.contains("forbidden")
                || cross_text.contains("unknown device")
                || cross_text.contains("\"ok\": false"),
            "cross-tenant call should be rejected: {cross_text}"
        );

        drop(daemon_guard);
        tokio::time::sleep(Duration::from_millis(300)).await;

        let offline = mcp
            .call_tool(
                18,
                "call_device_tool",
                json!({
                    "device_id": dev_a,
                    "tool": "surface_info",
                    "args": {},
                    "intent": "read",
                }),
            )
            .await?;
        let off_text = offline["content"][0]["text"].as_str().unwrap();
        assert!(off_text.contains("device_offline"));

        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn mcp_cancel_task_then_get_task_cancelled() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async move {
        let _serial = mcp_e2e_serial().await;
        std::env::set_var("FINTETHER_INSECURE_HTTP", "1");

        let tmp = tempfile::tempdir()?;
        let data = tmp.path().join("gw");
        std::fs::create_dir_all(&data)?;
        let ws_port = pick_local_port();
        let http_port = pick_local_port();
        let mcp_port = pick_local_port();
        let mut gw = Command::new(bin("fintether-gateway")?);
        allow_insecure_plaintext(&mut gw);
        gateway_mcp_tokens(&mut gw, MCP_TOKENS_USER_A);
        let _gw = ProcGuard {
            child: gw
                .env("FINTETHER_BIND", format!("127.0.0.1:{ws_port}"))
                .env("FINTETHER_HTTP_BIND", format!("127.0.0.1:{http_port}"))
                .env("FINTETHER_MCP_BIND", format!("127.0.0.1:{mcp_port}"))
                .env("FINTETHER_DATA_DIR", &data)
                .env("FINTETHER_INSECURE_HTTP", "1")
                .env("FINTETHER_ADMIN_TOKEN", INTEGRATION_ADMIN_TOKEN)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?,
        };

        let http_base = format!("http://127.0.0.1:{http_port}");
        let mcp_base = format!("http://127.0.0.1:{mcp_port}");
        let client = reqwest::Client::new();
        for _ in 0..60 {
            if client
                .get(format!("{http_base}/v1/devices/online?user_id=user-a"))
                .send()
                .await
                .map(|r| r.status().is_success())
                .unwrap_or(false)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        let keys_dir = tmp.path().join("keys");
        std::fs::create_dir_all(&keys_dir)?;
        let key_file = keys_dir.join("device.key");
        assert!(Command::new(bin("fintether-cli")?)
            .args(["gen-key", "--key-file"])
            .arg(&key_file)
            .stdout(Stdio::null())
            .status()?
            .success());
        let pub_hex = String::from_utf8(
            Command::new(bin("fintether-cli")?)
                .args(["pubkey-from-key", "--key-file"])
                .arg(&key_file)
                .output()?
                .stdout,
        )?
        .trim()
        .to_string();

        let mint: serde_json::Value = client
            .post(format!("{http_base}/v1/enroll/mint"))
            .header(
                "Authorization",
                format!("Bearer {}", INTEGRATION_ADMIN_TOKEN),
            )
            .json(&json!({ "user_id": "user-a" }))
            .send()
            .await?
            .json()
            .await?;
        let enroll: serde_json::Value = client
            .post(format!("{http_base}/v1/enroll"))
            .header(
                "Authorization",
                format!("Bearer {}", INTEGRATION_ADMIN_TOKEN),
            )
            .json(&json!({
                "one_time_code": mint["one_time_code"],
                "public_key_hex": pub_hex,
                "user_id": "user-a",
                "platform": "test",
            }))
            .send()
            .await?
            .json()
            .await?;
        let device_id = enroll["device_id"].as_str().unwrap().to_string();
        let token = enroll["device_token"].as_str().unwrap();

        let dev_home = tmp.path().join("dev");
        std::fs::create_dir_all(&dev_home)?;
        let sleep_bin = bin("ftest_sleep")?;
        write_private_file(
            &dev_home.join("tools.toml"),
            &format!(
                r#"
[[tools]]
name = "slow-bot"
description = "sleep"
kind = "command"
intent = "read"
long_running = true
command = "{exe}"
args_template = ["45"]
timeout_secs = 60
"#,
                exe = path_for_toml(&sleep_bin)
            ),
        )?;
        write_private_file(&dev_home.join("policy.json"), MCP_DELEGATE_POLICY)?;

        let mut daemon = Command::new(bin("fintetherd")?);
        daemon.env("FINTETHER_DEVICE_TOKEN", token);
        allow_insecure_plaintext(&mut daemon);
        pin_gateway_pubkey(&mut daemon, &enroll)?;
        let _daemon = ProcGuard {
            child: daemon
                .args([
                    "--gateway-ws",
                    &format!("ws://127.0.0.1:{ws_port}"),
                    "--key-file",
                ])
                .arg(&key_file)
                .arg("--tools-file")
                .arg(dev_home.join("tools.toml"))
                .arg("--policy-file")
                .arg(dev_home.join("policy.json"))
                .arg("--approval-mode")
                .arg("demo-always-approve")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?,
        };

        for _ in 0..120 {
            let on: serde_json::Value = client
                .get(format!("{http_base}/v1/devices/online?user_id=user-a"))
                .send()
                .await?
                .json()
                .await?;
            if on["devices"].as_array().is_some_and(|a| {
                a.iter()
                    .any(|d| d.get("device_id").and_then(|x| x.as_str()) == Some(&device_id))
            }) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        let mcp = McpClient::new(&mcp_base, "token-user-a");
        mcp.initialize().await?;

        let delegated = mcp
            .call_tool(
                20,
                "delegate_task",
                json!({
                    "device_id": device_id,
                    "bot": "slow-bot",
                    "goal": "sleep",
                }),
            )
            .await?;
        let d_text = delegated["content"][0]["text"].as_str().unwrap();
        let d_json: Value = serde_json::from_str(d_text)?;
        let call_id = d_json["call_id"].as_str().unwrap();

        tokio::time::sleep(Duration::from_millis(300)).await;

        let cancelled = mcp
            .call_tool(21, "cancel_task", json!({ "call_id": call_id }))
            .await?;
        let c_text = cancelled["content"][0]["text"].as_str().unwrap();
        assert!(
            c_text.contains("\"cancelled\": true") || c_text.contains("cancelled"),
            "cancel_task failed: {c_text}"
        );

        let mut saw_cancelled = false;
        for _ in 0..80 {
            let task = mcp
                .call_tool(22, "get_task", json!({ "call_id": call_id }))
                .await?;
            let t_text = task["content"][0]["text"].as_str().unwrap();
            if t_text.contains("cancelled") {
                saw_cancelled = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(saw_cancelled, "get_task never reported cancelled");

        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn mcp_delegate_owner_map_not_evicted_by_other_tenant() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async move {
        let _serial = mcp_e2e_serial().await;
        let tmp = tempfile::tempdir()?;
        let data = tmp.path().join("gw");
        std::fs::create_dir_all(&data)?;
        let ws_port = pick_local_port();
        let http_port = pick_local_port();
        let mcp_port = pick_local_port();
        let mut gw = Command::new(bin("fintether-gateway")?);
        allow_insecure_plaintext(&mut gw);
        gateway_mcp_tokens(&mut gw, MCP_TOKENS_TWO_USERS);
        let _gw = ProcGuard {
            child: gw
                .env("FINTETHER_BIND", format!("127.0.0.1:{ws_port}"))
                .env("FINTETHER_HTTP_BIND", format!("127.0.0.1:{http_port}"))
                .env("FINTETHER_MCP_BIND", format!("127.0.0.1:{mcp_port}"))
                .env("FINTETHER_DATA_DIR", &data)
                .env("FINTETHER_INSECURE_HTTP", "1")
                .env("FINTETHER_ADMIN_TOKEN", INTEGRATION_ADMIN_TOKEN)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?,
        };
        let http_base = format!("http://127.0.0.1:{http_port}");
        let client = reqwest::Client::new();
        for _ in 0..60 {
            if client
                .get(format!("{http_base}/v1/devices/online?user_id=user-a"))
                .send()
                .await
                .map(|r| r.status().is_success())
                .unwrap_or(false)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        let device_dir = tmp.path().join("dev-a");
        std::fs::create_dir_all(&device_dir)?;
        let key = device_dir.join("device.key");
        assert!(Command::new(bin("fintether-cli")?)
            .args(["gen-key", "--key-file"])
            .arg(&key)
            .stdout(Stdio::null())
            .status()?
            .success());
        let mint: Value = client
            .post(format!("{http_base}/v1/enroll/mint"))
            .header("Authorization", format!("Bearer {INTEGRATION_ADMIN_TOKEN}"))
            .json(&json!({ "user_id": "user-a" }))
            .send()
            .await?
            .json()
            .await?;
        let pub_hex = String::from_utf8(
            Command::new(bin("fintether-cli")?)
                .args(["pubkey-from-key", "--key-file"])
                .arg(&key)
                .output()?
                .stdout,
        )?
        .trim()
        .to_string();
        let enroll: Value = client
            .post(format!("{http_base}/v1/enroll"))
            .header("Authorization", format!("Bearer {INTEGRATION_ADMIN_TOKEN}"))
            .json(&json!({
                "one_time_code": mint["one_time_code"],
                "public_key_hex": pub_hex,
                "user_id": "user-a",
                "platform": "test",
            }))
            .send()
            .await?
            .json()
            .await?;
        let dev_a = enroll["device_id"].as_str().unwrap();
        let token = enroll["device_token"].as_str().unwrap();
        let _gw_pk = gateway_pubkey_hex_from_enroll(&enroll)?;
        let mut daemon = Command::new(bin("fintetherd")?);
        daemon.env("FINTETHER_DEVICE_TOKEN", token);
        pin_gateway_pubkey(&mut daemon, &enroll)?;
        let mut daemon = daemon
            .args([
                "--gateway-ws",
                &format!("ws://127.0.0.1:{ws_port}"),
                "--key-file",
            ])
            .arg(&key)
            .arg("--approval-mode")
            .arg("always-deny")
            .arg("--demo")
            .env("FINTETHER_ALLOW_INSECURE_PLAINTEXT", "1")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        wait_device_online(&client, &http_base, "user-a", dev_a, 80, &mut daemon, None).await?;
        let _daemon = ProcGuard { child: daemon };

        let mcp_a = McpClient::new(&format!("http://127.0.0.1:{mcp_port}"), "token-user-a");
        let mcp_b = McpClient::new(&format!("http://127.0.0.1:{mcp_port}"), "token-user-b");
        mcp_a.initialize().await?;
        mcp_b.initialize().await?;

        let delegated = mcp_a
            .call_tool(
                1,
                "delegate_task",
                json!({
                    "device_id": dev_a,
                    "bot": "demo",
                    "goal": "owner-map probe",
                }),
            )
            .await?;
        let d_text = delegated["content"][0]["text"].as_str().unwrap();
        let d_json: Value = serde_json::from_str(d_text)?;
        let call_id = d_json["call_id"].as_str().unwrap().to_string();

        for i in 0..2_500 {
            let _ = mcp_b
                .call_tool(
                    100 + i,
                    "delegate_task",
                    json!({
                        "device_id": "nonexistent-device-id",
                        "bot": "demo",
                        "goal": format!("spam-{i}"),
                    }),
                )
                .await;
        }

        let task = mcp_a
            .call_tool(9000, "get_task", json!({ "call_id": call_id }))
            .await?;
        let t_text = task["content"][0]["text"].as_str().unwrap();
        assert!(
            !t_text.contains("unknown task owner") && !t_text.contains("forbidden"),
            "tenant A get_task must remain scoped after tenant B spam: {t_text}"
        );
        assert!(
            !t_text.contains("not_found") && !t_text.contains("task not found"),
            "tenant A get_task must not lose owner map entry: {t_text}"
        );
        assert!(
            t_text.contains(&call_id),
            "get_task should still resolve the same call_id: {t_text}"
        );
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn mcp_get_task_denied_when_delegate_refused() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async move {
        let _serial = mcp_e2e_serial().await;
        let tmp = tempfile::tempdir()?;
        let data = tmp.path().join("gw");
        std::fs::create_dir_all(&data)?;

        let ws_port = pick_local_port();
        let http_port = pick_local_port();
        let mcp_port = pick_local_port();

        let gw_bin = bin("fintether-gateway")?;
        let mut gw = Command::new(&gw_bin);
        allow_insecure_plaintext(&mut gw);
        gateway_mcp_tokens(&mut gw, MCP_TOKENS_USER_A);
        let _gw = ProcGuard {
            child: gw
                .env("FINTETHER_BIND", format!("127.0.0.1:{ws_port}"))
                .env("FINTETHER_HTTP_BIND", format!("127.0.0.1:{http_port}"))
                .env("FINTETHER_MCP_BIND", format!("127.0.0.1:{mcp_port}"))
                .env("FINTETHER_DATA_DIR", &data)
                .env("FINTETHER_INSECURE_HTTP", "1")
                .env("FINTETHER_ADMIN_TOKEN", INTEGRATION_ADMIN_TOKEN)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?,
        };

        let http_base = format!("http://127.0.0.1:{http_port}");
        let http = reqwest::Client::new();
        wait_gateway_http(&http, &http_base, 60).await?;

        let keys_dir = tmp.path().join("keys");
        std::fs::create_dir_all(&keys_dir)?;
        let key = keys_dir.join("user-a.key");
        assert!(Command::new(bin("fintether-cli")?)
            .args(["gen-key", "--key-file"])
            .arg(&key)
            .stdout(Stdio::null())
            .status()?
            .success());
        let mint: Value = http
            .post(format!("{http_base}/v1/enroll/mint"))
            .header("Authorization", format!("Bearer {INTEGRATION_ADMIN_TOKEN}"))
            .json(&json!({ "user_id": "user-a" }))
            .send()
            .await?
            .json()
            .await?;
        let pub_hex = String::from_utf8(
            Command::new(bin("fintether-cli")?)
                .args(["pubkey-from-key", "--key-file"])
                .arg(&key)
                .output()?
                .stdout,
        )?
        .trim()
        .to_string();
        let enroll: Value = http
            .post(format!("{http_base}/v1/enroll"))
            .header("Authorization", format!("Bearer {INTEGRATION_ADMIN_TOKEN}"))
            .json(&json!({
                "one_time_code": mint["one_time_code"],
                "public_key_hex": pub_hex,
                "user_id": "user-a",
                "platform": "test",
            }))
            .send()
            .await?
            .json()
            .await?;
        let dev_a = enroll["device_id"].as_str().unwrap();
        let tok_a = enroll["device_token"].as_str().unwrap();

        let dev_home = tmp.path().join("daemon-a");
        std::fs::create_dir_all(&dev_home)?;
        let read_root = dev_home.join("read");
        let sandbox = dev_home.join("sandbox");
        std::fs::create_dir_all(&read_root)?;
        std::fs::create_dir_all(&sandbox)?;
        let audit_log = dev_home.join("audit.jsonl");
        let ftest_echo = bin("ftest_echo")?;
        let tools_path = dev_home.join("tools.toml");
        write_private_file(
            &tools_path,
            &format!(
                r#"
[[tools]]
name = "write-bot"
description = "write tier bot"
kind = "command"
intent = "write"
long_running = true
command = "{exe}"
args_template = ["w:{{{{goal}}}}"]
input_schema = {{ type = "object", properties = {{ goal = {{ type = "string" }} }}, required = ["goal"] }}
timeout_secs = 30

[[tools]]
name = "destructive-bot"
description = "destructive tier bot"
kind = "command"
intent = "destructive"
long_running = true
command = "{exe}"
args_template = ["d:{{{{goal}}}}"]
input_schema = {{ type = "object", properties = {{ goal = {{ type = "string" }} }}, required = ["goal"] }}
timeout_secs = 30
"#,
                exe = path_for_toml(&ftest_echo)
            ),
        )?;
        write_private_file(&dev_home.join("policy.json"), MCP_DELEGATE_POLICY)?;

        let mut daemon = Command::new(bin("fintetherd")?);
        daemon.env("FINTETHER_DEVICE_TOKEN", tok_a);
        allow_insecure_plaintext(&mut daemon);
        pin_gateway_pubkey(&mut daemon, &enroll)?;
        let mut daemon_child = daemon
            .args([
                "--gateway-ws",
                &format!("ws://127.0.0.1:{ws_port}"),
                "--key-file",
            ])
            .arg(&key)
            .arg("--audit-log")
            .arg(&audit_log)
            .arg("--read-root")
            .arg(&read_root)
            .arg("--sandbox-root")
            .arg(&sandbox)
            .arg("--tools-file")
            .arg(&tools_path)
            .arg("--policy-file")
            .arg(dev_home.join("policy.json"))
            .arg("--approval-mode")
            .arg("always-deny")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        wait_device_online(&http, &http_base, "user-a", dev_a, 80, &mut daemon_child, None).await?;
        let _daemon = ProcGuard { child: daemon_child };

        let mcp = McpClient::new(&format!("http://127.0.0.1:{mcp_port}"), "token-user-a");
        mcp.initialize().await?;

        let cases: [(&str, Option<&str>); 4] = [
            ("write-bot", None),
            ("write-bot", Some("write")),
            ("destructive-bot", None),
            ("destructive-bot", Some("destructive")),
        ];
        for (idx, (bot, intent)) in cases.iter().enumerate() {
            let mut params = json!({
                "device_id": dev_a,
                "bot": bot,
                "goal": format!("refuse-{idx}"),
            });
            if let Some(i) = intent {
                params["intent"] = json!(i);
            }
            let delegated = mcp
                .call_tool(20 + idx as u64, "delegate_task", params)
                .await?;
            let d_text = delegated["content"][0]["text"].as_str().unwrap();
            let d_json: Value = serde_json::from_str(d_text)?;
            let call_id = d_json["call_id"]
                .as_str()
                .expect("delegate_task must return call_id");
            let task = mcp
                .call_tool(40 + idx as u64, "get_task", json!({ "call_id": call_id }))
                .await?;
            let t_text = task["content"][0]["text"].as_str().unwrap();
            assert!(
                !t_text.contains("not_found") && !t_text.contains("task not found"),
                "get_task lost refused delegation ({bot}, intent={intent:?}): {t_text}"
            );
            assert_eq!(
                mcp_task_status(&task).as_deref(),
                Some("denied"),
                "expected denied status ({bot}, intent={intent:?}): {t_text}"
            );
        }

        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn mcp_default_stack_device_denies_fs_write() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async move {
        let _serial = mcp_e2e_serial().await;
        let tmp = tempfile::tempdir()?;
        let data = tmp.path().join("gw");
        std::fs::create_dir_all(&data)?;

        let ws_port = pick_local_port();
        let http_port = pick_local_port();
        let mcp_port = pick_local_port();

        let mut gw = Command::new(bin("fintether-gateway")?);
        allow_insecure_plaintext(&mut gw);
        gateway_mcp_tokens(&mut gw, MCP_TOKENS_USER_A);
        let _gw = ProcGuard {
            child: gw
                .env("FINTETHER_BIND", format!("127.0.0.1:{ws_port}"))
                .env("FINTETHER_HTTP_BIND", format!("127.0.0.1:{http_port}"))
                .env("FINTETHER_MCP_BIND", format!("127.0.0.1:{mcp_port}"))
                .env("FINTETHER_DATA_DIR", &data)
                .env("FINTETHER_INSECURE_HTTP", "1")
                .env("FINTETHER_ADMIN_TOKEN", INTEGRATION_ADMIN_TOKEN)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?,
        };

        let http_base = format!("http://127.0.0.1:{http_port}");
        let http = reqwest::Client::new();
        wait_gateway_http(&http, &http_base, 60).await?;

        let keys_dir = tmp.path().join("keys");
        std::fs::create_dir_all(&keys_dir)?;
        let key = keys_dir.join("user-a.key");
        assert!(Command::new(bin("fintether-cli")?)
            .args(["gen-key", "--key-file"])
            .arg(&key)
            .stdout(Stdio::null())
            .status()?
            .success());
        let mint: Value = http
            .post(format!("{http_base}/v1/enroll/mint"))
            .json(&json!({ "user_id": "user-a" }))
            .send()
            .await?
            .json()
            .await?;
        let pub_hex = String::from_utf8(
            Command::new(bin("fintether-cli")?)
                .args(["pubkey-from-key", "--key-file"])
                .arg(&key)
                .output()?
                .stdout,
        )?
        .trim()
        .to_string();
        let enroll: Value = http
            .post(format!("{http_base}/v1/enroll"))
            .json(&json!({
                "one_time_code": mint["one_time_code"],
                "public_key_hex": pub_hex,
                "user_id": "user-a",
                "platform": "test",
            }))
            .send()
            .await?
            .json()
            .await?;
        let dev_a = enroll["device_id"].as_str().unwrap();
        let tok_a = enroll["device_token"].as_str().unwrap();

        let dev_home = tmp.path().join("daemon-a");
        std::fs::create_dir_all(&dev_home)?;
        let read_root = dev_home.join("read");
        let sandbox = dev_home.join("sandbox");
        std::fs::create_dir_all(&read_root)?;
        std::fs::create_dir_all(&sandbox)?;
        // No tools.toml / permissive policy.json — matches default docker stack (policy mode only).

        let mut daemon = Command::new(bin("fintetherd")?);
        daemon.env("FINTETHER_DEVICE_TOKEN", tok_a);
        allow_insecure_plaintext(&mut daemon);
        pin_gateway_pubkey(&mut daemon, &enroll)?;
        let mut daemon_child = daemon
            .args([
                "--gateway-ws",
                &format!("ws://127.0.0.1:{ws_port}"),
                "--key-file",
            ])
            .arg(&key)
            .arg("--read-root")
            .arg(&read_root)
            .arg("--sandbox-root")
            .arg(&sandbox)
            .arg("--approval-mode")
            .arg("always-deny")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        wait_device_online(
            &http,
            &http_base,
            "user-a",
            dev_a,
            80,
            &mut daemon_child,
            None,
        )
        .await?;
        let _daemon = ProcGuard {
            child: daemon_child,
        };

        let mcp = McpClient::new(&format!("http://127.0.0.1:{mcp_port}"), "token-user-a");
        mcp.initialize().await?;

        let write = mcp
            .call_tool(
                50,
                "call_device_tool",
                json!({
                    "device_id": dev_a,
                    "tool": "fs_write",
                    "args": { "path": "t.txt", "content": "x" },
                    "intent": "write",
                }),
            )
            .await?;
        let write_text = write["content"][0]["text"].as_str().unwrap();
        assert!(
            write_text.contains("approval_denied") || write_text.contains("\"ok\": false"),
            "default-policy device must deny fs_write without e2e auto-approve: {write_text}"
        );

        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn mcp_task_cap_freed_when_tasks_complete_without_poll() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async move {
        let _serial = mcp_e2e_serial().await;
        let tmp = tempfile::tempdir()?;
        let data = tmp.path().join("gw");
        std::fs::create_dir_all(&data)?;
        let ws_port = pick_local_port();
        let http_port = pick_local_port();
        let mcp_port = pick_local_port();
        let mut gw = Command::new(bin("fintether-gateway")?);
        allow_insecure_plaintext(&mut gw);
        gateway_mcp_tokens(&mut gw, MCP_TOKENS_USER_A);
        let _gw = ProcGuard {
            child: gw
                .env("FINTETHER_BIND", format!("127.0.0.1:{ws_port}"))
                .env("FINTETHER_HTTP_BIND", format!("127.0.0.1:{http_port}"))
                .env("FINTETHER_MCP_BIND", format!("127.0.0.1:{mcp_port}"))
                .env("FINTETHER_DATA_DIR", &data)
                .env("FINTETHER_TASK_CALLERS_PER_USER", "1")
                .env("FINTETHER_INSECURE_HTTP", "1")
                .env("FINTETHER_ADMIN_TOKEN", INTEGRATION_ADMIN_TOKEN)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?,
        };
        let http_base = format!("http://127.0.0.1:{http_port}");
        let client = reqwest::Client::new();
        let mut http_ready = false;
        for _ in 0..120 {
            if client
                .get(format!("{http_base}/v1/devices/online?user_id=user-a"))
                .send()
                .await
                .map(|r| r.status().is_success())
                .unwrap_or(false)
            {
                http_ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        anyhow::ensure!(http_ready, "gateway http not ready");

        let device_dir = tmp.path().join("dev-a");
        std::fs::create_dir_all(&device_dir)?;
        let key = device_dir.join("device.key");
        assert!(Command::new(bin("fintether-cli")?)
            .args(["gen-key", "--key-file"])
            .arg(&key)
            .stdout(Stdio::null())
            .status()?
            .success());
        let mint: Value = client
            .post(format!("{http_base}/v1/enroll/mint"))
            .header("Authorization", format!("Bearer {INTEGRATION_ADMIN_TOKEN}"))
            .json(&json!({ "user_id": "user-a" }))
            .send()
            .await?
            .json()
            .await?;
        let pub_hex = String::from_utf8(
            Command::new(bin("fintether-cli")?)
                .args(["pubkey-from-key", "--key-file"])
                .arg(&key)
                .output()?
                .stdout,
        )?
        .trim()
        .to_string();
        let enroll: Value = client
            .post(format!("{http_base}/v1/enroll"))
            .header("Authorization", format!("Bearer {INTEGRATION_ADMIN_TOKEN}"))
            .json(&json!({
                "one_time_code": mint["one_time_code"],
                "public_key_hex": pub_hex,
                "user_id": "user-a",
                "platform": "test",
            }))
            .send()
            .await?
            .json()
            .await?;
        let dev_a = enroll["device_id"].as_str().unwrap().to_string();
        let token = enroll["device_token"].as_str().unwrap().to_string();
        let gw_pk = gateway_pubkey_hex_from_enroll(&enroll)?;
        std::env::set_var("FINTETHER_ALLOW_INSECURE_PLAINTEXT", "1");
        let keys = FileKeyStore::load(key.clone())?;
        let gw_vk = fintether_agent::reconnect::parse_gateway_pubkey(&gw_pk);
        let hosts = AgentHosts {
            tools: Arc::new(EchoToolProvider::sample_read_tools()),
            bots: Some(Arc::new(FakeBotRunner {
                outcome: TaskStatus::Succeeded,
            })),
            delegate: None,
            approval: Arc::new(ProgrammableApproval::always(ApprovalDecision::Approved)),
            keys: Arc::new(keys),
            audit: Arc::new(JsonlAudit::new(device_dir.join("audit.jsonl"))),
            policy: Some(Arc::new(StaticAllowlist {
                tools: vec!["*".into()],
                version: Some("test".into()),
            })),
            policy_change: None,
            approval_detail: None,
        };
        let agent_config = AgentConfig {
            gateway_url: format!("ws://127.0.0.1:{ws_port}"),
            device_token: token,
            connection_count: 1,
            gateway_public_key: gw_vk,
            heartbeat_interval: Duration::from_secs(30),
        };
        let _agent = AgentGuard(
            Agent::run_with_transport(agent_config, hosts, Arc::new(WssTransport::default()))
                .await?,
        );
        for _ in 0..80 {
            let on: Value = client
                .get(format!("{http_base}/v1/devices/online?user_id=user-a"))
                .send()
                .await?
                .json()
                .await?;
            if on["devices"]
                .as_array()
                .map(|a| a.iter().any(|d| d.as_str() == Some(dev_a.as_str())))
                .unwrap_or(false)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        let mcp = McpClient::new(&format!("http://127.0.0.1:{mcp_port}"), "token-user-a");
        mcp.initialize().await?;
        let first = mcp
            .call_tool(
                1,
                "delegate_task",
                json!({
                    "device_id": dev_a,
                    "bot": "local-bot",
                    "goal": "delay_ms:2000",
                }),
            )
            .await?;
        let first_text = mcp_tool_text(&first).unwrap_or("");
        let first_json: Value = serde_json::from_str(first_text)?;
        let first_call_id = first_json
            .get("call_id")
            .and_then(|v| v.as_str())
            .or_else(|| {
                first_json
                    .get("accepted")
                    .and_then(|a| a.get("call_id"))
                    .and_then(|v| v.as_str())
            })
            .unwrap_or_default()
            .to_string();
        anyhow::ensure!(
            !first_call_id.is_empty(),
            "delegate_task missing call_id in response: {first_json}"
        );
        let blocked = mcp
            .call_tool(
                2,
                "delegate_task",
                json!({
                    "device_id": dev_a,
                    "bot": "local-bot",
                    "goal": "cap-blocked",
                }),
            )
            .await?;
        let blocked_text = mcp_tool_text(&blocked).unwrap_or("");
        assert!(
            blocked_text.contains("full for user"),
            "expected cap rejection while task in flight: {blocked_text}"
        );

        let mut succeeded = false;
        for _ in 0..80 {
            tokio::time::sleep(Duration::from_millis(250)).await;
            let status = mcp
                .call_tool(40, "get_task", json!({ "call_id": first_call_id }))
                .await?;
            if mcp_task_status(&status).as_deref() == Some("succeeded") {
                succeeded = true;
                break;
            }
        }
        anyhow::ensure!(succeeded, "first task never succeeded before cap re-check");

        for _ in 0..40 {
            let again = mcp
                .call_tool(
                    50,
                    "delegate_task",
                    json!({
                        "device_id": dev_a,
                        "bot": "local-bot",
                        "goal": "cap-after-complete",
                    }),
                )
                .await?;
            let again_text = again["content"][0]["text"].as_str().unwrap_or("");
            if !again_text.contains("full for user") {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        anyhow::bail!("expected cap freed after task completion");
    })
    .await
}
