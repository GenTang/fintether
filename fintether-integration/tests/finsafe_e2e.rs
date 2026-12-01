//! FinSafe execution backend: fake `finsafe_fake` by default; real `FINSAFE_BIN` when set.

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

use serde_json::json;
use tempfile::TempDir;

#[path = "harness/bin_util.rs"]
mod bin_util;
use bin_util::{
    admin_bearer, allow_insecure_plaintext, bin, online_devices_include, path_for_toml,
    pin_gateway_pubkey, write_private_file,
};

const POLICY: &str = r#"{"default":"deny","tiers":{"read":"allow","write":"allow","destructive":"prompt","human":"prompt"}}"#;

static FINSAFE_E2E_SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn redact_diagnostic_line(line: &str) -> String {
    line.chars()
        .take(512)
        .collect::<String>()
        .replace(|c: char| c.is_control() && c != '\n', "")
}

fn spawn_stderr_drain(child: &mut std::process::Child) -> Option<std::thread::JoinHandle<Vec<u8>>> {
    let stderr = child.stderr.take()?;
    Some(std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut stderr = stderr;
        let _ = std::io::copy(&mut stderr, &mut buf);
        buf
    }))
}

fn tail_bytes(bytes: &[u8], max_bytes: usize) -> String {
    let text = String::from_utf8_lossy(bytes);
    let tail: String = text.chars().rev().take(max_bytes).collect();
    tail.chars().rev().collect()
}

fn audit_safe_snippets(audit: &str) -> String {
    audit
        .lines()
        .filter(|l| {
            l.contains("mcp_stdio")
                || l.contains("mcp_tool")
                || l.contains("allowlist")
                || l.contains("fail-closed")
                || l.contains("finsafe")
                || l.contains("rebuild")
                || l.contains("rebuild_failed")
                || l.contains("rebuild_ok")
                || l.contains("spawn_failed")
        })
        .map(redact_diagnostic_line)
        .take(12)
        .collect::<Vec<_>>()
        .join("\n")
}

fn finsafe_bin() -> anyhow::Result<PathBuf> {
    let require_real = std::env::var("FINTETHER_REQUIRE_REAL_FINSAFE")
        .ok()
        .as_deref()
        == Some("1");
    if let Ok(p) = std::env::var("FINSAFE_BIN") {
        let path = PathBuf::from(&p);
        if path.is_file() {
            return Ok(path);
        }
        if require_real {
            anyhow::bail!(
                "FINTETHER_REQUIRE_REAL_FINSAFE set but FINSAFE_BIN is not a file: {}",
                p
            );
        }
    } else if require_real {
        anyhow::bail!("FINTETHER_REQUIRE_REAL_FINSAFE set but FINSAFE_BIN is unset");
    }
    bin("finsafe_fake")
}

#[tokio::test]
async fn finsafe_runs_declared_tool_with_policy_digest_in_audit() -> anyhow::Result<()> {
    let _guard = FINSAFE_E2E_SERIAL.lock().await;
    let ftest = bin("ftest_echo")?;
    let fake = finsafe_bin()?;
    let tools = format!(
        r#"
[[tools]]
name = "echo_read"
description = "Echo"
kind = "command"
intent = "read"
command = "{}"
args_template = ["{{{{payload}}}}"]
input_schema = {{ type = "object", properties = {{ payload = {{ type = "string" }} }}, required = ["payload"] }}
timeout_secs = 10
"#,
        path_for_toml(&ftest)
    );

    let tmp = TempDir::new()?;
    let device_dir = tmp.path().join("dev");
    std::fs::create_dir_all(&device_dir)?;
    std::fs::create_dir_all(device_dir.join("read_root"))?;
    std::fs::create_dir_all(device_dir.join("sandbox"))?;
    let tools_path = device_dir.join("tools.toml");
    write_private_file(&tools_path, &tools)?;
    write_private_file(&device_dir.join("policy.json"), POLICY)?;

    let ws_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0")?;
        l.local_addr()?.port()
    };
    let http_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0")?;
        l.local_addr()?.port()
    };
    let data = tmp.path().join("gw");
    std::fs::create_dir_all(&data)?;

    let mut gw = Command::new(bin("fintether-gateway")?);
    allow_insecure_plaintext(&mut gw);
    let mut gw_child = gw
        .env("FINTETHER_BIND", format!("127.0.0.1:{ws_port}"))
        .env("FINTETHER_HTTP_BIND", format!("127.0.0.1:{http_port}"))
        .env("FINTETHER_DATA_DIR", &data)
        .env("FINTETHER_ADMIN_TOKEN", bin_util::INTEGRATION_ADMIN_TOKEN)
        .env("FINTETHER_INSECURE_HTTP", "1")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;

    let http_base = format!("http://127.0.0.1:{http_port}");
    let client = reqwest::Client::new();
    for _ in 0..80 {
        if client
            .get(format!(
                "{http_base}/v1/devices/online?user_id=finsafe-user"
            ))
            .header("Authorization", admin_bearer())
            .send()
            .await
            .map(|r| r.status().is_success())
            .unwrap_or(false)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let key_file = device_dir.join("device.key");
    Command::new(bin("fintether-cli")?)
        .args(["gen-key", "--key-file"])
        .arg(&key_file)
        .stdout(Stdio::null())
        .status()?;

    let pub_hex = String::from_utf8(
        Command::new(bin("fintether-cli")?)
            .args(["pubkey-from-key", "--key-file"])
            .arg(&key_file)
            .output()?
            .stdout,
    )?
    .trim()
    .to_string();

    let enroll: serde_json::Value = client
        .post(format!("{http_base}/v1/enroll/mint"))
        .header("Authorization", admin_bearer())
        .json(&json!({ "user_id": "finsafe-user" }))
        .send()
        .await?
        .json()
        .await?;
    let enroll: serde_json::Value = client
        .post(format!("{http_base}/v1/enroll"))
        .header("Authorization", admin_bearer())
        .json(&json!({
            "one_time_code": enroll["one_time_code"],
            "public_key_hex": pub_hex,
            "user_id": "finsafe-user",
            "platform": "desktop",
        }))
        .send()
        .await?
        .json()
        .await?;

    write_private_file(
        &device_dir.join("token"),
        enroll["device_token"].as_str().unwrap(),
    )?;
    let device_id = enroll["device_id"].as_str().unwrap();
    let audit_path = device_dir.join("audit.jsonl");

    let mut daemon = Command::new(bin("fintetherd")?);
    allow_insecure_plaintext(&mut daemon);
    pin_gateway_pubkey(&mut daemon, &enroll)?;
    let mut daemon_child = daemon
        .args([
            "--gateway-ws",
            &format!("ws://127.0.0.1:{ws_port}"),
            "--key-file",
        ])
        .arg(&key_file)
        .arg("--audit-log")
        .arg(&audit_path)
        .arg("--device-token-file")
        .arg(device_dir.join("token"))
        .arg("--approval-mode")
        .arg("policy")
        .arg("--policy-file")
        .arg(device_dir.join("policy.json"))
        .arg("--tools-file")
        .arg(&tools_path)
        .arg("--read-root")
        .arg(device_dir.join("read_root"))
        .arg("--sandbox-root")
        .arg(device_dir.join("sandbox"))
        .arg("--execution-backend")
        .arg("finsafe")
        .arg("--finsafe-bin")
        .arg(&fake)
        .env("FINTETHER_ALLOW_INSECURE_PLAINTEXT", "1")
        .env("FINTETHER_EXECUTION_BACKEND", "finsafe")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;

    let mut online = false;
    for _ in 0..200 {
        let payload: serde_json::Value = client
            .get(format!(
                "{http_base}/v1/devices/online?user_id=finsafe-user"
            ))
            .header("Authorization", admin_bearer())
            .send()
            .await?
            .json()
            .await?;
        if online_devices_include(&payload, device_id) {
            online = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if !online {
        anyhow::bail!("device never online");
    }

    let call: serde_json::Value = client
        .post(format!("{http_base}/v1/tools/call"))
        .header("Authorization", admin_bearer())
        .json(&json!({
            "user_id": "finsafe-user",
            "device_id": device_id,
            "tool": "echo_read",
            "intent": "read",
            "arguments": { "payload": "ping" },
        }))
        .send()
        .await?
        .json()
        .await?;
    let call_id = call
        .get("call_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow::anyhow!("call_device_tool failed: {call}"))?;
    for _ in 0..30 {
        let task: serde_json::Value = client
            .get(format!(
                "{http_base}/v1/tasks/{call_id}?device_id={device_id}&user_id=finsafe-user"
            ))
            .header("Authorization", admin_bearer())
            .send()
            .await?
            .json()
            .await?;
        if task.get("status").and_then(|s| s.as_str()) == Some("succeeded") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    let audit = std::fs::read_to_string(&audit_path)?;
    assert!(
        audit.contains("policy_digest") || audit.contains("sha256:"),
        "audit missing policy digest: {audit}"
    );
    assert!(audit.contains("finsafe"), "audit missing backend label");

    let _ = daemon_child.kill();
    let _ = gw_child.kill();
    Ok(())
}

#[tokio::test]
async fn finsafe_mcp_stdio_spawned_via_finsafe_audit_honest() -> anyhow::Result<()> {
    let _guard = FINSAFE_E2E_SERIAL.lock().await;
    let tiny = bin("tiny_mcp_stdio")?;
    let fake = finsafe_bin()?;
    let tools = format!(
        r#"
[[tools]]
name = "tk"
description = "testkit mcp"
kind = "mcp_stdio"
intent = "read"
command = "{exe}"
args_template = []
include_tools = ["echo"]
timeout_secs = 30
"#,
        exe = path_for_toml(&tiny)
    );

    let tmp = TempDir::new()?;
    let device_dir = tmp.path().join("dev");
    std::fs::create_dir_all(&device_dir)?;
    std::fs::create_dir_all(device_dir.join("read_root"))?;
    std::fs::create_dir_all(device_dir.join("sandbox"))?;
    let tools_path = device_dir.join("tools.toml");
    write_private_file(&tools_path, &tools)?;
    write_private_file(&device_dir.join("policy.json"), POLICY)?;

    let ws_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0")?;
        l.local_addr()?.port()
    };
    let http_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0")?;
        l.local_addr()?.port()
    };
    let data = tmp.path().join("gw");
    std::fs::create_dir_all(&data)?;

    let mut gw = Command::new(bin("fintether-gateway")?);
    allow_insecure_plaintext(&mut gw);
    let mut gw_child = gw
        .env("FINTETHER_BIND", format!("127.0.0.1:{ws_port}"))
        .env("FINTETHER_HTTP_BIND", format!("127.0.0.1:{http_port}"))
        .env("FINTETHER_DATA_DIR", &data)
        .env("FINTETHER_ADMIN_TOKEN", bin_util::INTEGRATION_ADMIN_TOKEN)
        .env("FINTETHER_INSECURE_HTTP", "1")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;

    let http_base = format!("http://127.0.0.1:{http_port}");
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .build()?;
    for _ in 0..80 {
        if client
            .get(format!(
                "{http_base}/v1/devices/online?user_id=finsafe-mcp-user"
            ))
            .header("Authorization", admin_bearer())
            .send()
            .await
            .map(|r| r.status().is_success())
            .unwrap_or(false)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let key_file = device_dir.join("device.key");
    Command::new(bin("fintether-cli")?)
        .args(["gen-key", "--key-file"])
        .arg(&key_file)
        .stdout(Stdio::null())
        .status()?;

    let pub_hex = String::from_utf8(
        Command::new(bin("fintether-cli")?)
            .args(["pubkey-from-key", "--key-file"])
            .arg(&key_file)
            .output()?
            .stdout,
    )?
    .trim()
    .to_string();

    let enroll: serde_json::Value = client
        .post(format!("{http_base}/v1/enroll/mint"))
        .header("Authorization", admin_bearer())
        .json(&json!({ "user_id": "finsafe-mcp-user" }))
        .send()
        .await?
        .json()
        .await?;
    let enroll: serde_json::Value = client
        .post(format!("{http_base}/v1/enroll"))
        .header("Authorization", admin_bearer())
        .json(&json!({
            "one_time_code": enroll["one_time_code"],
            "public_key_hex": pub_hex,
            "user_id": "finsafe-mcp-user",
            "platform": "desktop",
        }))
        .send()
        .await?
        .json()
        .await?;

    write_private_file(
        &device_dir.join("token"),
        enroll["device_token"].as_str().unwrap(),
    )?;
    let device_id = enroll["device_id"].as_str().unwrap();
    let audit_path = device_dir.join("audit.jsonl");

    let mut daemon = Command::new(bin("fintetherd")?);
    allow_insecure_plaintext(&mut daemon);
    pin_gateway_pubkey(&mut daemon, &enroll)?;
    let mut daemon_child = daemon
        .args([
            "--gateway-ws",
            &format!("ws://127.0.0.1:{ws_port}"),
            "--key-file",
        ])
        .arg(&key_file)
        .arg("--audit-log")
        .arg(&audit_path)
        .arg("--device-token-file")
        .arg(device_dir.join("token"))
        .arg("--approval-mode")
        .arg("policy")
        .arg("--policy-file")
        .arg(device_dir.join("policy.json"))
        .arg("--tools-file")
        .arg(&tools_path)
        .arg("--read-root")
        .arg(device_dir.join("read_root"))
        .arg("--sandbox-root")
        .arg(device_dir.join("sandbox"))
        .arg("--execution-backend")
        .arg("finsafe")
        .arg("--finsafe-bin")
        .arg(&fake)
        .env("FINTETHER_ALLOW_INSECURE_PLAINTEXT", "1")
        .env("FINTETHER_EXECUTION_BACKEND", "finsafe")
        .env("RUST_LOG", "fintetherd=info")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let stderr_drain = spawn_stderr_drain(&mut daemon_child);

    let mut online = false;
    for _ in 0..200 {
        let payload: serde_json::Value = client
            .get(format!(
                "{http_base}/v1/devices/online?user_id=finsafe-mcp-user"
            ))
            .header("Authorization", admin_bearer())
            .send()
            .await?
            .json()
            .await?;
        if online_devices_include(&payload, device_id) {
            online = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if !online {
        anyhow::bail!("device never online");
    }
    let mut mcp_rebuild_seen = false;
    let mut mcp_rebuild_failed = false;
    for _ in 0..150 {
        let audit = std::fs::read_to_string(&audit_path).unwrap_or_default();
        if audit.contains("\"decision\":\"rebuild_failed\"")
            || audit.contains("\"decision\":\"spawn_failed\"")
            || (audit.contains("\"decision\":\"denied\"") && audit.contains("mcp_stdio_finsafe"))
        {
            mcp_rebuild_failed = true;
            mcp_rebuild_seen = true;
            break;
        }
        if audit.contains("\"decision\":\"rebuild_ok\"") {
            mcp_rebuild_seen = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    if mcp_rebuild_failed {
        let audit = std::fs::read_to_string(&audit_path).unwrap_or_default();
        let _ = daemon_child.kill();
        let _ = gw_child.kill();
        anyhow::bail!(
            "mcp_stdio rebuild/spawn failed under finsafe; audit_snippets={}",
            audit_safe_snippets(&audit)
        );
    }
    if !mcp_rebuild_seen {
        anyhow::bail!("timed out waiting for mcp initial rebuild audit (rebuild_ok/failed)");
    }

    let mut last_call = serde_json::Value::Null;
    let mut succeeded = false;
    for attempt in 0..8 {
        last_call = client
            .post(format!("{http_base}/v1/tools/call"))
            .header("Authorization", admin_bearer())
            .json(&json!({
                "user_id": "finsafe-mcp-user",
                "device_id": device_id,
                "tool": "tk.echo",
                "intent": "read",
                "arguments": { "text": "finsafe-mcp" },
            }))
            .send()
            .await?
            .json()
            .await?;
        if last_call.pointer("/result/ok").and_then(|v| v.as_bool()) == Some(true) {
            succeeded = true;
            break;
        }
        if attempt >= 2
            && (last_call.get("error").is_some()
                || last_call.pointer("/result/ok").and_then(|v| v.as_bool()) == Some(false))
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    let _ = daemon_child.kill();
    let _ = gw_child.kill();
    let audit = std::fs::read_to_string(&audit_path).unwrap_or_default();
    let stderr_tail = stderr_drain
        .and_then(|h| h.join().ok())
        .map(|b| tail_bytes(&b, 4096))
        .unwrap_or_default();
    assert!(
        succeeded,
        "mcp tool call did not succeed; last_call={last_call} audit_snippets={} daemon_stderr_tail={}",
        audit_safe_snippets(&audit),
        redact_diagnostic_line(&stderr_tail)
    );

    let audit = std::fs::read_to_string(&audit_path)?;
    let mcp_stdio_flag = if cfg!(windows) {
        "pipe-inherit"
    } else {
        "inherit"
    };
    assert!(
        audit.contains(mcp_stdio_flag) || audit.contains("finsafe"),
        "audit should record finsafe mcp spawn: {audit}"
    );
    assert!(
        !audit.contains("\"execution_backend\":\"finsafe\"")
            || audit.contains(mcp_stdio_flag)
            || audit.contains("resolved_command"),
        "must not claim finsafe without resolved finsafe spawn metadata: {audit}"
    );

    Ok(())
}

#[tokio::test]
async fn finsafe_backend_missing_binary_fails_closed_at_startup() {
    let tmp = TempDir::new().unwrap();
    let key = tmp.path().join("k");
    Command::new(bin("fintether-cli").unwrap())
        .args(["gen-key", "--key-file"])
        .arg(&key)
        .stdout(Stdio::null())
        .status()
        .unwrap();
    let status = Command::new(bin("fintetherd").unwrap())
        .args(["--gateway-ws", "ws://127.0.0.1:9", "--key-file"])
        .arg(&key)
        .arg("--device-token-file")
        .arg(tmp.path().join("missing-token"))
        .arg("--execution-backend")
        .arg("finsafe")
        .arg("--finsafe-bin")
        .arg(tmp.path().join("no-such-finsafe"))
        .stderr(Stdio::null())
        .stdout(Stdio::null())
        .status()
        .unwrap();
    assert!(!status.success());
}
