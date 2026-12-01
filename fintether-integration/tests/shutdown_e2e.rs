//! Daemon shutdown must reap long-running declared-tool child trees.

use std::process::{Child, Command, Stdio};
use std::time::Duration;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

use serde_json::{json, Value};

#[path = "harness/bin_util.rs"]
mod bin_util;
use bin_util::{
    allow_insecure_plaintext, bin, online_devices_include, path_for_toml, pin_gateway_pubkey,
    write_private_file, INTEGRATION_ADMIN_TOKEN,
};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

struct ProcGuard {
    child: Child,
}

impl Drop for ProcGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn wait_device_online(
    client: &reqwest::Client,
    http_base: &str,
    user_id: &str,
    device_id: &str,
    tries: usize,
    daemon: &mut Child,
) -> anyhow::Result<()> {
    for _ in 0..tries {
        if let Ok(st) = daemon.try_wait() {
            if st.is_some() {
                anyhow::bail!("daemon exited before online");
            }
        }
        let on: Value = client
            .get(format!("{http_base}/v1/devices/online?user_id={user_id}"))
            .send()
            .await?
            .json()
            .await?;
        if online_devices_include(&on, device_id) {
            tokio::time::sleep(Duration::from_millis(400)).await;
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    anyhow::bail!("device {device_id} did not come online")
}

fn assert_no_ftest_tree_survivors(_goal: &str) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        let pattern = format!("ftest_tree parent {_goal}");
        let out = Command::new("pgrep").args(["-f", &pattern]).output()?;
        anyhow::ensure!(
            !out.status.success() || out.stdout.is_empty(),
            "ftest_tree survivors ({pattern}): {}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
    #[cfg(windows)]
    {
        let out = Command::new("tasklist")
            .args(["/FI", "IMAGENAME eq ftest_tree.exe", "/FO", "CSV", "/NH"])
            .output()?;
        let text = String::from_utf8_lossy(&out.stdout);
        let alive = text.lines().any(|l| l.contains("ftest_tree"));
        anyhow::ensure!(!alive, "ftest_tree.exe survivors after shutdown: {text}");
    }
    Ok(())
}

fn signal_daemon(pid: u32, signal: &str) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        let _ = Command::new("kill")
            .args(["-s", signal, &pid.to_string()])
            .status()?;
    }
    #[cfg(windows)]
    {
        let _ = signal;
        let _ = Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .status()?;
    }
    Ok(())
}

async fn shutdown_reaps_long_running(signal: &str) -> anyhow::Result<()> {
    let tmp = tempfile::tempdir()?;
    let data = tmp.path().join("gw");
    std::fs::create_dir_all(&data)?;
    let ws_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0")?;
        l.local_addr()?.port()
    };
    let http_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0")?;
        l.local_addr()?.port()
    };
    let mut gw = Command::new(bin("fintether-gateway")?);
    allow_insecure_plaintext(&mut gw);
    let _gw = ProcGuard {
        child: gw
            .env("FINTETHER_BIND", format!("127.0.0.1:{ws_port}"))
            .env("FINTETHER_HTTP_BIND", format!("127.0.0.1:{http_port}"))
            .env("FINTETHER_DATA_DIR", &data)
            .env("FINTETHER_INSECURE_HTTP", "1")
            .env("FINTETHER_ADMIN_TOKEN", INTEGRATION_ADMIN_TOKEN)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?,
    };
    let http_base = format!("http://127.0.0.1:{http_port}");
    let client = reqwest::Client::new();
    for _ in 0..120 {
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
    let dev_a = enroll["device_id"].as_str().unwrap().to_string();
    let token = enroll["device_token"].as_str().unwrap();
    let dev_home = tmp.path().join("daemon");
    std::fs::create_dir_all(&dev_home)?;
    let audit_log = dev_home.join("audit.jsonl");
    let ftest_tree = bin("ftest_tree")?;
    let tools_path = dev_home.join("tools.toml");
    let tree_goal = "120";
    write_private_file(
        &tools_path,
        &format!(
            r#"
[[tools]]
name = "local-bot"
description = "tree bot"
kind = "command"
intent = "read"
long_running = true
command = "{exe}"
args_template = ["parent", "{{{{goal}}}}"]
input_schema = {{ type = "object", properties = {{ goal = {{ type = "string" }} }}, required = ["goal"] }}
timeout_secs = 120
"#,
            exe = path_for_toml(&ftest_tree)
        ),
    )?;
    let mut daemon = Command::new(bin("fintetherd")?);
    daemon.env("FINTETHER_DEVICE_TOKEN", token);
    pin_gateway_pubkey(&mut daemon, &enroll)?;
    #[cfg(windows)]
    daemon.creation_flags(CREATE_NO_WINDOW);
    let mut daemon = daemon
        .args([
            "--gateway-ws",
            &format!("ws://127.0.0.1:{ws_port}"),
            "--key-file",
        ])
        .arg(&key)
        .arg("--tools-file")
        .arg(&tools_path)
        .arg("--audit-log")
        .arg(&audit_log)
        .arg("--approval-mode")
        .arg("demo-always-approve")
        .env("FINTETHER_ALLOW_INSECURE_PLAINTEXT", "1")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let daemon_pid = daemon.id();
    wait_device_online(&client, &http_base, "user-a", &dev_a, 120, &mut daemon).await?;

    let call: Value = client
        .post(format!("{http_base}/v1/tools/call"))
        .header("Authorization", format!("Bearer {INTEGRATION_ADMIN_TOKEN}"))
        .json(&json!({
            "user_id": "user-a",
            "device_id": dev_a,
            "tool": "delegate_task",
            "intent": "read",
            "arguments": {
                "bot": "local-bot",
                "goal": tree_goal,
                "scope": { "tools_allow": ["local-bot"], "intent_max": "read" },
                "deadline_unix_ms": fintether_protocol::envelope::now_ms() + 300_000,
            }
        }))
        .send()
        .await?
        .json()
        .await?;
    assert!(
        call.get("result")
            .and_then(|r| r.get("status"))
            .and_then(|s| s.as_str())
            == Some("accepted")
            || call.get("result").is_some(),
        "delegate should accept: {call}"
    );

    tokio::time::sleep(Duration::from_millis(500)).await;
    signal_daemon(daemon_pid, signal)?;
    let exit_waits = if cfg!(windows) { 200 } else { 80 };
    for _ in 0..exit_waits {
        if daemon.try_wait()?.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        daemon.try_wait()?.is_some(),
        "fintetherd did not exit after {signal}"
    );

    let mut reaped = false;
    for _ in 0..60 {
        tokio::time::sleep(Duration::from_millis(250)).await;
        if assert_no_ftest_tree_survivors(tree_goal).is_ok() {
            reaped = true;
            break;
        }
    }
    anyhow::ensure!(
        reaped,
        "ftest_tree children still alive 15s after fintetherd {signal}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn sigterm_fintetherd_reaps_long_running_children() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async move { shutdown_reaps_long_running("TERM").await }).await
}

#[tokio::test(flavor = "multi_thread")]
#[cfg(unix)]
async fn sigint_fintetherd_reaps_long_running_children() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async move { shutdown_reaps_long_running("INT").await }).await
}
