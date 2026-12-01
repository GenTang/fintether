//! Default policy denies sandbox writes without a TTY; full-access opt-in auto-approves them.

use std::process::{Child, Command, Stdio};
use std::time::Duration;

use serde_json::json;
use tempfile::TempDir;

#[path = "harness/bin_util.rs"]
mod bin_util;
use bin_util::{admin_bearer, allow_insecure_plaintext, bin, pin_gateway_pubkey};

struct ProcGuard {
    child: Child,
}

impl Drop for ProcGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn call_tool(
    client: &reqwest::Client,
    base: &str,
    body: serde_json::Value,
) -> reqwest::RequestBuilder {
    client
        .post(format!("{base}/v1/tools/call"))
        .header("Authorization", admin_bearer())
        .json(&body)
}

fn pick_port() -> anyhow::Result<u16> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?.port())
}

async fn wait_http(client: &reqwest::Client, base: &str, user_id: &str) -> anyhow::Result<()> {
    for _ in 0..60 {
        if client
            .get(format!("{base}/v1/devices/online?user_id={user_id}"))
            .header("Authorization", admin_bearer())
            .send()
            .await
            .map(|r| r.status().is_success())
            .unwrap_or(false)
        {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    anyhow::bail!("gateway HTTP not ready at {base}")
}

async fn wait_online(
    client: &reqwest::Client,
    base: &str,
    user_id: &str,
    device_id: &str,
) -> anyhow::Result<()> {
    for _ in 0..80 {
        let on: serde_json::Value = client
            .get(format!("{base}/v1/devices/online?user_id={user_id}"))
            .header("Authorization", admin_bearer())
            .send()
            .await?
            .json()
            .await?;
        if bin_util::online_devices_include(&on, device_id) {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    anyhow::bail!("device {device_id} never appeared online")
}

#[derive(Clone, Copy)]
enum FullAccessOpt {
    Off,
    Env,
    Flag,
    Mode,
}

struct DaemonSpec<'a> {
    token: &'a str,
    enroll: &'a serde_json::Value,
    ws_port: u16,
    key_file: &'a std::path::Path,
    read_root: &'a std::path::Path,
    sandbox: &'a std::path::Path,
    full_access: FullAccessOpt,
    policy_file: Option<&'a std::path::Path>,
    log_path: &'a std::path::Path,
}

fn spawn_daemon(spec: DaemonSpec<'_>) -> anyhow::Result<Child> {
    let log = std::fs::File::create(spec.log_path)?;
    let mut daemon = Command::new(bin("fintetherd")?);
    daemon
        .env("FINTETHER_DEVICE_TOKEN", spec.token)
        .env_remove("FINTETHER_GOVERNANCE_SOURCE")
        .env("FINTETHER_EXECUTION_BACKEND", "builtin")
        .env("FINTETHER_APPROVAL_MODE", "policy");
    allow_insecure_plaintext(&mut daemon);
    pin_gateway_pubkey(&mut daemon, spec.enroll)?;
    if matches!(spec.full_access, FullAccessOpt::Env) {
        daemon.env("FINTETHER_FULL_ACCESS", "1");
    } else {
        daemon.env_remove("FINTETHER_FULL_ACCESS");
    }
    daemon
        .arg("--audit-log")
        .arg(spec.log_path.with_extension("audit.jsonl"));
    if let Some(path) = spec.policy_file {
        daemon.arg("--policy-file").arg(path);
    }
    let child = daemon
        .args([
            "--gateway-ws",
            &format!("ws://127.0.0.1:{}", spec.ws_port),
            "--key-file",
        ])
        .arg(spec.key_file)
        .arg("--read-root")
        .arg(spec.read_root)
        .arg("--sandbox-root")
        .arg(spec.sandbox)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log.try_clone()?))
        .stderr(Stdio::from(log))
        .spawn()?;
    Ok(child)
}

#[tokio::test(flavor = "multi_thread")]
async fn default_denies_sandbox_write_without_tty_full_access_approves() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async move {
        let tmp = TempDir::new()?;
        let data = tmp.path().join("gw-data");
        std::fs::create_dir_all(&data)?;
        let device_dir = tmp.path().join("dev");
        let read_root = device_dir.join("read_root");
        let sandbox = device_dir.join("sandbox");
        std::fs::create_dir_all(&read_root)?;
        std::fs::create_dir_all(&sandbox)?;

        let ws_port = pick_port()?;
        let http_port = pick_port()?;
        let mcp_port = pick_port()?;

        let mut gw = Command::new(bin("fintether-gateway")?);
        allow_insecure_plaintext(&mut gw);
        let _gw = ProcGuard {
            child: gw
                .env_remove("FINTETHER_OWNER_ORIGIN")
                .env("FINTETHER_AUDIT_LOG",tmp.path().join("gateway-audit.jsonl"))
                .env("FINTETHER_MCP_BIND",format!("127.0.0.1:{mcp_port}"))
                .env("FINTETHER_BIND", format!("127.0.0.1:{ws_port}"))
                .env("FINTETHER_HTTP_BIND", format!("127.0.0.1:{http_port}"))
                .env("FINTETHER_DATA_DIR", &data)
                .env("FINTETHER_ADMIN_TOKEN", bin_util::INTEGRATION_ADMIN_TOKEN)
                .env("FINTETHER_INSECURE_HTTP", "1")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?,
        };

        let http_base = format!("http://127.0.0.1:{http_port}");
        let client = reqwest::Client::new();
        wait_http(&client, &http_base, "full-access-test").await?;

        let mint: serde_json::Value = client
            .post(format!("{http_base}/v1/enroll/mint"))
            .header("Authorization", admin_bearer())
            .json(&json!({ "user_id": "full-access-test" }))
            .send()
            .await?
            .json()
            .await?;

        let key_file = device_dir.join("device.key");
        assert!(Command::new(bin("fintether-cli")?)
            .args(["gen-key", "--key-file"])
            .arg(&key_file)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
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

        let enroll: serde_json::Value = client
            .post(format!("{http_base}/v1/enroll"))
            .header("Authorization", admin_bearer())
            .json(&json!({
                "one_time_code": mint["one_time_code"],
                "public_key_hex": pub_hex,
                "user_id": "full-access-test",
                "platform": "test",
            }))
            .send()
            .await?
            .json()
            .await?;
        let token = enroll["device_token"].as_str().unwrap();
        let device_id = enroll["device_id"].as_str().unwrap();

        let default_log = tmp.path().join("daemon-default.log");
        let mut default_daemon = spawn_daemon(DaemonSpec {
            token,
            enroll: &enroll,
            ws_port,
            key_file: &key_file,
            read_root: &read_root,
            sandbox: &sandbox,
            full_access: FullAccessOpt::Off,
            policy_file: None,
            log_path: &default_log,
        })?;
        wait_online(&client, &http_base, "full-access-test", device_id).await?;

        let denied: serde_json::Value = call_tool(
            &client,
            &http_base,
            json!({
                "device_id": device_id,
                "user_id": "full-access-test",
                "tool": "fs_write",
                "call_id": "full-access-deny",
                "intent": "write",
                "arguments": { "path": "denied.txt", "content": "nope" },
            }),
        )
        .send()
        .await?
        .json()
        .await?;
        let denied_code = denied["result"]["error_code"]
            .as_str()
            .or_else(|| denied["error"].as_str())
            .unwrap_or("");
        assert_eq!(
            denied_code, "approval_denied",
            "default policy without TTY must deny fs_write: {denied}"
        );
        assert!(
            !sandbox.join("denied.txt").exists(),
            "denied write must not create sandbox file"
        );

        default_daemon.kill()?;
        let _ = default_daemon.wait();
        tokio::time::sleep(Duration::from_millis(200)).await;

        let access_log = tmp.path().join("daemon-full-access.log");
        let access_daemon = spawn_daemon(DaemonSpec {
            token,
            enroll: &enroll,
            ws_port,
            key_file: &key_file,
            read_root: &read_root,
            sandbox: &sandbox,
            full_access: FullAccessOpt::Env,
            policy_file: None,
            log_path: &access_log,
        })?;
        let _access = ProcGuard {
            child: access_daemon,
        };
        wait_online(&client, &http_base, "full-access-test", device_id).await?;

        let allowed: serde_json::Value = call_tool(
            &client,
            &http_base,
            json!({
                "device_id": device_id,
                "user_id": "full-access-test",
                "tool": "fs_write",
                "call_id": "full-access-allow",
                "intent": "write",
                "arguments": { "path": "allowed.txt", "content": "ok" },
            }),
        )
        .send()
        .await?
        .json()
        .await?;
        assert_eq!(
            allowed["result"]["ok"],
            true,
            "full-access must auto-approve sandbox fs_write: {allowed}; log={}",
            std::fs::read_to_string(&access_log).unwrap_or_default()
        );
        let written = std::fs::read_to_string(sandbox.join("allowed.txt"))?;
        assert_eq!(written, "ok");
        assert!(!sandbox.join("denied.txt").exists());

        let log = std::fs::read_to_string(&access_log).unwrap_or_default();
        assert!(
            log.contains("full-access opt-in is enabled"),
            "startup must warn about full-access: {log}"
        );
        assert!(
            log.contains("Execution backend: builtin"),
            "startup warning must name the execution backend: {log}"
        );
        assert!(
            log.contains("not finsafe"),
            "startup warning must note missing finsafe: {log}"
        );

        drop(_access);
        tokio::time::sleep(Duration::from_millis(200)).await;
        // The execution oracle is the actual sandbox file, not only an error code.
        for (index,policy,tool,intent,arguments) in [
            (0,json!({"default":"deny","tiers":{"read":"allow","write":"deny"}}),"fs_write","write",json!({"path":"explicit-denied.txt","content":"must not execute"})),
            (1,json!({"default":"deny","tiers":{"read":"allow"}}),"fs_write","write",json!({"path":"fallback-denied.txt","content":"must not execute"})),
            (2,json!({"default":"deny","tiers":{"read":"allow","destructive":"deny"}}),"fs_delete","destructive",json!({"path":"allowed.txt"})),
            (3,json!({"default":"deny","tiers":{"read":"deny"}}),"fs_read","read",json!({"path":"read-fixture.txt"})),
        ] {
            std::fs::write(read_root.join("read-fixture.txt"),"read must be denied")?;
            let policy_file=device_dir.join(format!("deny-{index}.json"));
            bin_util::write_private_file(&policy_file,&policy.to_string())?;
            let daemon=spawn_daemon(DaemonSpec{token,enroll:&enroll,ws_port,key_file:&key_file,read_root:&read_root,sandbox:&sandbox,full_access:match index {1=>FullAccessOpt::Mode,2=>FullAccessOpt::Flag,_=>FullAccessOpt::Env},policy_file:Some(&policy_file),log_path:&tmp.path().join(format!("deny-{index}.log"))})?;
            let guard=ProcGuard{child:daemon};
            wait_online(&client,&http_base,"full-access-test",device_id).await?;
            let result:serde_json::Value=call_tool(&client,&http_base,json!({"device_id":device_id,"user_id":"full-access-test","tool":tool,"call_id":format!("full-access-local-deny-{index}"),"intent":intent,"arguments":arguments})).send().await?.json().await?;
            let code=result["result"]["error_code"].as_str().or_else(||result["error"].as_str()).unwrap_or("");
            assert!(!sandbox.join("explicit-denied.txt").exists(),"execution oracle: explicit deny was bypassed by fullaccess");
            assert_eq!(code,"approval_denied","local deny/fallback must survive fullaccess; case {index}");assert!(!sandbox.join("fallback-denied.txt").exists());assert_eq!(std::fs::read_to_string(sandbox.join("allowed.txt"))?,"ok");
            drop(guard);tokio::time::sleep(Duration::from_millis(200)).await;
        }
        Ok(())
    })
    .await
}

#[tokio::test]
async fn configured_unavailable_governance_refuses_startup_before_identity_creation(
) -> anyhow::Result<()> {
    let tmp = TempDir::new()?;
    let mut daemon = Command::new(bin("fintetherd")?);
    allow_insecure_plaintext(&mut daemon);
    let mut guard = ProcGuard {
        child: daemon
            .env(
                "FINTETHER_DEVICE_TOKEN",
                "integration-device-token-fixture-not-real",
            )
            .env("FINTETHER_GOVERNANCE_SOURCE", "required-plugin-not-shipped")
            .args([
                "--gateway-ws",
                &format!("ws://127.0.0.1:{}", pick_port()?),
                "--key-file",
            ])
            .arg(tmp.path().join("identity/device.key"))
            .arg("--audit-log")
            .arg(tmp.path().join("audit.jsonl"))
            .arg("--read-root")
            .arg(tmp.path().join("read"))
            .arg("--sandbox-root")
            .arg(tmp.path().join("sandbox"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?,
    };
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        if let Some(status) = guard.child.try_wait()? {
            assert!(!status.success());
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "missing governance was ignored instead of refusing startup"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        !tmp.path().join("identity").exists(),
        "no identity side effects before missing governance is refused"
    );
    Ok(())
}

struct FullAccessStack {
    _tmp: TempDir,
    _gw: ProcGuard,
    _daemon: ProcGuard,
    client: reqwest::Client,
    http_base: String,
    device_id: String,
    user_id: String,
    sandbox: std::path::PathBuf,
}

async fn start_full_access_stack(user_id: &str) -> anyhow::Result<FullAccessStack> {
    let tmp = TempDir::new()?;
    let data = tmp.path().join("gw-data");
    std::fs::create_dir_all(&data)?;
    let device_dir = tmp.path().join("dev");
    let read_root = device_dir.join("read_root");
    let sandbox = device_dir.join("sandbox");
    std::fs::create_dir_all(&read_root)?;
    std::fs::create_dir_all(&sandbox)?;
    let ws_port = pick_port()?;
    let http_port = pick_port()?;
    let mcp_port = pick_port()?;
    let mut gw = Command::new(bin("fintether-gateway")?);
    allow_insecure_plaintext(&mut gw);
    let _gw = ProcGuard {
        child: gw
            .env_remove("FINTETHER_OWNER_ORIGIN")
            .env(
                "FINTETHER_AUDIT_LOG",
                tmp.path().join("gateway-audit.jsonl"),
            )
            .env("FINTETHER_MCP_BIND", format!("127.0.0.1:{mcp_port}"))
            .env("FINTETHER_BIND", format!("127.0.0.1:{ws_port}"))
            .env("FINTETHER_HTTP_BIND", format!("127.0.0.1:{http_port}"))
            .env("FINTETHER_DATA_DIR", &data)
            .env("FINTETHER_ADMIN_TOKEN", bin_util::INTEGRATION_ADMIN_TOKEN)
            .env("FINTETHER_INSECURE_HTTP", "1")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?,
    };
    let http_base = format!("http://127.0.0.1:{http_port}");
    let client = reqwest::Client::new();
    wait_http(&client, &http_base, user_id).await?;
    let mint: serde_json::Value = client
        .post(format!("{http_base}/v1/enroll/mint"))
        .header("Authorization", admin_bearer())
        .json(&json!({ "user_id": user_id }))
        .send()
        .await?
        .json()
        .await?;
    let key_file = device_dir.join("device.key");
    assert!(Command::new(bin("fintether-cli")?)
        .args(["gen-key", "--key-file"])
        .arg(&key_file)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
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
    let enroll: serde_json::Value = client
        .post(format!("{http_base}/v1/enroll"))
        .header("Authorization", admin_bearer())
        .json(&json!({
            "one_time_code": mint["one_time_code"],
            "public_key_hex": pub_hex,
            "user_id": user_id,
            "platform": "test",
        }))
        .send()
        .await?
        .json()
        .await?;
    let token = enroll["device_token"].as_str().unwrap().to_string();
    let device_id = enroll["device_id"].as_str().unwrap().to_string();
    let log_path = tmp.path().join("daemon-full-access.log");
    let daemon = spawn_daemon(DaemonSpec {
        token: &token,
        enroll: &enroll,
        ws_port,
        key_file: &key_file,
        read_root: &read_root,
        sandbox: &sandbox,
        full_access: FullAccessOpt::Env,
        policy_file: None,
        log_path: &log_path,
    })?;
    let _daemon = ProcGuard { child: daemon };
    wait_online(&client, &http_base, user_id, &device_id).await?;
    Ok(FullAccessStack {
        sandbox: sandbox.clone(),
        _tmp: tmp,
        _gw,
        _daemon,
        client,
        http_base,
        device_id,
        user_id: user_id.to_string(),
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn f1_full_access_auto_approves_sandbox_fs_write_without_prompt() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async move {
        let stack = start_full_access_stack("aa9-f1").await?;
        let allowed: serde_json::Value = call_tool(
            &stack.client,
            &stack.http_base,
            json!({
                "device_id": stack.device_id,
                "user_id": stack.user_id,
                "tool": "fs_write",
                "call_id": "aa9-f1-allow",
                "intent": "write",
                "arguments": { "path": "allowed.txt", "content": "ok" },
            }),
        )
        .send()
        .await?
        .json()
        .await?;
        assert_eq!(
            allowed["result"]["ok"], true,
            "full-access must auto-approve sandbox fs_write: {allowed}"
        );
        assert_eq!(
            std::fs::read_to_string(stack.sandbox.join("allowed.txt"))?,
            "ok"
        );
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn f2_full_access_rejects_undeclared_tool_and_path_outside_sandbox() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async move {
        let stack = start_full_access_stack("aa9-f2").await?;
        let unknown: serde_json::Value = call_tool(
            &stack.client,
            &stack.http_base,
            json!({
                "device_id": stack.device_id,
                "user_id": stack.user_id,
                "tool": "not_a_declared_tool",
                "call_id": "aa9-f2-unknown",
                "intent": "write",
                "arguments": { "path": "x.txt", "content": "nope" },
            }),
        )
        .send()
        .await?
        .json()
        .await?;
        let unknown_code = unknown["result"]["error_code"]
            .as_str()
            .or_else(|| unknown["error"].as_str())
            .or_else(|| unknown["result"]["error"].as_str())
            .unwrap_or("");
        let unknown_text = unknown.to_string();
        assert!(
            !unknown_code.is_empty()
                || unknown_text.contains("unknown tool")
                || unknown["result"]["ok"] == false,
            "undeclared tool must be rejected under full-access: {unknown}"
        );
        assert_ne!(
            unknown["result"]["ok"], true,
            "undeclared tool must not succeed: {unknown}"
        );

        let escape: serde_json::Value = call_tool(
            &stack.client,
            &stack.http_base,
            json!({
                "device_id": stack.device_id,
                "user_id": stack.user_id,
                "tool": "fs_write",
                "call_id": "aa9-f2-escape",
                "intent": "write",
                "arguments": { "path": "../outside.txt", "content": "escaped" },
            }),
        )
        .send()
        .await?
        .json()
        .await?;
        assert_ne!(
            escape["result"]["ok"], true,
            "path outside sandbox_root must be rejected under full-access: {escape}"
        );
        assert!(
            !stack.sandbox.join("../outside.txt").exists(),
            "escaped write must not create a file outside the sandbox"
        );
        assert!(!stack.sandbox.join("outside.txt").exists());
        Ok(())
    })
    .await
}
