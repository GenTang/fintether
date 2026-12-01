//! Spawns real gateway and fintetherd binaries (mirrors uploads/run.sh at a smaller scale).
#![allow(unused_imports)]

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use serde_json::json;
use tempfile::TempDir;

#[path = "harness/bin_util.rs"]
mod bin_util;
use bin_util::{admin_bearer, allow_insecure_plaintext, bin, pin_gateway_pubkey};

struct ProcGuard {
    child: Child,
    #[allow(dead_code)]
    label: &'static str,
}

impl Drop for ProcGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn gateway_http_admin(
    client: &reqwest::Client,
    base: &str,
    body: serde_json::Value,
) -> reqwest::RequestBuilder {
    client
        .post(format!("{base}/v1/tools/call"))
        .header("Authorization", admin_bearer())
        .json(&body)
}

#[tokio::test(flavor = "multi_thread")]
async fn real_process_gateway_and_fintetherd() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async move {
        let tmp = TempDir::new()?;
        let data = tmp.path().join("gw-data");
        std::fs::create_dir_all(&data)?;
        let device_dir = tmp.path().join("dev");
        std::fs::create_dir_all(&device_dir)?;

        let ws_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0")?;
            l.local_addr()?.port()
        };
        let http_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0")?;
            l.local_addr()?.port()
        };

        let gw_bin = bin("fintether-gateway")?;
        let mut gw = Command::new(&gw_bin);
        allow_insecure_plaintext(&mut gw);
        let gw = gw
            .env("FINTETHER_BIND", format!("127.0.0.1:{ws_port}"))
            .env("FINTETHER_HTTP_BIND", format!("127.0.0.1:{http_port}"))
            .env("FINTETHER_DATA_DIR", &data)
            .env(
                "FINTETHER_ADMIN_TOKEN",
                "integration-test-admin-token-32-chars-min!!",
            )
            .env("FINTETHER_INSECURE_HTTP", "1")
            .env("RUST_LOG", "info")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let _gw_guard = ProcGuard {
            child: gw,
            label: "gateway",
        };

        let http_base = format!("http://127.0.0.1:{http_port}");
        let client = reqwest::Client::new();
        for _ in 0..60 {
            if client
                .get(format!("{http_base}/v1/devices/online?user_id=proc-test"))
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

        let mint: serde_json::Value = client
            .post(format!("{http_base}/v1/enroll/mint"))
            .header("Authorization", admin_bearer())
            .json(&json!({ "user_id": "proc-test" }))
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

        let pub_out = std::process::Command::new(bin("fintether-cli")?)
            .args(["pubkey-from-key", "--key-file"])
            .arg(&key_file)
            .output()?;
        let pub_hex = String::from_utf8(pub_out.stdout)?.trim().to_string();

        let enroll: serde_json::Value = client
            .post(format!("{http_base}/v1/enroll"))
            .header("Authorization", admin_bearer())
            .json(&json!({
                "one_time_code": mint["one_time_code"],
                "public_key_hex": pub_hex,
                "user_id": "proc-test",
                "platform": "test",
            }))
            .send()
            .await?
            .json()
            .await?;

        let token = enroll["device_token"].as_str().unwrap();
        let device_id = enroll["device_id"].as_str().unwrap();

        let mut daemon = Command::new(bin("fintetherd")?);
        daemon.env("FINTETHER_DEVICE_TOKEN", &token);
        allow_insecure_plaintext(&mut daemon);
        pin_gateway_pubkey(&mut daemon, &enroll)?;
        let mut daemon = daemon
            .args([
                "--gateway-ws",
                &format!("ws://127.0.0.1:{ws_port}"),
                "--key-file",
            ])
            .arg(&key_file)
            .arg("--approval-mode")
            .arg("always-deny")
            .arg("--demo")
            .env("RUST_LOG", "info")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;

        let mut online = false;
        for _ in 0..80 {
            let on: serde_json::Value = client
                .get(format!("{http_base}/v1/devices/online?user_id=proc-test"))
                .header("Authorization", admin_bearer())
                .send()
                .await?
                .json()
                .await?;
            if bin_util::online_devices_include(&on, device_id) {
                online = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        anyhow::ensure!(online, "device {device_id} never appeared online");

        let mut read = serde_json::Value::Null;
        for _ in 0..50 {
            read = gateway_http_admin(
                &client,
                &http_base,
                json!({
                    "device_id": device_id,
                    "user_id": "proc-test",
                    "tool": "surface_info",
                    "call_id": "proc-read-1",
                    "intent": "read",
                    "arguments": {},
                }),
            )
            .send()
            .await?
            .json()
            .await?;
            if read["result"]["ok"] == json!(true) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(
            read["result"]["ok"], true,
            "surface_info read failed: {read}"
        );

        let mismatch: serde_json::Value = gateway_http_admin(
            &client,
            &http_base,
            json!({
                "device_id": device_id,
                "user_id": "proc-test",
                "tool": "fs_delete",
                "call_id": "proc-mismatch",
                "intent": "read",
                "arguments": {},
            }),
        )
        .send()
        .await?
        .json()
        .await?;
        assert_eq!(mismatch["result"]["error_code"], "intent_mismatch");

        daemon.kill()?;
        let _ = daemon.wait();
        tokio::time::sleep(Duration::from_millis(200)).await;

        let offline: serde_json::Value = gateway_http_admin(
            &client,
            &http_base,
            json!({
                "device_id": device_id,
                "user_id": "proc-test",
                "tool": "surface_info",
                "call_id": "proc-offline",
                "intent": "read",
                "arguments": {},
            }),
        )
        .send()
        .await?
        .json()
        .await?;
        assert_eq!(
            offline.get("error").and_then(|v| v.as_str()),
            Some("device_offline")
        );

        Ok(())
    })
    .await
}
