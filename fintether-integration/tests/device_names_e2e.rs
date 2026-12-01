//! Device display names: enroll, uniqueness, rename, resolve by name, cross-tenant.

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use serde_json::json;
use tempfile::TempDir;

#[path = "harness/bin_util.rs"]
mod bin_util;
use bin_util::{admin_bearer, allow_insecure_plaintext, bin};

struct ProcGuard(Child);
impl Drop for ProcGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn gateway_tmp() -> anyhow::Result<(TempDir, reqwest::Client, String, ProcGuard, PathBuf)> {
    let tmp = TempDir::new()?;
    let data = tmp.path().join("gw");
    std::fs::create_dir_all(&data)?;
    let audit_log = data.join("audit.jsonl");
    let ws = std::net::TcpListener::bind("127.0.0.1:0")?
        .local_addr()?
        .port();
    let http = std::net::TcpListener::bind("127.0.0.1:0")?
        .local_addr()?
        .port();
    let mut gw = Command::new(bin("fintether-gateway")?);
    allow_insecure_plaintext(&mut gw);
    let child = gw
        .env("FINTETHER_BIND", format!("127.0.0.1:{ws}"))
        .env("FINTETHER_HTTP_BIND", format!("127.0.0.1:{http}"))
        .env("FINTETHER_DATA_DIR", &data)
        .env("FINTETHER_AUDIT_LOG", &audit_log)
        .env("FINTETHER_ADMIN_TOKEN", bin_util::INTEGRATION_ADMIN_TOKEN)
        .env("FINTETHER_INSECURE_HTTP", "1")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let base = format!("http://127.0.0.1:{http}");
    let client = reqwest::Client::new();
    for _ in 0..60 {
        if client
            .get(format!("{base}/v1/devices/online?user_id=x"))
            .header("Authorization", admin_bearer())
            .send()
            .await
            .map(|r| r.status().is_success())
            .unwrap_or(false)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    Ok((tmp, client, base, ProcGuard(child), audit_log))
}

async fn enroll(
    client: &reqwest::Client,
    base: &str,
    user: &str,
    display_name: Option<&str>,
) -> anyhow::Result<serde_json::Value> {
    let mint: serde_json::Value = client
        .post(format!("{base}/v1/enroll/mint"))
        .header("Authorization", admin_bearer())
        .json(&json!({ "user_id": user }))
        .send()
        .await?
        .json()
        .await?;
    let dir = tempfile::tempdir()?;
    let key = dir.path().join("k");
    assert!(Command::new(bin("fintether-cli")?)
        .args(["gen-key", "--key-file"])
        .arg(&key)
        .status()?
        .success());
    let pub_hex = String::from_utf8(
        Command::new(bin("fintether-cli")?)
            .args(["pubkey-from-key", "--key-file"])
            .arg(&key)
            .output()?
            .stdout,
    )?
    .trim()
    .to_string();
    let mut body = json!({
        "one_time_code": mint["one_time_code"],
        "public_key_hex": pub_hex,
        "user_id": user,
        "platform": "linux",
    });
    if let Some(n) = display_name {
        body["display_name"] = json!(n);
    }
    client
        .post(format!("{base}/v1/enroll"))
        .header("Authorization", admin_bearer())
        .json(&body)
        .send()
        .await?
        .json()
        .await
        .map_err(Into::into)
}

#[tokio::test(flavor = "multi_thread")]
async fn enroll_default_and_explicit_display_name() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async {
        let (_tmp, client, base, _gw, _audit) = gateway_tmp().await?;
        let a = enroll(&client, &base, "u1", None).await?;
        assert!(!a["display_name"].as_str().unwrap().is_empty());
        let b = enroll(&client, &base, "u1", Some("my-laptop")).await?;
        assert_eq!(b["display_name"], "my-laptop");
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn display_name_uniqueness_suffix() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async {
        let (_tmp, client, base, _gw, _audit) = gateway_tmp().await?;
        let a = enroll(&client, &base, "u2", Some("desk")).await?;
        let b = enroll(&client, &base, "u2", Some("desk")).await?;
        assert_eq!(a["display_name"], "desk");
        assert_ne!(a["display_name"], b["display_name"]);
        assert!(b["display_name"].as_str().unwrap().starts_with("desk-"));
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn rename_and_resolve_by_display_name() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async {
        let (_tmp, client, base, _gw, audit_log) = gateway_tmp().await?;
        let e = enroll(&client, &base, "u3", Some("alpha")).await?;
        let device_id = e["device_id"].as_str().unwrap();
        client
            .post(format!("{base}/v1/devices/rename"))
            .header("Authorization", admin_bearer())
            .json(&json!({
                "user_id": "u3",
                "device_id": device_id,
                "display_name": "bravo",
            }))
            .send()
            .await?
            .error_for_status()?;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let audit = std::fs::read_to_string(&audit_log)?;
        assert!(
            audit.contains("device_rename") && audit.contains("bravo"),
            "{audit}"
        );
        let list: serde_json::Value = client
            .get(format!("{base}/v1/devices?user_id=u3"))
            .header("Authorization", admin_bearer())
            .send()
            .await?
            .json()
            .await?;
        assert!(list["devices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["display_name"] == "bravo"));
        let resolved: serde_json::Value = client
            .post(format!("{base}/v1/tools/call"))
            .header("Authorization", admin_bearer())
            .json(&json!({
                "user_id": "u3",
                "device_id": "bravo",
                "tool": "surface_info",
                "intent": "read",
                "arguments": {},
            }))
            .send()
            .await?
            .json()
            .await?;
        let err_u3 = resolved["error"].as_str().unwrap_or("");
        assert!(
            err_u3.contains("device_offline") || resolved.get("result").is_some(),
            "resolve by display_name: {resolved}"
        );
        let other_user: serde_json::Value = client
            .post(format!("{base}/v1/tools/call"))
            .header("Authorization", admin_bearer())
            .json(&json!({
                "user_id": "u4",
                "device_id": "bravo",
                "tool": "surface_info",
                "intent": "read",
                "arguments": {},
            }))
            .send()
            .await?
            .json()
            .await?;
        let err = other_user["error"].as_str().unwrap_or("");
        assert!(
            err.contains("unknown device") || err.contains("matching"),
            "cross-tenant must not resolve: {other_user}"
        );
        let _ = enroll(&client, &base, "u4", Some("bravo")).await?;
        Ok(())
    })
    .await
}

#[test]
fn invalid_display_name_rejected_by_validator() {
    use fintether_protocol::device_name::validate_display_name;
    assert!(validate_display_name("").is_err());
    assert!(validate_display_name("   ").is_err());
    assert!(validate_display_name(&"a".repeat(65)).is_err());
    assert!(validate_display_name("good-device").is_ok());
}
