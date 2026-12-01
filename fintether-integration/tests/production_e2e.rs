//! TLS + audit verification (runs on every CI OS; reload via file watcher where applicable).

mod tls_pki;

use std::process::{Child, Command, Stdio};
use std::time::Duration;

use fintether_audit::verify_chain;
use serde_json::json;
use tempfile::TempDir;

#[path = "harness/bin_util.rs"]
mod bin_util;
use bin_util::bin;
use tls_pki::{mint_localhost_pki, write_pem};

struct ProcGuard {
    child: Child,
}

impl Drop for ProcGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn tls_wss_connect_and_audit_chain_verifies() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async move {
    let tmp = TempDir::new()?;
    let data = tmp.path().join("gw-data");
    std::fs::create_dir_all(&data)?;
    let tls_dir = tmp.path().join("tls");
    std::fs::create_dir_all(&tls_dir)?;
    let pki = mint_localhost_pki()?;
    let cert = write_pem(&tls_dir, "server.pem", &pki.server_cert_pem)?;
    let key = write_pem(&tls_dir, "server.key", &pki.server_key_pem)?;
    let ca = write_pem(&tls_dir, "ca.pem", &pki.ca_cert_pem)?;
    let audit_log = data.join("audit.jsonl");

    let ws_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0")?;
        l.local_addr()?.port()
    };
    let http_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0")?;
        l.local_addr()?.port()
    };

    let gw = Command::new(bin("fintether-gateway")?)
        .env("FINTETHER_BIND", format!("127.0.0.1:{ws_port}"))
        .env("FINTETHER_HTTP_BIND", format!("127.0.0.1:{http_port}"))
        .env("FINTETHER_DATA_DIR", &data)
        .env("FINTETHER_ADMIN_TOKEN", "test-admin")
        .env("FINTETHER_INSECURE_HTTP", "1")
        .env("FINTETHER_TLS_CERT", &cert)
        .env("FINTETHER_TLS_KEY", &key)
        .env("FINTETHER_AUDIT_LOG", &audit_log)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let _gw = ProcGuard { child: gw };

    let http_base = format!("https://127.0.0.1:{http_port}");
    let ca_cert = reqwest::Certificate::from_pem(pki.ca_cert_pem.as_bytes())?;
    let client = reqwest::Client::builder()
        .add_root_certificate(ca_cert)
        .build()?;

    let mut http_up = false;
    for _ in 0..80 {
        if client
            .get(format!("{http_base}/v1/devices/online?user_id=health"))
            .header("Authorization", "Bearer test-admin")
            .send()
            .await
            .map(|r| r.status().is_success())
            .unwrap_or(false)
        {
            http_up = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    anyhow::ensure!(http_up, "gateway HTTPS not reachable (TLS certs loaded?)");

    let device_dir = tmp.path().join("dev");
    std::fs::create_dir_all(&device_dir)?;
    let key_file = device_dir.join("device.key");
    assert!(Command::new(bin("fintether-cli")?)
        .args(["gen-key", "--key-file"])
        .arg(&key_file)
        .stdout(Stdio::null())
        .status()?
        .success());

    let mint: serde_json::Value = client
        .post(format!("{http_base}/v1/enroll/mint"))
        .header("Authorization", "Bearer test-admin")
        .json(&json!({ "user_id": "tls-user" }))
        .send()
        .await?
        .json()
        .await?;

    let pub_out = Command::new(bin("fintether-cli")?)
        .args(["pubkey-from-key", "--key-file"])
        .arg(&key_file)
        .output()?;
    let pub_hex = String::from_utf8(pub_out.stdout)?.trim().to_string();

    let enroll: serde_json::Value = client
        .post(format!("{http_base}/v1/enroll"))
        .header("Authorization", "Bearer test-admin")
        .json(&json!({
            "one_time_code": mint["one_time_code"],
            "public_key_hex": pub_hex,
            "user_id": "tls-user",
            "platform": "test",
        }))
        .send()
        .await?
        .json()
        .await?;
    let token = enroll["device_token"].as_str().unwrap();

    let policy_path = device_dir.join("policy.json");
    std::fs::write(
        &policy_path,
        r#"{"default":"deny","tiers":{"read":"allow","write":"deny","destructive":"deny","human":"deny"}}"#,
    )?;

    let daemon = Command::new(bin("fintetherd")?)
        .env("FINTETHER_DEVICE_TOKEN", &token)
        .env("FINTETHER_TLS_CA_FILE", &ca)
        .args([
            "--gateway-ws",
            &format!("wss://127.0.0.1:{ws_port}"),
            "--key-file",
        ])
        .arg(&key_file)
        .arg("--approval-mode")
        .arg("policy")
        .env("FINTETHER_POLICY_FILE", &policy_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let _d = ProcGuard { child: daemon };

    for _ in 0..80 {
        let on: serde_json::Value = client
            .get(format!("{http_base}/v1/devices/online?user_id=health"))
            .header("Authorization", "Bearer test-admin")
            .send()
            .await?
            .json()
            .await?;
        if on["devices"]
            .as_array()
            .map(|a| !a.is_empty())
            .unwrap_or(false)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let report = verify_chain(&audit_log)?;
    assert!(report.ok, "{:?}", report);

    let wrong_ca = write_pem(&tls_dir, "wrong-ca.pem", &pki.wrong_ca_pem)?;
    let mut bad = Command::new(bin("fintetherd")?)
        .env("FINTETHER_DEVICE_TOKEN", &token)
        .env("FINTETHER_TLS_CA_FILE", &wrong_ca)
        .args([
            "--gateway-ws",
            &format!("wss://127.0.0.1:{ws_port}"),
            "--key-file",
        ])
        .arg(&key_file)
        .arg("--approval-mode")
        .arg("always-deny")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    tokio::time::sleep(Duration::from_secs(2)).await;
    match bad.try_wait()? {
        Some(status) => assert!(!status.success()),
        None => {
            let _ = bad.kill();
        }
    }

    Ok(())

    }).await
}

#[test]
fn audit_tamper_detected_cross_platform() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("audit.jsonl");
    let log = fintether_audit::ChainedJsonl::open(path.clone(), Default::default()).unwrap();
    log.append("enroll", json!({"device_id": "d1"})).unwrap();
    let mut text = std::fs::read_to_string(&path).unwrap();
    text.push('\n');
    text.push_str("{\"kind\":\"fake\",\"prev_hash\":\"x\",\"record_hash\":\"y\",\"payload\":{}}\n");
    std::fs::write(&path, text).unwrap();
    let report = verify_chain(&path).unwrap();
    assert!(!report.ok);
}
