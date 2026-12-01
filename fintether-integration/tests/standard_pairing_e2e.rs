//! Actual isolated gateway binary/TLS and protocol-client pairing, NOT daemon or MCP E2E.
//! Build fintether-gateway first in the same CARGO_TARGET_DIR. No real credentials.
#![cfg(unix)]
use anyhow::{Context, Result};
use ed25519_dalek::SigningKey;
use fintether_protocol::pairing::{
    pairing_code_hash, sign_key_proof, KeyProofPayload, KeyProofPurpose, PairConfirmRequest,
    PairEnrollRequest, PairPlatform,
};
use reqwest::{Client, Response};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
struct Gateway {
    root: tempfile::TempDir,
    binary: PathBuf,
    public_port: u16,
    setup_port: u16,
    child: Option<Child>,
}
fn port() -> Result<u16> {
    Ok(std::net::TcpListener::bind("127.0.0.1:0")?
        .local_addr()?
        .port())
}
impl Gateway {
    fn new() -> Result<Self> {
        let root = tempfile::Builder::new()
            .prefix("aa9-standard-pairing-")
            .tempdir()?;
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
        std::fs::write(root.path().join("cert.pem"), cert.cert.pem())?;
        let key = root.path().join("tls.key");
        std::fs::write(&key, cert.key_pair.serialize_pem())?;
        std::fs::set_permissions(key, std::fs::Permissions::from_mode(0o600))?;
        let target = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../target"));
        let binary = target.join("debug/fintether-gateway");
        anyhow::ensure!(
            binary.is_file(),
            "build isolated gateway binary before this test"
        );
        let public_port = port()?;
        let mut setup_port = port()?;
        while setup_port == public_port {
            setup_port = port()?;
        }
        Ok(Self {
            root,
            binary,
            public_port,
            setup_port,
            child: None,
        })
    }
    fn public(&self) -> String {
        format!("https://localhost:{}", self.public_port)
    }
    fn setup(&self) -> String {
        format!("http://127.0.0.1:{}", self.setup_port)
    }
    fn start(&mut self) -> Result<()> {
        anyhow::ensure!(self.child.is_none(), "test gateway already running");
        let mut command = Command::new(&self.binary);
        command.env_clear();
        for key in ["PATH", "TMPDIR"] {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
        command
            .args([
                "--owner-origin",
                &self.public(),
                "--http-bind",
                &format!("127.0.0.1:{}", self.public_port),
                "--owner-setup-bind",
                &format!("127.0.0.1:{}", self.setup_port),
            ])
            .arg("--data-dir")
            .arg(self.root.path().join("state"))
            .arg("--tls-cert")
            .arg(self.root.path().join("cert.pem"))
            .arg("--tls-key")
            .arg(self.root.path().join("tls.key"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let child = command.spawn()?;
        println!(
            "OWN_RESOURCE started aa9 isolated pairing gateway pid={}",
            child.id()
        );
        self.child = Some(child);
        Ok(())
    }
    fn stop(&mut self) -> Result<()> {
        if let Some(mut child) = self.child.take() {
            let id = child.id();
            if child.try_wait()?.is_none() {
                child.kill()?;
            }
            child.wait()?;
            println!("OWN_RESOURCE stopped aa9 isolated pairing gateway pid={id}");
        }
        Ok(())
    }
    async fn ready(&mut self, client: &Client) -> Result<()> {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let Some(child) = self.child.as_mut() {
                    anyhow::ensure!(child.try_wait()?.is_none(), "isolated gateway exited");
                }
                if client
                    .get(format!("{}/setup", self.setup()))
                    .send()
                    .await
                    .is_ok()
                {
                    return Ok::<_, anyhow::Error>(());
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .context("isolated gateway readiness timeout")??;
        Ok(())
    }
}
impl Drop for Gateway {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}
fn hidden(body: &str, name: &str) -> Result<String> {
    Ok(body
        .split(&format!("name=\"{name}\" value=\""))
        .nth(1)
        .context("missing form field")?
        .split('"')
        .next()
        .context("invalid form field")?
        .into())
}
fn cookie(response: &Response, name: &str) -> Result<String> {
    response
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with(&format!("{name}=")))
        .and_then(|s| s.split(';').next())
        .map(str::to_owned)
        .context("missing private session cookie")
}
fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap()
}
fn proof(
    key: &SigningKey,
    origin: &str,
    purpose: KeyProofPurpose,
    binding: BTreeMap<String, String>,
) -> String {
    sign_key_proof(
        key,
        &KeyProofPayload {
            purpose,
            gateway_origin: origin.into(),
            public_key_hex: hex::encode(key.verifying_key().as_bytes()),
            binding,
            iat: now_ms(),
        },
    )
    .unwrap()
}
async fn login(client: &Client, gateway: &Gateway, password: &str) -> Result<(String, String)> {
    // Under suite load the public HTTPS listener can lag the setup-port ready
    // check; a single 10s client timeout then fails the whole test. Poll login
    // until it responds, then continue the usual form post.
    let url = format!("{}/owner/login", gateway.public());
    let page = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match client.get(&url).send().await {
                Ok(page) => return Ok::<_, anyhow::Error>(page),
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
    })
    .await
    .context("owner login timed out")??;
    let pre = cookie(&page, "__Host-ft_login")?;
    let csrf = hidden(&page.text().await?, "csrf")?;
    let response = client
        .post(format!("{}/owner/login", gateway.public()))
        .header("origin", gateway.public())
        .header("cookie", pre)
        .form(&[("csrf", csrf.as_str()), ("password", password)])
        .send()
        .await?;
    anyhow::ensure!(
        response.status() == 303,
        "fixture TLS password login failed"
    );
    let auth = cookie(&response, "__Host-ft_owner")?;
    let page = client
        .get(format!("{}/owner", gateway.public()))
        .header("cookie", &auth)
        .send()
        .await?
        .text()
        .await?;
    Ok((auth, hidden(&page, "csrf")?))
}
#[tokio::test]
async fn actual_tls_gateway_setup_pairing_cancel_restart_and_role_negatives() -> Result<()> {
    let mut gateway = Gateway::new()?;
    let ca = reqwest::Certificate::from_pem(&std::fs::read(gateway.root.path().join("cert.pem"))?)?;
    let client = Client::builder()
        .no_proxy()
        .add_root_certificate(ca)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .build()?;
    let mut checks = 0usize;
    macro_rules! check {
        ($condition:expr,$label:literal) => {{
            anyhow::ensure!($condition, $label);
            checks += 1;
        }};
    }
    gateway.start()?;
    gateway.ready(&client).await?;
    check!(
        client
            .get(format!("{}/owner", gateway.public()))
            .send()
            .await?
            .status()
            == 503,
        "unprovisioned service gate"
    );
    check!(
        client
            .get(format!("{}/setup", gateway.public()))
            .send()
            .await?
            .status()
            == 404,
        "no TLS setup route"
    );
    let page = client
        .get(format!("{}/setup", gateway.setup()))
        .send()
        .await?
        .text()
        .await?;
    let password = format!("aa9-test-only-{}", ulid::Ulid::new());
    let setup = client
        .post(format!("{}/setup", gateway.setup()))
        .header("origin", gateway.setup())
        .form(&[
            ("challenge", hidden(&page, "challenge")?),
            ("csrf", hidden(&page, "csrf")?),
            ("password", password.clone()),
            ("confirm", password.clone()),
        ])
        .send()
        .await?;
    check!(setup.status() == 201, "actual loopback owner setup");
    check!(
        setup.headers().get("set-cookie").is_none(),
        "no plaintext auth cookie"
    );
    let (auth, csrf) = login(&client, &gateway, &password).await?;
    let mint = |auth: &str, csrf: &str| {
        client
            .post(format!("{}/v1/enroll/mint", gateway.public()))
            .header("origin", gateway.public())
            .header("cookie", auth)
            .header("x-csrf-token", csrf)
            .json(&json!({}))
    };
    check!(
        mint(&auth, "wrong").send().await?.status() == 403,
        "mint CSRF denied"
    );
    check!(
        mint(&auth, &csrf)
            .header("authorization", "Bearer aa9-test-only-agent")
            .send()
            .await?
            .status()
            == 401,
        "agent is not owner even with cookie"
    );
    let minted = mint(&auth, &csrf).send().await?;
    check!(minted.status() == 200, "fresh owner mint");
    let code: Value = minted.json().await?;
    let device_key = SigningKey::generate(&mut rand::rngs::OsRng);
    let body = PairEnrollRequest {
        daemon: Some(fintether_protocol::daemon_version::DaemonBuild::pairing_development()),
        one_time_code: code["one_time_code"]
            .as_str()
            .context("code missing")?
            .into(),
        public_key_hex: hex::encode(device_key.verifying_key().as_bytes()),
        platform: PairPlatform::Desktop,
        display_name: Some("<b>test Mac</b>".into()),
        device_key_proof: proof(
            &device_key,
            &gateway.public(),
            KeyProofPurpose::Enroll,
            BTreeMap::from([(
                "code_hash".into(),
                pairing_code_hash(code["one_time_code"].as_str().unwrap()).unwrap(),
            )]),
        ),
    };
    check!(
        client
            .post(format!("{}/v1/enroll", gateway.public()))
            .header("cookie", &auth)
            .json(&body)
            .send()
            .await?
            .status()
            == 401,
        "device proof route rejects ambient owner session"
    );
    let mut missing = serde_json::to_value(&body)?;
    missing.as_object_mut().unwrap().remove("device_key_proof");
    check!(
        client
            .post(format!("{}/v1/enroll", gateway.public()))
            .json(&missing)
            .send()
            .await?
            .status()
            == 400,
        "missing key proof refused before binding"
    );
    let mut stale = serde_json::to_value(&body)?;
    stale["device_key_proof"] = json!(sign_key_proof(
        &device_key,
        &KeyProofPayload {
            purpose: KeyProofPurpose::Enroll,
            gateway_origin: gateway.public(),
            public_key_hex: body.public_key_hex.clone(),
            binding: BTreeMap::from([(
                "code_hash".into(),
                pairing_code_hash(&body.one_time_code).unwrap()
            )]),
            iat: now_ms() - 61_000
        }
    )
    .unwrap());
    check!(
        client
            .post(format!("{}/v1/enroll", gateway.public()))
            .json(&stale)
            .send()
            .await?
            .status()
            == 400,
        "stale key proof refused without consuming code"
    );
    let mut wrong_origin = serde_json::to_value(&body)?;
    wrong_origin["device_key_proof"] = json!(proof(
        &device_key,
        "https://lookalike.example",
        KeyProofPurpose::Enroll,
        BTreeMap::from([(
            "code_hash".into(),
            pairing_code_hash(&body.one_time_code).unwrap()
        )])
    ));
    check!(
        client
            .post(format!("{}/v1/enroll", gateway.public()))
            .json(&wrong_origin)
            .send()
            .await?
            .status()
            == 400,
        "signed wrong-origin proof refused without consuming code"
    );
    let mut wrong_key = serde_json::to_value(&body)?;
    let other_key = SigningKey::generate(&mut rand::rngs::OsRng);
    wrong_key["public_key_hex"] = json!(hex::encode(other_key.verifying_key().as_bytes()));
    check!(
        client
            .post(format!("{}/v1/enroll", gateway.public()))
            .json(&wrong_key)
            .send()
            .await?
            .status()
            == 400,
        "proof for another device key refused without squatting"
    );
    let pending = client
        .post(format!("{}/v1/enroll", gateway.public()))
        .json(&body)
        .send()
        .await?;
    check!(
        pending.status() == 200,
        "first phase without owner credentials or Origin"
    );
    let pending: Value = pending.json().await?;
    check!(
        pending.get("device_token").is_none(),
        "pending never issues active device handle"
    );
    check!(
        client
            .post(format!("{}/v1/enroll", gateway.public()))
            .json(&body)
            .send()
            .await?
            .status()
            == 400,
        "consumed code cannot redeem again"
    );
    let before = client
        .get(format!("{}/owner/devices", gateway.public()))
        .header("cookie", &auth)
        .send()
        .await?
        .text()
        .await?;
    check!(
        !before.contains("&lt;b&gt;test Mac"),
        "pending not displayed as paired"
    );
    let id = pending["enrollment_id"]
        .as_str()
        .context("pending id missing")?;
    let confirm = PairConfirmRequest {
        daemon: Some(fintether_protocol::daemon_version::DaemonBuild::pairing_development()),
        enrollment_id: id.into(),
        device_key_proof: proof(
            &device_key,
            &gateway.public(),
            KeyProofPurpose::EnrollConfirm,
            BTreeMap::from([("enrollment_id".into(), id.into())]),
        ),
    };
    let response = client
        .post(format!("{}/v1/enroll/confirm", gateway.public()))
        .json(&confirm)
        .send()
        .await?;
    check!(response.status() == 200, "explicit second phase key proof");
    check!(
        response
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok())
            == Some("no-store"),
        "pair response not cacheable"
    );
    let paired: Value = response.json().await?;
    check!(
        paired["gateway_public_key"]
            .as_str()
            .and_then(|v| hex::decode(v).ok())
            .is_some_and(|v| v.len() == 32),
        "real application public pin"
    );
    let owner: Value = client
        .get(format!("{}/owner/session", gateway.public()))
        .header("cookie", &auth)
        .send()
        .await?
        .json()
        .await?;
    check!(
        paired["owner"] == owner["principal"],
        "immutable owner principal binding"
    );
    check!(
        client
            .post(format!("{}/v1/enroll/confirm", gateway.public()))
            .json(&confirm)
            .send()
            .await?
            .status()
            == 400,
        "confirm cannot replay"
    );
    let page = client
        .get(format!("{}/owner/devices", gateway.public()))
        .header("cookie", &auth)
        .send()
        .await?
        .text()
        .await?;
    check!(
        page.contains("&lt;b&gt;test Mac&lt;/b&gt;") && !page.contains("<b>test Mac</b>"),
        "device label inert"
    );
    check!(page.contains("device_paired"), "owner in-app notification");
    check!(
        !page.contains(code["one_time_code"].as_str().unwrap())
            && !page.contains(paired["device_token"].as_str().unwrap()),
        "secret never re-shown in device list"
    );
    gateway.stop()?;
    gateway.start()?;
    gateway.ready(&client).await?;
    check!(
        client
            .get(format!("{}/owner/session", gateway.public()))
            .header("cookie", &auth)
            .send()
            .await?
            .status()
            == 401,
        "session invalid after real process restart"
    );
    check!(
        client
            .get(format!("{}/setup", gateway.setup()))
            .send()
            .await?
            .status()
            == 410,
        "owner provisioning survives restart"
    );
    let (new_auth, new_csrf) = login(&client, &gateway, &password).await?;
    let list = client
        .get(format!("{}/owner/devices", gateway.public()))
        .header("cookie", &new_auth)
        .send()
        .await?
        .text()
        .await?;
    check!(
        list.contains(paired["device_id"].as_str().unwrap()),
        "paired record survives real process restart"
    );
    let next = client
        .post(format!("{}/v1/enroll/mint", gateway.public()))
        .header("origin", gateway.public())
        .header("cookie", &new_auth)
        .header("x-csrf-token", &new_csrf)
        .json(&json!({}))
        .send()
        .await?;
    check!(
        next.status() == 200,
        "owner re-login can mint after restart"
    );
    let next: Value = next.json().await?;
    let cancelled_key = SigningKey::generate(&mut rand::rngs::OsRng);
    let cancelled = PairEnrollRequest {
        daemon: Some(fintether_protocol::daemon_version::DaemonBuild::pairing_development()),
        one_time_code: next["one_time_code"]
            .as_str()
            .context("missing next code")?
            .into(),
        public_key_hex: hex::encode(cancelled_key.verifying_key().as_bytes()),
        platform: PairPlatform::Desktop,
        display_name: Some("Cancelled fixture device".into()),
        device_key_proof: proof(
            &cancelled_key,
            &gateway.public(),
            KeyProofPurpose::Enroll,
            BTreeMap::from([(
                "code_hash".into(),
                pairing_code_hash(next["one_time_code"].as_str().unwrap()).unwrap(),
            )]),
        ),
    };
    let pending = client
        .post(format!("{}/v1/enroll", gateway.public()))
        .json(&cancelled)
        .send()
        .await?;
    check!(
        pending.status() == 200,
        "post-restart second pending enrollment"
    );
    let pending: Value = pending.json().await?;
    let id = pending["enrollment_id"]
        .as_str()
        .context("missing cancel id")?;
    let cancel = PairConfirmRequest {
        daemon: Some(fintether_protocol::daemon_version::DaemonBuild::pairing_development()),
        enrollment_id: id.into(),
        device_key_proof: proof(
            &cancelled_key,
            &gateway.public(),
            KeyProofPurpose::EnrollConfirm,
            BTreeMap::from([("enrollment_id".into(), id.into())]),
        ),
    };
    check!(
        client
            .post(format!("{}/v1/enroll/cancel", gateway.public()))
            .json(&cancel)
            .send()
            .await?
            .status()
            == 200,
        "actual TLS cancel proof accepted"
    );
    check!(
        client
            .post(format!("{}/v1/enroll/confirm", gateway.public()))
            .json(&cancel)
            .send()
            .await?
            .status()
            == 400,
        "cancelled enrollment cannot activate"
    );
    let page = client
        .get(format!("{}/owner/devices", gateway.public()))
        .header("cookie", &new_auth)
        .send()
        .await?
        .text()
        .await?;
    check!(
        !page.contains("Cancelled fixture device")
            && page.contains(paired["device_id"].as_str().unwrap()),
        "cancel leaves only original paired device"
    );
    check!(
        client
            .post(format!("{}/v1/enroll", gateway.public()))
            .json(&body)
            .send()
            .await?
            .status()
            == 400,
        "fifth failed well-formed redeem still returns invalid"
    );
    check!(
        client
            .post(format!("{}/v1/enroll", gateway.public()))
            .json(&body)
            .send()
            .await?
            .status()
            == 429,
        "sixth failed redeem on actual peer is throttled across process restart"
    );
    use fintether_server::gateway_signer::{FileGatewaySigner, GatewaySigner};
    let pin = FileGatewaySigner::open(gateway.root.path().join("state/gateway-signing.key"))?
        .public_key_hex();
    check!(
        paired["gateway_public_key"].as_str() == Some(pin.as_str()),
        "gateway signing pin survives actual restart"
    );
    gateway.stop()?;
    println!("PASS isolated Mac TLS gateway/protocol pairing: {checks} labelled checks; no daemon/WSS/OAuth/MCP or named-client compatibility claim");
    Ok(())
}
