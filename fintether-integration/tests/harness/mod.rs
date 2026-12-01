use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use fintether_agent::hosts::{ApprovalDecision, KeyStore};
use fintether_agent::policy::StaticAllowlist;
use fintether_agent::{Agent, AgentConfig, AgentHandle, AgentHosts};
use fintether_protocol::keys::device_id_from_public;
use fintether_server::audit::{DevNotifier, MemoryAudit};
use fintether_server::authority::DevAuthority;
use fintether_server::gateway::{new_gateway, GatewayConfig};
use fintether_server::presence::MemoryPresence;
use fintether_testkit::{
    EchoToolProvider, FakeBotRunner, FileKeyStore, JsonlAudit, ProgrammableApproval,
};
use rand::rngs::OsRng;
use serde_json::{json, Value};
use tempfile::TempDir;

pub struct TestEnv {
    pub ws_addr: SocketAddr,
    pub http_addr: SocketAddr,
    pub client: reqwest::Client,
    /// Distinct bearer for each in-process gateway so parallel tests do not
    /// share the anonymous HTTP rate-limit bucket (`http_limits::caller_rate_key`).
    http_rate_key: String,
    pub device_id: String,
    pub device_token: String,
    pub gateway_public_key: Option<ed25519_dalek::VerifyingKey>,
    pub device_key: FileKeyStore,
    pub tempdir: TempDir,
    pub notifier: Arc<DevNotifier>,
    agent: Option<AgentHandle>,
    approval: ApprovalDecision,
    allowlist: Vec<String>,
}

impl TestEnv {
    fn pick_pair() -> (SocketAddr, SocketAddr) {
        let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
        let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
        (l1.local_addr().unwrap(), l2.local_addr().unwrap())
    }

    pub async fn start() -> anyhow::Result<Self> {
        Self::start_with_opts(ApprovalDecision::Approved, vec!["*".into()]).await
    }

    pub async fn start_with_approval(decision: ApprovalDecision) -> anyhow::Result<Self> {
        Self::start_with_opts(
            decision,
            vec![
                "surface_info".into(),
                "fs_read".into(),
                "fs_write".into(),
                "fs_delete".into(),
            ],
        )
        .await
    }

    pub async fn start_with_allowlist(tools: Vec<String>) -> anyhow::Result<Self> {
        Self::start_with_opts(ApprovalDecision::Approved, tools).await
    }

    async fn start_with_opts(
        approval: ApprovalDecision,
        allowlist: Vec<String>,
    ) -> anyhow::Result<Self> {
        std::env::set_var("FINTETHER_INSECURE_HTTP", "1");
        std::env::set_var("FINTETHER_ALLOW_INSECURE_PLAINTEXT", "1");
        let (ws_addr, http_addr) = Self::pick_pair();
        let gateway_signing = SigningKey::generate(&mut OsRng);
        let authority = Arc::new(DevAuthority::new(gateway_signing));
        let presence = Arc::new(MemoryPresence::with_ttl_ms(800));
        let notifier = Arc::new(DevNotifier::new());
        let audit = Arc::new(MemoryAudit::new());
        let gw = new_gateway(
            GatewayConfig {
                bind: ws_addr,
                http_bind: http_addr,
                mcp_bind: None,
            },
            authority,
            presence,
            notifier.clone(),
            audit,
            None,
        );
        tokio::spawn(async move {
            let _ = gw.run().await;
        });
        tokio::time::sleep(Duration::from_millis(80)).await;

        let tempdir = tempfile::tempdir()?;
        let device_key = FileKeyStore::generate(tempdir.path())?;
        let device_id = device_id_from_public(&device_key.public_key());
        let client = reqwest::Client::new();
        let http_rate_key = format!("integration-test-{}", ulid::Ulid::new());
        let http_base = format!("http://{http_addr}");

        let code: Value = client
            .post(format!("{http_base}/v1/enroll/mint"))
            .header("Authorization", format!("Bearer {http_rate_key}"))
            .json(&json!({ "user_id": "test-user" }))
            .send()
            .await?
            .json()
            .await?;
        let enroll: Value = client
            .post(format!("{http_base}/v1/enroll"))
            .header("Authorization", format!("Bearer {http_rate_key}"))
            .json(&json!({
                "one_time_code": code["one_time_code"],
                "public_key_hex": hex::encode(device_key.public_key().as_bytes()),
                "user_id": "test-user",
                "platform": "desktop",
            }))
            .send()
            .await?
            .json()
            .await?;

        let gateway_public_key = enroll
            .get("gateway_public_key")
            .and_then(|v| v.as_str())
            .and_then(|h| fintether_agent::reconnect::parse_gateway_pubkey(h));

        Ok(Self {
            ws_addr,
            http_addr,
            client,
            http_rate_key,
            device_id,
            device_token: enroll["device_token"].as_str().unwrap().to_string(),
            gateway_public_key,
            device_key,
            tempdir,
            notifier,
            agent: None,
            approval,
            allowlist,
        })
    }

    pub async fn spawn_agent(&mut self, connection_count: u64) -> anyhow::Result<()> {
        let tools = Arc::new(EchoToolProvider::sample_read_tools());
        let hosts = AgentHosts {
            tools,
            bots: Some(Arc::new(FakeBotRunner {
                outcome: fintether_protocol::task::TaskStatus::Succeeded,
            })),
            delegate: None,
            approval: Arc::new(ProgrammableApproval::always(self.approval)),
            keys: Arc::new(self.device_key.clone()),
            audit: Arc::new(JsonlAudit::new(self.tempdir.path().join("audit.jsonl"))),
            policy: Some(Arc::new(StaticAllowlist {
                tools: self.allowlist.clone(),
                version: Some("test".into()),
            })),
            policy_change: None,
            approval_detail: None,
        };
        let config = AgentConfig {
            gateway_url: format!("ws://{}", self.ws_addr),
            device_token: self.device_token.clone(),
            connection_count,
            gateway_public_key: self.gateway_public_key,
            heartbeat_interval: Duration::from_secs(30),
        };
        let transport = Arc::new(fintether_agent::transport::WssTransport::default());
        let handle = Agent::run_with_transport(config, hosts, transport).await?;
        self.agent = Some(handle);
        Ok(())
    }

    pub async fn shutdown_agent(&mut self) {
        if let Some(a) = self.agent.take() {
            let _ = a.shutdown.send(true);
            let _ = a.join.await;
        }
    }

    pub fn take_agent_handle(&mut self) -> Option<fintether_agent::AgentHandle> {
        self.agent.take()
    }

    pub fn http_base(&self) -> String {
        format!("http://{}", self.http_addr)
    }

    fn rate_limit_header(&self) -> String {
        format!("Bearer {}", self.http_rate_key)
    }

    pub async fn list_online(&self) -> anyhow::Result<Vec<String>> {
        let resp: Value = self
            .client
            .get(format!(
                "{}/v1/devices/online?user_id=test-user",
                self.http_base()
            ))
            .header("Authorization", self.rate_limit_header())
            .send()
            .await?
            .json()
            .await?;
        Ok(resp["devices"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| {
                v.as_str().map(String::from).or_else(|| {
                    v.get("device_id")
                        .and_then(|id| id.as_str())
                        .map(String::from)
                })
            })
            .collect())
    }

    pub async fn call_tool(
        &self,
        tool: &str,
        intent: &str,
        arguments: Value,
        call_id: Option<String>,
    ) -> anyhow::Result<Value> {
        let call_id = call_id.unwrap_or_else(|| ulid::Ulid::new().to_string());
        self.client
            .post(format!("{}/v1/tools/call", self.http_base()))
            .header("Authorization", self.rate_limit_header())
            .json(&json!({
                "device_id": self.device_id,
                "user_id": "test-user",
                "tool": tool,
                "call_id": call_id,
                "intent": intent,
                "arguments": arguments,
            }))
            .send()
            .await?
            .json()
            .await
            .map_err(Into::into)
    }

    pub async fn get_task(&self, call_id: &str) -> anyhow::Result<Value> {
        self.client
            .get(format!(
                "{}/v1/tasks/{}?device_id={}&user_id=test-user",
                self.http_base(),
                call_id,
                self.device_id
            ))
            .header("Authorization", self.rate_limit_header())
            .send()
            .await?
            .json()
            .await
            .map_err(Into::into)
    }

    pub fn notifier_events(&self) -> Vec<String> {
        self.notifier.events.lock().clone()
    }
}
