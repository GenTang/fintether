use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use fintether_agent::hosts::{
    ApprovalDecision, ApprovalUi, AuditRecord, AuditSink, BotRunner, BotTask, KeyStore,
    ToolProvider,
};
use fintether_protocol::task::{TaskProgress, TaskResult, TaskStatus};
use fintether_protocol::tool::{ToolCallRequest, ToolDescriptor, ToolIntent};
use parking_lot::Mutex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub struct EchoToolProvider {
    pub tools: Vec<ToolDescriptor>,
}

impl EchoToolProvider {
    pub fn sample_read_tools() -> Self {
        Self {
            tools: vec![
                ToolDescriptor {
                    name: "surface_info".into(),
                    description: "Return host surface info".into(),
                    intent: ToolIntent::Read,
                    input_schema: json!({}),
                    long_running: false,
                },
                ToolDescriptor {
                    name: "fs_read".into(),
                    description: "Read a path (sample)".into(),
                    intent: ToolIntent::Read,
                    input_schema: json!({"path": "string"}),
                    long_running: false,
                },
                ToolDescriptor {
                    name: "fs_write".into(),
                    description: "Write sample".into(),
                    intent: ToolIntent::Write,
                    input_schema: json!({}),
                    long_running: false,
                },
                ToolDescriptor {
                    name: "fs_delete".into(),
                    description: "Destructive delete sample".into(),
                    intent: ToolIntent::Destructive,
                    input_schema: json!({}),
                    long_running: false,
                },
            ],
        }
    }
}

#[async_trait]
impl ToolProvider for EchoToolProvider {
    async fn list_tools(&self) -> anyhow::Result<Vec<ToolDescriptor>> {
        Ok(self.tools.clone())
    }

    async fn call_tool(
        &self,
        request: &ToolCallRequest,
        _cancel: tokio::sync::watch::Receiver<bool>,
    ) -> anyhow::Result<Value> {
        Ok(json!({
            "tool": request.tool,
            "echo": request.arguments,
            "hostname": "fintether-testkit",
        }))
    }
}

pub struct FakeBotRunner {
    pub outcome: TaskStatus,
}

#[async_trait]
impl BotRunner for FakeBotRunner {
    async fn list_bots(&self) -> anyhow::Result<Vec<String>> {
        Ok(vec!["local-bot".into()])
    }

    async fn run_task(
        &self,
        task: BotTask,
        progress: Arc<dyn Fn(TaskProgress) + Send + Sync>,
        _cancel: tokio::sync::watch::Receiver<bool>,
    ) -> anyhow::Result<TaskResult> {
        if let Some(rest) = task.goal.strip_prefix("delay_ms:") {
            if let Ok(ms) = rest.parse::<u64>() {
                tokio::time::sleep(std::time::Duration::from_millis(ms.min(30_000))).await;
            }
        }
        progress(fintether_protocol::task::TaskProgress {
            call_id: task.call_id.clone(),
            seq: 1,
            phase: fintether_protocol::task::TaskProgressPhase::Running,
            note: Some("running".into()),
            pct: Some(50),
        });
        Ok(TaskResult {
            call_id: task.call_id,
            status: self.outcome,
            summary: Some("done".into()),
            outputs: vec![json!({"goal": task.goal})],
            local_audit_refs: vec![],
            steps_n: Some(1),
        })
    }
}

pub struct ProgrammableApproval {
    pub decisions: Mutex<Vec<ApprovalDecision>>,
}

impl ProgrammableApproval {
    pub fn always(decision: ApprovalDecision) -> Self {
        Self {
            decisions: Mutex::new(vec![decision]),
        }
    }
}

#[async_trait]
impl ApprovalUi for ProgrammableApproval {
    async fn request(
        &self,
        _call_id: &str,
        _summary: &str,
        _intent: ToolIntent,
        _deadline_unix_ms: i64,
    ) -> ApprovalDecision {
        let mut g = self.decisions.lock();
        if g.len() > 1 {
            g.remove(0)
        } else {
            g.first().copied().unwrap_or(ApprovalDecision::Denied)
        }
    }
}

pub struct FileKeyStore {
    pub signing: SigningKey,
    pub path: PathBuf,
}

impl Clone for FileKeyStore {
    fn clone(&self) -> Self {
        Self {
            signing: self.signing.clone(),
            path: self.path.clone(),
        }
    }
}

impl FileKeyStore {
    pub fn generate(dir: &std::path::Path) -> anyhow::Result<Self> {
        fs::create_dir_all(dir)?;
        let signing = SigningKey::generate(&mut rand::rngs::OsRng);
        let path = dir.join("device.key");
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .mode(0o600)
                .open(&path)?;
            f.write_all(signing.to_bytes().as_slice())?;
        }
        #[cfg(not(unix))]
        {
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&path)?;
            f.write_all(signing.to_bytes().as_slice())?;
        }
        Ok(Self { signing, path })
    }

    pub fn load(path: PathBuf) -> anyhow::Result<Self> {
        let bytes = fs::read(&path)?;
        let arr: [u8; 32] = bytes.try_into().map_err(|_| anyhow::anyhow!("bad key"))?;
        Ok(Self {
            signing: SigningKey::from_bytes(&arr),
            path,
        })
    }
}

#[async_trait]
impl KeyStore for FileKeyStore {
    fn public_key(&self) -> VerifyingKey {
        self.signing.verifying_key()
    }

    fn sign(&self, bytes: &[u8]) -> Vec<u8> {
        self.signing.sign(bytes).to_bytes().to_vec()
    }
}

pub struct JsonlAudit {
    path: PathBuf,
    prev_hash: Mutex<String>,
}

impl JsonlAudit {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            prev_hash: Mutex::new("genesis".into()),
        }
    }
}

#[async_trait]
impl AuditSink for JsonlAudit {
    async fn append(&self, record: AuditRecord) -> anyhow::Result<String> {
        let prev = self.prev_hash.lock().clone();
        let line = serde_json::json!({
            "id": Uuid::new_v4().to_string(),
            "call_id": record.call_id,
            "kind": record.kind,
            "args_hash": record.args_hash,
            "result_hash": record.result_hash,
            "decision": record.decision,
            "tool": record.tool,
            "intent": record.intent,
            "path": record.path,
            "tenant": record.tenant,
            "detail": record.detail,
            "prev_hash": prev,
        });
        let hash = hex::encode(Sha256::digest(serde_json::to_vec(&line)?));
        *self.prev_hash.lock() = hash.clone();
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        writeln!(f, "{}", line)?;
        Ok(hash)
    }
}
