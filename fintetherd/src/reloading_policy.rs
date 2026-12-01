use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use fintether_agent::hosts::{ApprovalDecision, ApprovalUi};
use fintether_audit::ChainedJsonl;
use fintether_protocol::tool::ToolIntent;
use parking_lot::RwLock;
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::sync::Notify;

use crate::approval_modes::{PolicyFile, PolicyFileApproval};

#[derive(Clone)]
struct PolicySnapshot {
    approval: PolicyFileApproval,
    version: String,
}

#[derive(Clone)]
pub struct ReloadingPolicyApproval {
    path: PathBuf,
    full_access: bool,
    current: Arc<RwLock<PolicySnapshot>>,
    audit: Option<Arc<ChainedJsonl>>,
    policy_changed: Arc<Notify>,
}

impl ReloadingPolicyApproval {
    pub fn load(
        path: PathBuf,
        audit: Option<Arc<ChainedJsonl>>,
        full_access: bool,
    ) -> anyhow::Result<Arc<Self>> {
        let snap = load_snapshot(&path)?;
        let this = Arc::new(Self {
            path,
            full_access,
            current: Arc::new(RwLock::new(snap)),
            audit,
            policy_changed: Arc::new(Notify::new()),
        });
        this.spawn_watcher();
        Ok(this)
    }

    fn spawn_watcher(self: &Arc<Self>) {
        let weak = Arc::downgrade(self);
        let path = self.path.clone();
        let _ = fintether_audit::spawn_file_reload(
            vec![path],
            Arc::new(move || {
                let Some(this) = weak.upgrade() else {
                    return Ok(());
                };
                this.try_reload()
            }),
        );
        #[cfg(unix)]
        {
            let weak = Arc::downgrade(self);
            let reload = Arc::new(move || {
                let Some(this) = weak.upgrade() else {
                    return Ok(());
                };
                this.try_reload()
            });
            fintether_audit::spawn_sighup_reload(reload);
        }
    }

    fn try_reload(&self) -> anyhow::Result<()> {
        let old_hash = self.current.read().version.clone();
        match load_snapshot(&self.path) {
            Ok(snap) => {
                if snap.version == old_hash {
                    return Ok(());
                }
                *self.current.write() = snap.clone();
                if let Some(audit) = &self.audit {
                    let _ = audit.append(
                        "policy_reload",
                        json!({
                            "path": self.path.display().to_string(),
                            "old_hash": old_hash,
                            "new_hash": snap.version,
                            "ok": true,
                        }),
                    );
                }
                self.policy_changed.notify_waiters();
                tracing::info!("policy reloaded {}", snap.version);
                Ok(())
            }
            Err(e) => {
                if let Some(audit) = &self.audit {
                    let _ = audit.append(
                        "policy_reload",
                        json!({
                            "path": self.path.display().to_string(),
                            "ok": false,
                            "error": e.to_string(),
                        }),
                    );
                }
                tracing::warn!("policy reload rejected (keeping previous): {e:#}");
                Ok(())
            }
        }
    }
}

fn load_snapshot(path: &Path) -> anyhow::Result<PolicySnapshot> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)?.permissions().mode();
        if mode & 0o077 != 0 {
            anyhow::bail!(
                "policy file must not be group/world readable (mode {:o})",
                mode
            );
        }
    }
    let text = std::fs::read_to_string(path)?;
    let policy: PolicyFile = serde_json::from_str(&text)?;
    let mut h = Sha256::new();
    h.update(text.as_bytes());
    let version = hex::encode(h.finalize());
    let approval = PolicyFileApproval::from_policy(policy);
    Ok(PolicySnapshot { approval, version })
}

#[async_trait]
impl ApprovalUi for ReloadingPolicyApproval {
    fn permits_intent(&self, intent: ToolIntent) -> bool {
        self.current.read().approval.permits_intent(intent)
    }

    async fn request(
        &self,
        call_id: &str,
        summary: &str,
        intent: ToolIntent,
        deadline_unix_ms: i64,
    ) -> ApprovalDecision {
        let snap = self.current.read().clone();
        if let Ok(ms) = std::env::var("FINTETHER_POLICY_TEST_HOLD_MS") {
            if let Ok(n) = ms.parse::<u64>() {
                tokio::time::sleep(Duration::from_millis(n)).await;
            }
        }
        snap.approval
            .request_with_full_access(call_id, summary, intent, deadline_unix_ms, self.full_access)
            .await
    }
}

impl ReloadingPolicyApproval {
    pub fn policy_version(&self) -> String {
        self.current.read().version.clone()
    }

    pub fn policy_change_notify(&self) -> Arc<Notify> {
        self.policy_changed.clone()
    }
}
