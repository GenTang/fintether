use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use fintether_agent::hosts::{ApprovalDecision, ApprovalUi};
use fintether_protocol::envelope::now_ms;
use fintether_protocol::tool::ToolIntent;
use parking_lot::Mutex;
use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, BufReader};

#[derive(Debug, Clone, Default, Deserialize)]
pub struct TierPolicy {
    #[serde(default)]
    read: String,
    #[serde(default)]
    write: String,
    #[serde(default)]
    destructive: String,
    #[serde(default)]
    human: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PolicyFile {
    #[serde(default = "default_deny")]
    default: String,
    #[serde(default)]
    tiers: TierPolicy,
}

fn default_deny() -> String {
    "deny".into()
}

#[derive(Clone)]
pub struct PolicyFileApproval {
    policy: PolicyFile,
}

impl PolicyFileApproval {
    #[allow(dead_code)]
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)?;
        let policy: PolicyFile = serde_json::from_str(&text)?;
        Ok(Self::from_policy(policy))
    }

    pub fn from_policy(policy: PolicyFile) -> Self {
        Self { policy }
    }

    pub fn permits_unprompted_read(&self) -> bool {
        matches!(self.tier_rule(ToolIntent::Read), "allow" | "approved")
    }

    pub fn permits_intent(&self, intent: ToolIntent) -> bool {
        matches!(self.tier_rule(intent), "allow" | "approved" | "prompt")
    }

    pub async fn request_with_full_access(
        &self,
        call_id: &str,
        summary: &str,
        intent: ToolIntent,
        deadline_unix_ms: i64,
        full_access: bool,
    ) -> ApprovalDecision {
        match self.tier_rule(intent) {
            "deny" | "denied" => ApprovalDecision::Denied,
            "allow" | "approved" if intent != ToolIntent::Destructive || full_access => {
                ApprovalDecision::Approved
            }
            "prompt" if full_access => ApprovalDecision::Approved,
            "allow" | "approved" | "prompt" => {
                TtyApproval
                    .request(call_id, summary, intent, deadline_unix_ms)
                    .await
            }
            _ => ApprovalDecision::Denied,
        }
    }

    fn tier_rule(&self, intent: ToolIntent) -> &str {
        match intent {
            ToolIntent::Destructive => {
                if !self.policy.tiers.destructive.is_empty() {
                    return &self.policy.tiers.destructive;
                }
            }
            ToolIntent::Read => {
                if !self.policy.tiers.read.is_empty() {
                    return &self.policy.tiers.read;
                }
            }
            ToolIntent::Write => {
                if !self.policy.tiers.write.is_empty() {
                    return &self.policy.tiers.write;
                }
            }
            ToolIntent::Human => {
                if !self.policy.tiers.human.is_empty() {
                    return &self.policy.tiers.human;
                }
            }
        }
        &self.policy.default
    }
}

#[async_trait]
impl ApprovalUi for PolicyFileApproval {
    fn permits_intent(&self, intent: ToolIntent) -> bool {
        PolicyFileApproval::permits_intent(self, intent)
    }

    async fn request(
        &self,
        call_id: &str,
        summary: &str,
        intent: ToolIntent,
        deadline_unix_ms: i64,
    ) -> ApprovalDecision {
        self.request_with_full_access(call_id, summary, intent, deadline_unix_ms, false)
            .await
    }
}

pub struct TtyApproval;

static TTY_PROMPT: Mutex<Option<(String, Arc<AtomicBool>)>> = Mutex::new(None);

#[async_trait]
impl ApprovalUi for TtyApproval {
    async fn request(
        &self,
        call_id: &str,
        summary: &str,
        intent: ToolIntent,
        deadline_unix_ms: i64,
    ) -> ApprovalDecision {
        if !atty::is(atty::Stream::Stdin) {
            return ApprovalDecision::Denied;
        }
        let voided = Arc::new(AtomicBool::new(false));
        {
            let mut gate = TTY_PROMPT.lock();
            if let Some((prev_id, prev_void)) = gate.take() {
                prev_void.store(true, Ordering::SeqCst);
                let _ = prev_id;
            }
            *gate = Some((call_id.to_string(), voided.clone()));
        }
        eprintln!(
            "\n[fintetherd approval] call={call_id} intent={intent:?}\n  {summary}\nAllow? [y/N] "
        );
        let deadline = Duration::from_millis((deadline_unix_ms - now_ms()).max(0) as u64);
        let voided_check = voided.clone();
        let read = tokio::time::timeout(deadline, async {
            let stdin = tokio::io::stdin();
            let mut lines = BufReader::new(stdin).lines();
            if let Ok(Some(line)) = lines.next_line().await {
                if voided_check.load(Ordering::SeqCst) {
                    return false;
                }
                let t = line.trim().to_ascii_lowercase();
                return t == "y" || t == "yes";
            }
            false
        })
        .await;
        {
            let mut gate = TTY_PROMPT.lock();
            if gate.as_ref().is_some_and(|(id, _)| id == call_id) {
                gate.take();
            }
        }
        match read {
            Ok(true) if !voided.load(Ordering::SeqCst) => ApprovalDecision::Approved,
            Ok(_) => ApprovalDecision::Denied,
            Err(_) => {
                voided.store(true, Ordering::SeqCst);
                ApprovalDecision::TimedOut
            }
        }
    }
}

#[cfg(test)]
mod policy_floor_tests {
    use super::*;
    #[tokio::test]
    async fn fullaccess_only_bypasses_prompt_never_explicit_fallback_or_unknown_deny() {
        for intent in [
            ToolIntent::Read,
            ToolIntent::Write,
            ToolIntent::Human,
            ToolIntent::Destructive,
        ] {
            for rule in ["deny", "denied", "unknown"] {
                let policy: PolicyFile =
                    serde_json::from_value(serde_json::json!({"default":rule})).unwrap();
                let approval = PolicyFileApproval::from_policy(policy);
                assert!(!approval.permits_intent(intent));
                assert_eq!(
                    approval
                        .request_with_full_access(
                            "case",
                            "inert summary",
                            intent,
                            now_ms() + 1000,
                            true
                        )
                        .await,
                    ApprovalDecision::Denied
                );
            }
            for rule in ["allow", "approved", "prompt"] {
                let policy:PolicyFile=serde_json::from_value(serde_json::json!({"default":"deny","tiers":{"read":rule,"write":rule,"human":rule,"destructive":rule}})).unwrap();
                let approval = PolicyFileApproval::from_policy(policy);
                assert!(approval.permits_intent(intent));
                assert_eq!(
                    approval
                        .request_with_full_access(
                            "case",
                            "inert summary",
                            intent,
                            now_ms() + 1000,
                            true
                        )
                        .await,
                    ApprovalDecision::Approved
                );
            }
        }
    }
    #[test]
    fn no_default_or_tier_is_deny_not_implicit_allow() {
        let approval = PolicyFileApproval::from_policy(serde_json::from_str("{}").unwrap());
        for intent in [
            ToolIntent::Read,
            ToolIntent::Write,
            ToolIntent::Human,
            ToolIntent::Destructive,
        ] {
            assert!(!approval.permits_intent(intent));
            assert!(!ApprovalUi::permits_intent(&approval, intent));
        }
    }
}
