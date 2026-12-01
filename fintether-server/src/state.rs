use std::collections::HashMap;
use std::sync::Arc;

use fintether_protocol::auth::DeviceAuthChallenge;
use fintether_protocol::envelope::now_ms;
use fintether_protocol::task::TaskResult;
use parking_lot::Mutex;
use serde_json::Value;
use tokio::sync::{mpsc, oneshot};

pub struct PendingCall {
    pub device_id: String,
    pub caller_user: Option<String>,
    pub args_hash: String,
    pub response_tx: oneshot::Sender<Value>,
}

pub struct DeviceSession {
    pub device_id: String,
    pub user_id: String,
    pub connection_id: uuid::Uuid,
    pub connection_count: u64,
    pub outbound: mpsc::Sender<String>,
    pub last_seq: u64,
    /// Ask the gateway WS forwarder to close this connection (revoke / key copied).
    pub session_close: Option<mpsc::Sender<(u16, String)>>,
}

#[derive(Clone)]
pub struct PendingAuth {
    pub challenge: DeviceAuthChallenge,
    pub user_id: String,
    pub outbound: mpsc::Sender<String>,
    pub connection_count: u64,
    pub policy_version: Option<String>,
}

pub struct GatewayState {
    pub sessions: Mutex<HashMap<String, DeviceSession>>,
    pub connection_counts: Mutex<HashMap<String, u64>>, // device_id -> max seen connection_count
    pub processed_calls: Mutex<HashMap<String, Value>>, // call_id -> result (idempotency)
    /// call_id → (result, stored_at_ms)
    pub task_results: Mutex<HashMap<String, (TaskResult, i64)>>,
    pub pending: Mutex<HashMap<String, PendingCall>>,
    pub pending_auth: Mutex<HashMap<String, PendingAuth>>, // nonce -> auth state
    pub spent_nonces: Mutex<HashMap<String, i64>>,         // nonce -> spent at ms
    /// MCP `get_task` tenant scope: call_id -> (user_id, target_device_id, recorded_at_ms, counts_toward_cap)
    pub task_callers: Mutex<HashMap<String, (String, String, i64, bool)>>,
    pub task_results_terminal: Mutex<HashMap<String, i64>>,
    pub device_policy_version: Mutex<HashMap<String, String>>,
}

impl GatewayState {
    pub fn new() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            connection_counts: Mutex::new(HashMap::new()),
            processed_calls: Mutex::new(HashMap::new()),
            task_results: Mutex::new(HashMap::new()),
            pending: Mutex::new(HashMap::new()),
            pending_auth: Mutex::new(HashMap::new()),
            spent_nonces: Mutex::new(HashMap::new()),
            task_callers: Mutex::new(HashMap::new()),
            task_results_terminal: Mutex::new(HashMap::new()),
            device_policy_version: Mutex::new(HashMap::new()),
        }
    }
}

impl Default for GatewayState {
    fn default() -> Self {
        Self::new()
    }
}

const SPENT_NONCE_TTL_MS: i64 = 3_600_000;
const TASK_CALLER_TTL_MS: i64 = 3_600_000;
const PROCESSED_CALLS_CAP: usize = 4_096;
const TASK_CALLERS_PER_USER: usize = 1_024;
const TASK_COMPLETED_CALLERS_PER_USER: usize = 1_024;

impl GatewayState {
    pub fn prune_stale_maps(&self) {
        let now = now_ms();
        self.spent_nonces
            .lock()
            .retain(|_, at| now.saturating_sub(*at) < SPENT_NONCE_TTL_MS);
        let mut processed = self.processed_calls.lock();
        if processed.len() > PROCESSED_CALLS_CAP {
            let excess = processed.len() - PROCESSED_CALLS_CAP;
            let keys: Vec<String> = processed.keys().take(excess).cloned().collect();
            for k in keys {
                processed.remove(&k);
            }
        }
        self.task_callers
            .lock()
            .retain(|_, (_, _, at, _)| now.saturating_sub(*at) < TASK_CALLER_TTL_MS);
        self.task_results_terminal
            .lock()
            .retain(|_, at| now.saturating_sub(*at) < TASK_CALLER_TTL_MS);
        self.prune_task_results_age(now);
    }

    fn task_caller_cap_per_user() -> usize {
        std::env::var("FINTETHER_TASK_CALLERS_PER_USER")
            .ok()
            .and_then(|s| s.parse().ok())
            .filter(|n| *n > 0)
            .unwrap_or(TASK_CALLERS_PER_USER)
    }

    fn task_completed_cap_per_user() -> usize {
        std::env::var("FINTETHER_TASK_COMPLETED_CALLERS_PER_USER")
            .ok()
            .and_then(|s| s.parse().ok())
            .filter(|n| *n > 0)
            .unwrap_or(TASK_COMPLETED_CALLERS_PER_USER)
    }

    pub fn insert_task_result(&self, call_id: &str, result: TaskResult) {
        let now = now_ms();
        self.task_results
            .lock()
            .insert(call_id.to_string(), (result, now));
        self.task_results_terminal
            .lock()
            .insert(call_id.to_string(), now);
        self.prune_task_results_age(now);
    }

    pub fn task_result_already_stored(&self, call_id: &str) -> bool {
        self.task_results_terminal.lock().contains_key(call_id)
    }

    pub fn expected_task_device(&self, call_id: &str) -> Option<String> {
        self.task_callers
            .lock()
            .get(call_id)
            .map(|(_, dev, _, _)| dev.clone())
    }

    fn prune_task_results_age(&self, now: i64) {
        self.task_results
            .lock()
            .retain(|_, (_, at)| now.saturating_sub(*at) < TASK_CALLER_TTL_MS);
    }

    fn remove_task_results_for_call(&self, call_id: &str) {
        self.task_results.lock().remove(call_id);
        self.task_results_terminal.lock().remove(call_id);
    }

    fn evict_excess_completed_for_user(&self, user_id: &str) {
        let cap = Self::task_completed_cap_per_user();
        let now = now_ms();
        let drop_ids: Vec<String> = {
            let mut m = self.task_callers.lock();
            m.retain(|_, (_, _, at, _)| now.saturating_sub(*at) < TASK_CALLER_TTL_MS);
            let mut completed: Vec<(String, i64)> = m
                .iter()
                .filter(|(_, (uid, _, _, counts))| uid == user_id && !*counts)
                .map(|(id, (_, _, at, _))| (id.clone(), *at))
                .collect();
            if completed.len() <= cap {
                return;
            }
            completed.sort_by_key(|(_, at)| *at);
            let excess = completed.len().saturating_sub(cap);
            completed
                .into_iter()
                .take(excess)
                .map(|(id, _)| id)
                .collect()
        };
        for call_id in drop_ids {
            self.task_callers.lock().remove(&call_id);
            self.remove_task_results_for_call(&call_id);
        }
    }

    pub fn register_task_caller(
        &self,
        call_id: &str,
        user_id: &str,
        device_id: &str,
    ) -> Result<(), &'static str> {
        let now = now_ms();
        let mut m = self.task_callers.lock();
        m.retain(|_, (_, _, at, _)| now.saturating_sub(*at) < TASK_CALLER_TTL_MS);
        if let Some((uid, dev, at, _)) = m.get(call_id) {
            if uid == user_id && dev == device_id {
                if now.saturating_sub(*at) < TASK_CALLER_TTL_MS {
                    return Ok(());
                }
                m.remove(call_id);
            } else {
                return Err("call_id already bound to another task");
            }
        }
        let cap = Self::task_caller_cap_per_user();
        let active = m
            .values()
            .filter(|(uid, _, _, counts)| uid == user_id && *counts)
            .count();
        if active >= cap {
            return Err("task owner map full for user");
        }
        m.insert(
            call_id.to_string(),
            (user_id.to_string(), device_id.to_string(), now, true),
        );
        Ok(())
    }

    pub fn complete_task_caller(&self, call_id: &str) {
        let user_id = {
            let mut m = self.task_callers.lock();
            if let Some((uid, _dev, _at, counts)) = m.get_mut(call_id) {
                *counts = false;
                Some(uid.clone())
            } else {
                None
            }
        };
        if let Some(uid) = user_id {
            self.evict_excess_completed_for_user(&uid);
        }
    }

    pub fn release_task_caller(&self, call_id: &str) {
        self.task_callers.lock().remove(call_id);
    }
}

pub use fintether_protocol::WS_CLOSE_KEY_COPIED;

pub type SharedState = Arc<GatewayState>;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Mutex, MutexGuard};

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    fn lock_task_caller_env() -> MutexGuard<'static, ()> {
        ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[test]
    fn task_completed_entries_evict_oldest_for_user() {
        let _env = lock_task_caller_env();
        std::env::set_var("FINTETHER_TASK_CALLERS_PER_USER", "32");
        std::env::set_var("FINTETHER_TASK_COMPLETED_CALLERS_PER_USER", "2");
        let s = GatewayState::new();
        s.register_task_caller("c1", "user-a", "dev-a").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
        s.register_task_caller("c2", "user-a", "dev-a").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
        s.register_task_caller("c3", "user-a", "dev-a").unwrap();
        s.complete_task_caller("c1");
        s.complete_task_caller("c2");
        s.complete_task_caller("c3");
        let owners = s.task_callers.lock();
        assert!(!owners.contains_key("c1"), "oldest completed entry evicted");
        assert!(owners.contains_key("c2"));
        assert!(owners.contains_key("c3"));
    }

    #[test]
    fn task_caller_cap_freed_on_complete_not_on_remove() {
        let _env = lock_task_caller_env();
        std::env::set_var("FINTETHER_TASK_CALLERS_PER_USER", "2");
        let s = GatewayState::new();
        s.register_task_caller("c1", "user-a", "dev-a").unwrap();
        s.register_task_caller("c2", "user-a", "dev-a").unwrap();
        assert_eq!(
            s.register_task_caller("c3", "user-a", "dev-a"),
            Err("task owner map full for user")
        );
        s.complete_task_caller("c1");
        s.register_task_caller("c3", "user-a", "dev-a").unwrap();
        assert!(s.task_callers.lock().contains_key("c2"));
        let owners = s.task_callers.lock();
        match owners.get("c1") {
            Some((uid, _, _, _)) if uid == "user-a" => {}
            other => panic!("owner map entry {other:?}"),
        }
    }
}
