use async_trait::async_trait;
use parking_lot::Mutex;
use serde_json::json;
use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::traits::AuditSink;

pub struct MemoryAudit {
    pub lines: Mutex<Vec<serde_json::Value>>,
}

impl MemoryAudit {
    pub fn new() -> Self {
        Self {
            lines: Mutex::new(vec![]),
        }
    }
}

impl Default for MemoryAudit {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl AuditSink for MemoryAudit {
    async fn record_event(&self, kind: &str, fields: serde_json::Value) -> anyhow::Result<()> {
        self.lines.lock().push(json!({
            "kind": kind,
            "fields": fields,
        }));
        Ok(())
    }
}

pub struct DevNotifier {
    pub events: Mutex<Vec<String>>,
    duplicate_alerts: Mutex<HashMap<String, Instant>>,
}

impl DevNotifier {
    pub fn new() -> Self {
        Self {
            events: Mutex::new(vec![]),
            duplicate_alerts: Mutex::new(HashMap::new()),
        }
    }
}

impl Default for DevNotifier {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl crate::traits::Notifier for DevNotifier {
    async fn device_offline(&self, device_id: &str, call_id: &str) -> anyhow::Result<()> {
        self.events
            .lock()
            .push(format!("offline:{device_id}:{call_id}"));
        Ok(())
    }

    async fn key_copied(&self, device_id: &str) -> anyhow::Result<()> {
        self.events.lock().push(format!("key_copied:{device_id}"));
        Ok(())
    }

    async fn duplicate_session_alert(&self, device_id: &str, user_id: &str) -> anyhow::Result<()> {
        let mut map = self.duplicate_alerts.lock();
        let now = Instant::now();
        map.retain(|_, t| now.duration_since(*t) < Duration::from_secs(120));
        if map.contains_key(device_id) {
            return Ok(());
        }
        map.insert(device_id.to_string(), now);
        self.events
            .lock()
            .push(format!("duplicate_session:{device_id}:owner={user_id}"));
        Ok(())
    }
}
