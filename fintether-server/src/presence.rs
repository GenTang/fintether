use std::collections::HashMap;

use async_trait::async_trait;
use fintether_protocol::envelope::now_ms;
use parking_lot::Mutex;

use crate::traits::PresenceStore;

#[derive(Clone)]
struct Entry {
    user_id: String,
    expires_at_ms: i64,
}

pub struct MemoryPresence {
    inner: Mutex<HashMap<String, Entry>>,
    ttl_ms: i64,
}

impl MemoryPresence {
    pub fn new() -> Self {
        Self::with_ttl_ms(90_000)
    }

    pub fn with_ttl_ms(ttl_ms: i64) -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
            ttl_ms,
        }
    }
}

impl Default for MemoryPresence {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl PresenceStore for MemoryPresence {
    async fn mark_online(&self, device_id: &str, user_id: &str) -> anyhow::Result<()> {
        self.inner.lock().insert(
            device_id.to_string(),
            Entry {
                user_id: user_id.to_string(),
                expires_at_ms: now_ms() + self.ttl_ms,
            },
        );
        Ok(())
    }

    async fn refresh(&self, device_id: &str) -> anyhow::Result<()> {
        let mut g = self.inner.lock();
        if let Some(e) = g.get_mut(device_id) {
            e.expires_at_ms = now_ms() + self.ttl_ms;
        }
        Ok(())
    }

    async fn mark_offline(&self, device_id: &str) -> anyhow::Result<()> {
        self.inner.lock().remove(device_id);
        Ok(())
    }

    async fn is_online(&self, device_id: &str) -> anyhow::Result<bool> {
        let g = self.inner.lock();
        Ok(g.get(device_id)
            .map(|e| e.expires_at_ms > now_ms())
            .unwrap_or(false))
    }

    async fn list_online(&self, user_id: Option<&str>) -> anyhow::Result<Vec<String>> {
        let now = now_ms();
        let g = self.inner.lock();
        Ok(g.iter()
            .filter(|(_, e)| e.expires_at_ms > now)
            .filter(|(_, e)| user_id.map(|u| u == e.user_id).unwrap_or(true))
            .map(|(id, _)| id.clone())
            .collect())
    }
}
