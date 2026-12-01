use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use sha2::{Digest, Sha256};

use fintether_protocol::session_policy::MAX_HTTP_BODY_BYTES;

static HTTP_WINDOWS: OnceLock<Mutex<HashMap<String, (Instant, u32)>>> = OnceLock::new();
const HTTP_RATE_PER_SEC: u32 = 64;

static HTTP_IN_FLIGHT_BY_CALLER: OnceLock<Mutex<HashMap<String, u64>>> = OnceLock::new();

fn http_windows() -> &'static Mutex<HashMap<String, (Instant, u32)>> {
    HTTP_WINDOWS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn http_in_flight_by_caller() -> &'static Mutex<HashMap<String, u64>> {
    HTTP_IN_FLIGHT_BY_CALLER.get_or_init(|| Mutex::new(HashMap::new()))
}
const HTTP_MAX_IN_FLIGHT_PER_CALLER: u64 = 12;

pub fn max_http_body_bytes() -> usize {
    MAX_HTTP_BODY_BYTES
}

pub fn normalize_bearer(authorization: Option<&str>) -> Option<String> {
    authorization
        .map(str::trim)
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim)
        .map(String::from)
        .or_else(|| authorization.map(str::trim).map(String::from))
}

pub fn caller_rate_key(authorization: Option<&str>) -> String {
    let raw = normalize_bearer(authorization).unwrap_or_else(|| "anonymous".into());
    let mut h = Sha256::new();
    h.update(raw.as_bytes());
    hex::encode(h.finalize())
}

pub fn check_http_rate_limit(caller_key: &str) -> Result<(), &'static str> {
    let now = Instant::now();
    let mut map = http_windows().lock();
    match map.get_mut(caller_key) {
        Some((t, n)) if now.duration_since(*t) < Duration::from_secs(1) => {
            *n += 1;
            if *n > HTTP_RATE_PER_SEC {
                return Err("rate limit exceeded");
            }
        }
        Some((t, n)) => {
            if now.duration_since(*t) >= Duration::from_secs(1) {
                *t = now;
                *n = 1;
            }
        }
        None => {
            map.insert(caller_key.to_string(), (now, 1));
        }
    }
    Ok(())
}

pub struct HttpInFlightGuard {
    caller_key: String,
}

impl HttpInFlightGuard {
    pub fn enter(caller_key: &str) -> Result<Self, &'static str> {
        let mut map = http_in_flight_by_caller().lock();
        let n = map.entry(caller_key.to_string()).or_insert(0);
        if *n >= HTTP_MAX_IN_FLIGHT_PER_CALLER {
            return Err("too many concurrent requests for this caller");
        }
        *n += 1;
        Ok(Self {
            caller_key: caller_key.to_string(),
        })
    }
}

impl Drop for HttpInFlightGuard {
    fn drop(&mut self) {
        let mut map = http_in_flight_by_caller().lock();
        if let Some(n) = map.get_mut(&self.caller_key) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                map.remove(&self.caller_key);
            }
        }
    }
}

/// Global cap for legacy callers/tests that do not pass a per-caller key.
static HTTP_IN_FLIGHT: AtomicU64 = AtomicU64::new(0);
const HTTP_MAX_IN_FLIGHT: u64 = 48;

#[allow(dead_code)]
pub struct GlobalHttpInFlightGuard;

#[allow(dead_code)]
impl GlobalHttpInFlightGuard {
    pub fn enter() -> Result<Self, &'static str> {
        let n = HTTP_IN_FLIGHT.fetch_add(1, Ordering::SeqCst);
        if n >= HTTP_MAX_IN_FLIGHT {
            HTTP_IN_FLIGHT.fetch_sub(1, Ordering::SeqCst);
            return Err("too many concurrent admin requests");
        }
        Ok(Self)
    }
}

#[allow(dead_code)]
impl Drop for GlobalHttpInFlightGuard {
    fn drop(&mut self) {
        HTTP_IN_FLIGHT.fetch_sub(1, Ordering::SeqCst);
    }
}
