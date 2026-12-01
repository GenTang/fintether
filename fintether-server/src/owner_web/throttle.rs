use std::collections::HashMap;
use std::net::IpAddr;
const WINDOW: i64 = 900;
pub(super) const MAX_SOURCES: usize = 128;
struct Bucket {
    start: i64,
    attempts: usize,
    failures: u32,
    next: i64,
}
impl Bucket {
    fn new(now: i64) -> Self {
        Self {
            start: now,
            attempts: 0,
            failures: 0,
            next: now,
        }
    }
    fn expired(&self, now: i64) -> bool {
        now < self.start || now >= self.start.saturating_add(WINDOW)
    }
    fn allows(&self, now: i64) -> bool {
        self.attempts < 5 && now >= self.next
    }
    fn failed(&mut self, now: i64) {
        self.failures += 1;
        self.next = self
            .next
            .max(now.saturating_add(1i64 << self.failures.min(5).saturating_sub(1)));
    }
}
pub(super) struct Attempt {
    source: IpAddr,
    source_window: i64,
    account_window: i64,
}
pub(super) struct Limits {
    account: Bucket,
    sources: HashMap<IpAddr, Bucket>,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            account: Bucket::new(0),
            sources: HashMap::new(),
        }
    }
}
impl Limits {
    pub fn reserve(&mut self, ip: IpAddr, now: i64) -> Option<Attempt> {
        self.sources.retain(|_, b| !b.expired(now));
        if self.account.expired(now) {
            self.account = Bucket::new(now);
        }
        if !self.sources.contains_key(&ip) && self.sources.len() >= MAX_SOURCES {
            return None;
        }
        if !self.account.allows(now) {
            return None;
        }
        let source = self.sources.entry(ip).or_insert_with(|| Bucket::new(now));
        if !source.allows(now) {
            return None;
        }
        source.attempts += 1;
        self.account.attempts += 1;
        Some(Attempt {
            source: ip,
            source_window: source.start,
            account_window: self.account.start,
        })
    }
    pub fn finish(&mut self, attempt: Attempt, success: bool, now: i64) {
        if let Some(b) = self.sources.get_mut(&attempt.source) {
            if b.start == attempt.source_window {
                if success {
                    *b = Bucket::new(now);
                } else {
                    b.failed(now);
                }
            }
        }
        if self.account.start == attempt.account_window {
            if success {
                self.account = Bucket::new(now);
            } else {
                self.account.failed(now);
            }
        }
    }
    #[cfg(test)]
    pub(super) fn source_failures(&self, ip: IpAddr) -> u32 {
        self.sources.get(&ip).map_or(0, |b| b.failures)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn account_limit_spans_sources_backoff_and_eventual_recovery() {
        let mut limits = Limits::default();
        let mut now = 1000;
        for n in 0..5 {
            let ip = format!("127.0.0.{}", n + 1).parse().unwrap();
            let attempt = limits.reserve(ip, now).unwrap();
            limits.finish(attempt, false, now);
            assert!(limits.reserve("127.0.0.99".parse().unwrap(), now).is_none());
            now += 1 << n;
        }
        assert!(limits
            .reserve("127.0.0.99".parse().unwrap(), 1500)
            .is_none());
        assert!(limits
            .reserve("127.0.0.99".parse().unwrap(), 1900)
            .is_some());
    }
    #[test]
    fn source_map_and_pending_hash_attempts_are_bounded() {
        let mut limits = Limits::default();
        let ip = "127.0.0.1".parse().unwrap();
        for _ in 0..5 {
            assert!(limits.reserve(ip, 1000).is_some());
        }
        assert!(limits.reserve(ip, 1000).is_none());
        for n in 0..MAX_SOURCES {
            let source = std::net::IpAddr::V4(std::net::Ipv4Addr::from(n as u32 + 1));
            limits.sources.insert(source, Bucket::new(1000));
        }
        assert!(limits.reserve("192.0.2.1".parse().unwrap(), 1000).is_none());
        assert!(limits.reserve("192.0.2.1".parse().unwrap(), 1900).is_some());
        assert!(limits.sources.len() <= MAX_SOURCES);
    }
}
