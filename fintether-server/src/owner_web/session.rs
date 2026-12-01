use fintether_protocol::Principal;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::IpAddr;
use subtle::ConstantTimeEq;

pub(super) const SESSION_TTL: i64 = 8 * 60 * 60;
pub(super) const MAX_SESSIONS: usize = 32;
pub(super) const MAX_CHALLENGES: usize = 64;
const CHALLENGE_TTL: i64 = 300;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ChallengeKind {
    Setup,
    Login,
}
struct Challenge {
    kind: ChallengeKind,
    source: IpAddr,
    csrf: String,
    issued: i64,
}
#[derive(Clone)]
pub(super) struct Session {
    pub principal: Principal,
    pub csrf: String,
    pub auth_time: i64,
    pub expires: i64,
}
impl Session {
    pub fn fresh(&self, now: i64) -> bool {
        now >= self.auth_time && now <= self.auth_time.saturating_add(900) && now < self.expires
    }
}
/// Boolean-only facts about a login/setup challenge; never holds values.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct ChallengeCheck {
    pub known: bool,
    pub kind_match: bool,
    pub source_match: bool,
    pub csrf_match: bool,
}
impl ChallengeCheck {
    pub fn reason(&self) -> &'static str {
        if !self.known {
            "login_challenge_unknown_or_expired"
        } else if !self.kind_match {
            "login_challenge_wrong_kind"
        } else if !self.source_match {
            "login_challenge_source_mismatch"
        } else {
            "login_csrf_mismatch"
        }
    }
}
#[derive(Default)]
pub(super) struct Sessions {
    challenges: HashMap<String, Challenge>,
    sessions: HashMap<String, Session>,
}
impl Sessions {
    fn prune(&mut self, now: i64) {
        self.challenges
            .retain(|_, c| now >= c.issued && now < c.issued.saturating_add(CHALLENGE_TTL));
        self.sessions
            .retain(|_, s| now >= s.auth_time && now < s.expires);
    }
    pub fn challenge(
        &mut self,
        kind: ChallengeKind,
        source: IpAddr,
        now: i64,
    ) -> Option<(String, String)> {
        self.prune(now);
        if self.challenges.len() >= MAX_CHALLENGES {
            return None;
        }
        let id = random_token();
        let csrf = random_token();
        self.challenges.insert(
            key(&id),
            Challenge {
                kind,
                source,
                csrf: csrf.clone(),
                issued: now,
            },
        );
        Some((id, csrf))
    }
    pub fn challenge_csrf(&mut self, id: &str, source: IpAddr, now: i64) -> Option<String> {
        self.prune(now);
        let c = self.challenges.get(&key(id))?;
        (valid_token(id) && c.kind == ChallengeKind::Login && c.source == source)
            .then(|| c.csrf.clone())
    }
    pub fn consume(
        &mut self,
        id: &str,
        csrf: &str,
        kind: ChallengeKind,
        source: IpAddr,
        now: i64,
    ) -> bool {
        self.prune(now);
        let Some(c) = self.challenges.get(&key(id)) else {
            return false;
        };
        if !valid_token(id) || c.kind != kind || c.source != source || !secret_eq(&c.csrf, csrf) {
            return false;
        }
        self.challenges.remove(&key(id));
        true
    }
    /// Non-mutating, boolean-only explanation of a failed `consume`.
    pub fn diagnose(
        &mut self,
        id: &str,
        csrf: &str,
        kind: ChallengeKind,
        source: IpAddr,
        now: i64,
    ) -> ChallengeCheck {
        self.prune(now);
        match self.challenges.get(&key(id)) {
            Some(c) if valid_token(id) => ChallengeCheck {
                known: true,
                kind_match: c.kind == kind,
                source_match: c.source == source,
                csrf_match: secret_eq(&c.csrf, csrf),
            },
            _ => ChallengeCheck::default(),
        }
    }
    pub fn issue(&mut self, principal: Principal, now: i64) -> Option<(String, Session)> {
        self.prune(now);
        if self.sessions.len() >= MAX_SESSIONS {
            return None;
        }
        let id = random_token();
        let session = Session {
            principal,
            csrf: random_token(),
            auth_time: now,
            expires: now.saturating_add(SESSION_TTL),
        };
        self.sessions.insert(key(&id), session.clone());
        Some((id, session))
    }
    pub fn get(&mut self, id: &str, now: i64) -> Option<Session> {
        self.prune(now);
        if !valid_token(id) {
            return None;
        }
        self.sessions.get(&key(id)).cloned()
    }
    pub fn rotate(
        &mut self,
        id: &str,
        csrf: &str,
        principal: Principal,
        now: i64,
    ) -> Option<(String, Session)> {
        let session = self.get(id, now)?;
        if !secret_eq(&session.csrf, csrf) || session.principal != principal {
            return None;
        }
        self.sessions.remove(&key(id));
        self.issue(principal, now)
    }
    pub fn logout(&mut self, id: &str, csrf: &str, now: i64) -> bool {
        let Some(session) = self.get(id, now) else {
            return false;
        };
        if !secret_eq(&session.csrf, csrf) {
            return false;
        }
        self.sessions.remove(&key(id));
        true
    }
}
pub(super) fn secret_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}
fn valid_token(token: &str) -> bool {
    token.len() == 64
        && token
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
pub(super) fn random_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}
pub(super) fn storage_key(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

fn key(token: &str) -> String {
    storage_key(token)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn principal() -> fintether_protocol::Principal {
        fintether_protocol::Principal {
            tenant_id: "default".into(),
            issuer: "https://owner.example/identity/local".into(),
            subject: "owner".into(),
        }
    }
    #[test]
    fn sessions_rotate_expire_and_cannot_refresh_auth_time() {
        let mut state = Sessions::default();
        let (id, session) = state.issue(principal(), 1000).unwrap();
        assert!(session.fresh(1900));
        assert!(!session.fresh(1901));
        assert!(state.get(&id, 1901).is_some());
        assert!(state.rotate(&id, "wrong", principal(), 1901).is_none());
        let (new, rotated) = state.rotate(&id, &session.csrf, principal(), 1901).unwrap();
        assert!(state.get(&id, 1901).is_none());
        assert!(rotated.fresh(1901));
        assert!(!state.logout(&new, "wrong", 1901));
        assert!(state.logout(&new, &rotated.csrf, 1901));
        assert!(state.get(&new, 1901).is_none());
        let (expiry, _) = state.issue(principal(), 2000).unwrap();
        assert!(state.get(&expiry, 2000 + SESSION_TTL).is_none());
    }
    #[test]
    fn challenge_is_single_use_source_and_context_bound() {
        let mut state = Sessions::default();
        let ip = "127.0.0.1".parse().unwrap();
        let (id, csrf) = state.challenge(ChallengeKind::Setup, ip, 1000).unwrap();
        assert!(!state.consume(&id, &csrf, ChallengeKind::Login, ip, 1000));
        assert!(!state.consume(
            &id,
            &csrf,
            ChallengeKind::Setup,
            "127.0.0.2".parse().unwrap(),
            1000
        ));
        assert!(!state.consume(&id, "wrong", ChallengeKind::Setup, ip, 1000));
        assert!(state.consume(&id, &csrf, ChallengeKind::Setup, ip, 1000));
        assert!(!state.consume(&id, &csrf, ChallengeKind::Setup, ip, 1000));
        let (id, csrf) = state.challenge(ChallengeKind::Login, ip, 1000).unwrap();
        assert!(!state.consume(&id, &csrf, ChallengeKind::Login, ip, 1300));
    }
    #[test]
    fn caps_fail_closed_and_expiry_reclaims_memory() {
        let mut state = Sessions::default();
        let ip = "127.0.0.1".parse().unwrap();
        for _ in 0..MAX_SESSIONS {
            assert!(state.issue(principal(), 1000).is_some());
        }
        assert!(state.issue(principal(), 1000).is_none());
        for _ in 0..MAX_CHALLENGES {
            assert!(state.challenge(ChallengeKind::Setup, ip, 1000).is_some());
        }
        assert!(state.challenge(ChallengeKind::Setup, ip, 1000).is_none());
        assert!(state.challenge(ChallengeKind::Setup, ip, 1300).is_some());
        assert!(state.issue(principal(), 1000 + SESSION_TTL).is_some());
        assert!(state.get("agent-token", 1000).is_none());
    }
}
