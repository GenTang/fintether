//! §6.4 `GovernanceSource` attachment point (F-5..F-8).
//!
//! Design: `docs/design/2026-11-21_remote-approval-and-finshield-governance.md`
//! §6.1 (precedence), §6.4 (contract). v1 ships **no** `GovernanceSource`
//! implementation; the only implementor is the `#[cfg(test)]` mock below.
//! Startup still refuses any configured source identifier (`validate_governance_source`),
//! so a shipped v1 binary always runs with no source (behaviour unchanged, §6.1.3).
//!
//! When a source is attached the daemon fails closed (§6.1.2) on: `is_fresh` false,
//! expiry / lifetime > 24 h, a version below the highest accepted one (anti-rollback),
//! an unusable anti-rollback floor, or an unresolvable canonical target.

use std::path::PathBuf;
use std::sync::Arc;

use fintether_protocol::owner_read::ApprovalTarget;
use fintether_protocol::tool::ToolIntent;
use fintether_protocol::Principal;
use parking_lot::Mutex;

/// Maximum bundle lifetime (§6.4 "maximum lifetime 24 hours"), in ms.
pub(crate) const MAX_LIFETIME_MS: i64 = 24 * 60 * 60 * 1000;

/// Tri-state governance decision (§6.4).
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GovernanceVerdict {
    Allow,
    RequireApproval,
    Deny,
}

/// `decide()` request (§6.4): tool, intent, args_digest, target, principal,
/// device_id, client_id, grant_id. On the owner tool path the principal is the
/// pinned owner at both pause (`execute`) and `decide()`.
#[allow(dead_code)]
pub(crate) struct GovernanceRequest<'a> {
    pub tool: &'a str,
    pub intent: ToolIntent,
    pub args_digest: &'a str,
    pub target: &'a ApprovalTarget,
    pub principal: Option<&'a Principal>,
    pub device_id: &'a str,
    pub client_id: &'a str,
    pub grant_id: &'a str,
}

/// §6.4 contract. Times are unix milliseconds (device wall clock).
pub(crate) trait GovernanceSource: Send + Sync {
    fn source_id(&self) -> &str;
    /// Monotonic bundle version.
    fn version(&self) -> u64;
    fn issued_at(&self) -> i64;
    fn expires_at(&self) -> i64;
    fn digest(&self) -> &str;
    fn signer_id(&self) -> &str;
    /// False if expired, signature invalid, digest mismatched, rolled back, or no bundle loaded.
    fn is_fresh(&self, now: i64) -> bool;
    fn decide(&self, request: &GovernanceRequest<'_>) -> GovernanceVerdict;
}

/// Result of consulting the gate. `FailClosed` is §6.1.2: deny every call, reads included.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GovernanceOutcome {
    Allow,
    RequireApproval,
    Deny,
    FailClosed(&'static str),
}

impl GovernanceOutcome {
    /// Governance forbids the call (deny or fail-closed).
    pub(crate) fn forbids(self) -> bool {
        matches!(self, Self::Deny | Self::FailClosed(_))
    }
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::RequireApproval => "require_approval",
            Self::Deny => "deny",
            Self::FailClosed(why) => why,
        }
    }
}

/// Daemon-side wrapper: freshness, lifetime and anti-rollback enforcement around a source.
pub(crate) struct GovernanceGate {
    source: Arc<dyn GovernanceSource>,
    /// Highest accepted version; `Err` if the persisted floor is unusable (fail closed).
    floor: Mutex<Result<u64, ()>>,
    floor_path: Option<PathBuf>,
}

impl GovernanceGate {
    /// Attach a source. `floor_path` persists the highest accepted version (§6.4 anti-rollback).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn new(source: Arc<dyn GovernanceSource>, floor_path: Option<PathBuf>) -> Self {
        let floor = match &floor_path {
            None => Ok(0),
            Some(p) => match std::fs::read_to_string(p) {
                Ok(text) => text.trim().parse::<u64>().map_err(|_| ()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
                Err(_) => Err(()),
            },
        };
        Self {
            source,
            floor: Mutex::new(floor),
            floor_path,
        }
    }

    pub(crate) fn source(&self) -> &dyn GovernanceSource {
        self.source.as_ref()
    }

    fn persist(&self, version: u64) -> bool {
        let Some(path) = &self.floor_path else {
            return true;
        };
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let tmp = path.with_extension("tmp");
        let _ = std::fs::remove_file(&tmp);
        let ok = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)
            .and_then(|mut f| {
                f.write_all(version.to_string().as_bytes())?;
                f.sync_all()
            })
            .and_then(|_| std::fs::rename(&tmp, path))
            .is_ok();
        if !ok {
            let _ = std::fs::remove_file(&tmp);
        }
        ok
    }

    /// Consult governance for one call at device time `now` (unix ms).
    pub(crate) fn evaluate(&self, now: i64, request: &GovernanceRequest<'_>) -> GovernanceOutcome {
        let s = self.source.as_ref();
        let mut floor = self.floor.lock();
        let Ok(accepted) = *floor else {
            return GovernanceOutcome::FailClosed("governance_floor_unavailable");
        };
        let version = s.version();
        if version < accepted {
            return GovernanceOutcome::FailClosed("governance_rollback");
        }
        if !s.is_fresh(now) {
            return GovernanceOutcome::FailClosed("governance_not_fresh");
        }
        let (issued, expires) = (s.issued_at(), s.expires_at());
        if now > expires || issued > expires || expires.saturating_sub(issued) > MAX_LIFETIME_MS {
            return GovernanceOutcome::FailClosed("governance_expired");
        }
        if version > accepted {
            if !self.persist(version) {
                return GovernanceOutcome::FailClosed("governance_floor_unavailable");
            }
            *floor = Ok(version);
        }
        drop(floor);
        match s.decide(request) {
            GovernanceVerdict::Allow => GovernanceOutcome::Allow,
            GovernanceVerdict::RequireApproval => GovernanceOutcome::RequireApproval,
            GovernanceVerdict::Deny => GovernanceOutcome::Deny,
        }
    }
}

/// Local (policy.json / tools.toml tier) decision before governance is applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LocalDecision {
    Allow,
    Prompt,
    Deny,
}

/// §6.1 precedence. `governance` is `None` when no source is configured (§6.1.3):
/// full-access turns `prompt` into `allow`, `deny` stays deny (§6.2). With governance
/// configured it is the ceiling (§6.1.1): deny/fail-closed wins, `require_approval`
/// is never skipped by full-access, and full-access is inert (conservative reading of
/// §6.2 "when governance is not configured").
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn effective(
    governance: Option<GovernanceOutcome>,
    local: LocalDecision,
    full_access: bool,
) -> LocalDecision {
    match governance {
        None if full_access && local == LocalDecision::Prompt => LocalDecision::Allow,
        None => local,
        Some(g) if g.forbids() => LocalDecision::Deny,
        Some(_) if local == LocalDecision::Deny => LocalDecision::Deny,
        Some(GovernanceOutcome::RequireApproval) => LocalDecision::Prompt,
        Some(_) => local,
    }
}

#[cfg(test)]
pub(crate) mod mock {
    //! Test-only mock source (v1 ships no implementation).
    use super::*;
    use std::collections::BTreeSet;

    pub(crate) struct MockGovernance {
        pub version: u64,
        pub issued_at: i64,
        pub expires_at: i64,
        pub signed: bool,
        pub digest_ok: bool,
        pub loaded: bool,
        pub forbidden: BTreeSet<String>,
        pub require_approval: BTreeSet<String>,
        pub last_principal: std::sync::Mutex<Option<Principal>>,
    }

    impl MockGovernance {
        pub(crate) fn fresh(now: i64) -> Self {
            Self {
                version: 2,
                issued_at: now - 1_000,
                expires_at: now + 3_600_000,
                signed: true,
                digest_ok: true,
                loaded: true,
                forbidden: BTreeSet::new(),
                require_approval: BTreeSet::new(),
                last_principal: std::sync::Mutex::new(None),
            }
        }
        pub(crate) fn forbidding(now: i64, tool: &str) -> Self {
            let mut m = Self::fresh(now);
            m.forbidden.insert(tool.into());
            m
        }
        pub(crate) fn is_fresh_now(&self) -> bool {
            self.is_fresh(fintether_protocol::envelope::now_ms())
        }
        pub(crate) fn requiring_approval(now: i64, tool: &str) -> Self {
            let mut m = Self::fresh(now);
            m.require_approval.insert(tool.into());
            m
        }
    }

    impl GovernanceSource for MockGovernance {
        fn source_id(&self) -> &str {
            "mock"
        }
        fn version(&self) -> u64 {
            self.version
        }
        fn issued_at(&self) -> i64 {
            self.issued_at
        }
        fn expires_at(&self) -> i64 {
            self.expires_at
        }
        fn digest(&self) -> &str {
            "sha256:mock"
        }
        fn signer_id(&self) -> &str {
            "test-signer"
        }
        fn is_fresh(&self, now: i64) -> bool {
            self.loaded && self.signed && self.digest_ok && now <= self.expires_at
        }
        fn decide(&self, r: &GovernanceRequest<'_>) -> GovernanceVerdict {
            *self.last_principal.lock().expect("mock principal") = r.principal.cloned();
            if self.forbidden.contains(r.tool) {
                GovernanceVerdict::Deny
            } else if self.require_approval.contains(r.tool) {
                GovernanceVerdict::RequireApproval
            } else {
                GovernanceVerdict::Allow
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::mock::MockGovernance;
    use super::*;

    const NOW: i64 = 1_800_000_000_000;

    fn target() -> ApprovalTarget {
        ApprovalTarget::path("a.txt")
    }
    fn req<'a>(tool: &'a str, intent: ToolIntent, t: &'a ApprovalTarget) -> GovernanceRequest<'a> {
        GovernanceRequest {
            tool,
            intent,
            args_digest: "digest",
            target: t,
            principal: None,
            device_id: "device",
            client_id: "client",
            grant_id: "default-grant",
        }
    }
    fn gate(m: MockGovernance) -> GovernanceGate {
        GovernanceGate::new(Arc::new(m), None)
    }

    /// F-5 (L1): fresh governance forbidding fs_write wins over full-access and a default grant.
    #[test]
    fn f5_fresh_forbid_beats_full_access_and_default_grant() {
        let t = target();
        let g = gate(MockGovernance::forbidding(NOW, "fs_write"));
        let out = g.evaluate(NOW, &req("fs_write", ToolIntent::Write, &t));
        assert_eq!(out, GovernanceOutcome::Deny);
        for local in [LocalDecision::Allow, LocalDecision::Prompt] {
            assert_eq!(effective(Some(out), local, true), LocalDecision::Deny);
        }
        let read = g.evaluate(NOW, &req("fs_read", ToolIntent::Read, &t));
        assert_eq!(read, GovernanceOutcome::Allow);
        assert_eq!(
            effective(Some(read), LocalDecision::Allow, true),
            LocalDecision::Allow
        );
    }

    /// F-6 (L1): stale, unsigned, digest-mismatched → fail closed for reads too.
    #[test]
    fn f6_stale_unsigned_or_digest_mismatch_fail_closed_including_reads() {
        let t = target();
        let mut stale = MockGovernance::fresh(NOW);
        stale.expires_at = NOW - 1;
        let mut unsigned = MockGovernance::fresh(NOW);
        unsigned.signed = false;
        let mut mismatch = MockGovernance::fresh(NOW);
        mismatch.digest_ok = false;
        let mut too_long = MockGovernance::fresh(NOW);
        too_long.expires_at = too_long.issued_at + MAX_LIFETIME_MS + 1;
        for m in [stale, unsigned, mismatch, too_long] {
            let out = gate(m).evaluate(NOW, &req("fs_read", ToolIntent::Read, &t));
            assert!(out.forbids(), "{out:?}");
            assert_eq!(
                effective(Some(out), LocalDecision::Allow, false),
                LocalDecision::Deny
            );
        }
    }

    /// F-7 (L1): require_approval is not skipped by full-access.
    #[test]
    fn f7_require_approval_not_skipped_by_full_access() {
        let t = target();
        let out = gate(MockGovernance::requiring_approval(NOW, "fs_write"))
            .evaluate(NOW, &req("fs_write", ToolIntent::Write, &t));
        assert_eq!(out, GovernanceOutcome::RequireApproval);
        assert_eq!(
            effective(Some(out), LocalDecision::Prompt, true),
            LocalDecision::Prompt
        );
        assert_eq!(
            effective(Some(out), LocalDecision::Allow, true),
            LocalDecision::Prompt
        );
        // Contrast: no governance → full-access turns prompt into allow (§6.2).
        assert_eq!(
            effective(None, LocalDecision::Prompt, true),
            LocalDecision::Allow
        );
        assert_eq!(
            effective(None, LocalDecision::Deny, true),
            LocalDecision::Deny
        );
    }

    /// F-8 (L1): an older, still-unexpired version after a newer one is rejected, also
    /// across restart via the persisted floor; fail closed for reads.
    #[test]
    fn f8_rollback_to_older_unexpired_version_fails_closed_and_persists() {
        let d = tempfile::tempdir().unwrap();
        let floor = d.path().join("governance-floor");
        let t = target();
        let mut newer = MockGovernance::fresh(NOW);
        newer.version = 5;
        let g = GovernanceGate::new(Arc::new(newer), Some(floor.clone()));
        assert_eq!(
            g.evaluate(NOW, &req("fs_read", ToolIntent::Read, &t)),
            GovernanceOutcome::Allow
        );
        assert_eq!(std::fs::read_to_string(&floor).unwrap(), "5");
        let mut older = MockGovernance::fresh(NOW);
        older.version = 4;
        older.expires_at = NOW + 3_600_000; // still unexpired
        assert!(older.is_fresh(NOW));
        let g = GovernanceGate::new(Arc::new(older), Some(floor.clone()));
        assert_eq!(
            g.evaluate(NOW, &req("fs_read", ToolIntent::Read, &t)),
            GovernanceOutcome::FailClosed("governance_rollback")
        );
        std::fs::write(&floor, "not-a-number").unwrap();
        let g = GovernanceGate::new(Arc::new(MockGovernance::fresh(NOW)), Some(floor));
        assert_eq!(
            g.evaluate(NOW, &req("fs_read", ToolIntent::Read, &t)),
            GovernanceOutcome::FailClosed("governance_floor_unavailable")
        );
    }

    /// Negative: configured but unavailable (no bundle loaded) → fail closed for every call.
    #[test]
    fn configured_but_unavailable_source_fails_closed_for_every_call() {
        let t = target();
        let mut m = MockGovernance::fresh(NOW);
        m.loaded = false;
        let g = gate(m);
        for (tool, intent) in [
            ("fs_read", ToolIntent::Read),
            ("fs_write", ToolIntent::Write),
            ("echo", ToolIntent::Destructive),
        ] {
            let out = g.evaluate(NOW, &req(tool, intent, &t));
            assert_eq!(out, GovernanceOutcome::FailClosed("governance_not_fresh"));
            assert_eq!(
                effective(Some(out), LocalDecision::Allow, true),
                LocalDecision::Deny
            );
        }
    }
}
