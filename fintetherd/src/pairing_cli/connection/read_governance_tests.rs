//! F-5..F-8: §6.4 GovernanceSource hook on the actual owner tool path (`Reader`),
//! with the test-only mock source injected. Design:
//! docs/design/2026-11-21_remote-approval-and-finshield-governance.md §6.1, §6.4.
use super::*;
use crate::governance::{mock::MockGovernance, GovernanceGate};
use fintether_protocol::owner_read::{ApprovalDecision, ReadArguments};
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

const ORACLE: &str = "GOVERNANCE_READ_ORACLE";

fn reader(dir: &tempfile::TempDir, policy_text: &str) -> (PathBuf, Reader) {
    let root = dir.path().join("root");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("a.txt"), ORACLE).unwrap();
    let policy = dir.path().join("policy");
    std::fs::write(&policy, policy_text).unwrap();
    std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o600)).unwrap();
    let (_, r) = super::read::test_parse_reader(
        vec![
            "--read-root".into(),
            root.clone().into(),
            "--write-root".into(),
            root.clone().into(),
            "--policy-file".into(),
            policy.into(),
        ],
        dir.path(),
    )
    .unwrap();
    (root, r.unwrap())
}

fn call(n: u32, tool: &str, intent: ToolIntent, path: &str, content: Option<&str>) -> ReadCall {
    let args = ReadArguments {
        path: path.into(),
        content: content.map(str::to_string),
        ..Default::default()
    };
    ReadCall {
        call_id: format!("00000000-0000-0000-0000-00000000f{n:03x}"),
        client_id: "https://client.example/doc".into(),
        // First-party default grant (F-5 "with a default grant").
        grant_id: "default-grant".into(),
        device_id: "device".into(),
        tool: tool.into(),
        args_digest: ReadCall::args_digest(&args).unwrap(),
        arguments: args,
        intent,
        expires_at: now_ms() + 10000,
    }
}

fn read(n: u32) -> ReadCall {
    call(n, "fs_read", ToolIntent::Read, "a.txt", None)
}

fn write(n: u32) -> ReadCall {
    call(
        n,
        "fs_write",
        ToolIntent::Write,
        "w.txt",
        Some("GOVERNED_WRITE"),
    )
}

fn identity() -> super::super::execution_ledger::Identity {
    super::super::execution_ledger::Identity {
        owner: fintether_protocol::Principal {
            tenant_id: "self".into(),
            issuer: "https://owner.example".into(),
            subject: "owner".into(),
        },
        origin: "https://gateway.example".into(),
        device_id: "device".into(),
        device_key: "11".repeat(32),
        gateway_key: "22".repeat(32),
        session: "33".repeat(32),
    }
}

fn gate(m: MockGovernance) -> GovernanceGate {
    GovernanceGate::new(Arc::new(m), None)
}

fn leaks(r: &ReadResult) -> bool {
    serde_json::to_string(&r.result).unwrap().contains(ORACLE)
}

/// F-5: fresh governance forbidding fs_write → denied on the daemon tool path, no pause,
/// no write; the same write is paused (not denied) with no governance configured.
#[tokio::test]
async fn f5_fresh_governance_forbidding_fs_write_denies_on_tool_path() {
    let d = tempfile::tempdir().unwrap();
    let (root, mut r) = reader(
        &d,
        r#"{"default":"deny","tiers":{"read":"allow","write":"allow"}}"#,
    );
    // Baseline: no source configured → behaviour unchanged (write pauses for approval).
    let w1 = write(1);
    let base = r
        .execute(&w1, "device", d.path(), Some(&identity().owner))
        .await
        .unwrap();
    assert!(
        base.approval.is_some() && base.error_code.is_none(),
        "{base:?}"
    );
    r.attach_governance(gate(MockGovernance::forbidding(now_ms(), "fs_write")));
    let out = r
        .execute(&write(2), "device", d.path(), Some(&identity().owner))
        .await
        .unwrap();
    assert_eq!(out.error_code.as_deref(), Some("policy_denied"), "{out:?}");
    assert!(out.approval.is_none());
    assert!(!root.join("w.txt").exists());
    // Reads governance allows still work.
    let ok = r
        .execute(&read(3), "device", d.path(), Some(&identity().owner))
        .await
        .unwrap();
    assert!(ok.error_code.is_none() && leaks(&ok), "{ok:?}");
    // Already-paused write cannot be approved past a governance deny (owner approval
    // cannot grant what governance forbids, §6.1.1).
    let a = base.approval.unwrap();
    let res = r
        .decide(
            &w1,
            &ApprovalDecision::from_needs(&a, "approve", now_ms()),
            &identity(),
            d.path(),
        )
        .await
        .unwrap();
    assert_eq!(res.error_code.as_deref(), Some("approval_stale"), "{res:?}");
    assert!(!root.join("w.txt").exists());
    let audit = std::fs::read_to_string(d.path().join("owner-wss-audit/events.jsonl")).unwrap();
    assert!(audit.contains("governance_decision") && audit.contains("\"deny\""));
    let stale: Vec<serde_json::Value> = audit
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .filter(|event: &serde_json::Value| {
            event["kind"] == "approval_decision"
                && event
                    .get("payload")
                    .and_then(|p| p.get("result"))
                    .or_else(|| event.get("result"))
                    == Some(&serde_json::Value::String("approval_stale".into()))
        })
        .collect();
    assert!(!stale.is_empty(), "stale approval_decision must be written");
    let request_id = stale[0]
        .pointer("/payload/request_id")
        .or_else(|| stale[0].get("request_id"))
        .and_then(|v| v.as_str());
    assert_eq!(request_id, Some(a.request_id.as_str()));
}

/// F-6: stale, unsigned, or digest-mismatched governance → every call fails closed,
/// reads included; a pending approval becomes approval_stale.
#[tokio::test]
async fn f6_stale_unsigned_or_mismatched_governance_fails_closed_including_reads() {
    let now = now_ms();
    let mut stale = MockGovernance::fresh(now);
    stale.expires_at = now - 1;
    let mut unsigned = MockGovernance::fresh(now);
    unsigned.signed = false;
    let mut mismatch = MockGovernance::fresh(now);
    mismatch.digest_ok = false;
    for (i, m) in [stale, unsigned, mismatch].into_iter().enumerate() {
        let d = tempfile::tempdir().unwrap();
        let (root, mut r) = reader(
            &d,
            r#"{"default":"deny","tiers":{"read":"allow","write":"allow"}}"#,
        );
        let w10 = write(10);
        let pending = r
            .execute(&w10, "device", d.path(), Some(&identity().owner))
            .await
            .unwrap()
            .approval
            .unwrap();
        r.attach_governance(gate(m));
        let rd = r
            .execute(&read(11), "device", d.path(), Some(&identity().owner))
            .await
            .unwrap();
        assert_eq!(
            rd.error_code.as_deref(),
            Some("policy_denied"),
            "case {i}: {rd:?}"
        );
        assert!(!leaks(&rd));
        let wr = r
            .execute(&write(12), "device", d.path(), Some(&identity().owner))
            .await
            .unwrap();
        assert_eq!(
            wr.error_code.as_deref(),
            Some("policy_denied"),
            "case {i}: {wr:?}"
        );
        let res = r
            .decide(
                &w10,
                &ApprovalDecision::from_needs(&pending, "approve", now_ms()),
                &identity(),
                d.path(),
            )
            .await
            .unwrap();
        assert_eq!(
            res.error_code.as_deref(),
            Some("approval_stale"),
            "case {i}: {res:?}"
        );
        assert!(!root.join("w.txt").exists());
    }
}

/// F-7: governance `require_approval` forces an owner approval even where local policy
/// allows unprompted (full-access precedence is covered at L1 in `governance::tests`).
#[tokio::test]
async fn f7_governance_require_approval_still_requires_approval() {
    let d = tempfile::tempdir().unwrap();
    let (_, mut r) = reader(&d, r#"{"default":"deny","tiers":{"read":"allow"}}"#);
    r.attach_governance(gate(MockGovernance::requiring_approval(
        now_ms(),
        "fs_read",
    )));
    let c = read(20);
    let out = r
        .execute(&c, "device", d.path(), Some(&identity().owner))
        .await
        .unwrap();
    assert!(!leaks(&out), "no read before approval");
    let a = out.approval.expect("require_approval must pause");
    let res = r
        .decide(
            &c,
            &ApprovalDecision::from_needs(&a, "approve", now_ms()),
            &identity(),
            d.path(),
        )
        .await
        .unwrap();
    assert!(res.error_code.is_none() && leaks(&res), "{res:?}");
}

/// F-8: after a newer version is accepted, an older still-unexpired version is rejected
/// (anti-rollback) and every call fails closed, including after restart (persisted floor).
#[tokio::test]
async fn f8_rollback_to_older_unexpired_version_fails_closed() {
    let d = tempfile::tempdir().unwrap();
    let floor = d.path().join("governance-floor");
    let (_, mut r) = reader(&d, r#"{"default":"deny","tiers":{"read":"allow"}}"#);
    let mut newer = MockGovernance::fresh(now_ms());
    newer.version = 7;
    r.attach_governance(GovernanceGate::new(Arc::new(newer), Some(floor.clone())));
    let ok = r
        .execute(&read(30), "device", d.path(), Some(&identity().owner))
        .await
        .unwrap();
    assert!(ok.error_code.is_none() && leaks(&ok), "{ok:?}");
    let mut older = MockGovernance::fresh(now_ms());
    older.version = 6;
    assert!(older.is_fresh_now());
    r.attach_governance(GovernanceGate::new(Arc::new(older), Some(floor.clone())));
    let out = r
        .execute(&read(31), "device", d.path(), Some(&identity().owner))
        .await
        .unwrap();
    assert_eq!(out.error_code.as_deref(), Some("policy_denied"), "{out:?}");
    assert!(!leaks(&out));
    let audit = std::fs::read_to_string(d.path().join("owner-wss-audit/events.jsonl")).unwrap();
    assert!(audit.contains("governance_rollback"));
}

/// Negative: governance configured but unavailable (no bundle loaded) → fail closed for
/// every call, reads included; no silent fallback to local policy (§6.1.2).
#[tokio::test]
async fn configured_but_unavailable_governance_fails_closed_for_every_call() {
    let d = tempfile::tempdir().unwrap();
    let (root, mut r) = reader(
        &d,
        r#"{"default":"deny","tiers":{"read":"allow","write":"allow"}}"#,
    );
    let warm = read(40);
    let first = r
        .execute(&warm, "device", d.path(), Some(&identity().owner))
        .await
        .unwrap();
    assert!(leaks(&first));
    let mut m = MockGovernance::fresh(now_ms());
    m.loaded = false;
    r.attach_governance(gate(m));
    for c in [read(41), write(42)] {
        let out = r
            .execute(&c, "device", d.path(), Some(&identity().owner))
            .await
            .unwrap();
        assert_eq!(out.error_code.as_deref(), Some("policy_denied"), "{out:?}");
        assert!(out.approval.is_none() && !leaks(&out));
    }
    // Redelivery of an earlier call must not serve data while governance fails closed.
    let again = r
        .execute(&warm, "device", d.path(), Some(&identity().owner))
        .await
        .unwrap();
    assert!(!leaks(&again), "{again:?}");
    assert!(!root.join("w.txt").exists());
}

/// The pause path on execute() passes the pinned owner principal into governance.
#[tokio::test]
async fn pause_path_passes_owner_principal_to_governance() {
    let d = tempfile::tempdir().unwrap();
    let (_, mut r) = reader(
        &d,
        r#"{"default":"deny","tiers":{"read":"allow","write":"prompt"}}"#,
    );
    let mock = std::sync::Arc::new(MockGovernance::fresh(now_ms()));
    r.attach_governance(GovernanceGate::new(mock.clone(), None));
    let owner = identity().owner;
    let out = r
        .execute(&write(40), "device", d.path(), Some(&owner))
        .await
        .unwrap();
    assert!(
        out.approval.is_some() && out.error_code.is_none(),
        "{out:?}"
    );
    assert_eq!(
        mock.last_principal.lock().expect("mock principal").as_ref(),
        Some(&owner),
        "governance at pause must see the owner principal"
    );
}
