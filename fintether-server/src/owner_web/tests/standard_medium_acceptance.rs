//! Medium author-side Standard acceptance cases: S-1, S-2, S-3, AC-5, AC-6.
//! Design: docs/design/2026-11-21_remote-approval-and-finshield-governance.md
//! §9.3 oracles 3/4 (lines 1012-1013), §9.4 S-1..S-3 (lines 1130-1132), §9.5 AC-5/AC-6 (lines 1142-1143), §10 (line 1162).
//! In-process gateway scope only: device-log and real-process (/proc of a separate gateway) halves are
//! covered by the fintetherd unit tests and the L2 integration suites respectively.
//! Secret values are never printed; assertion messages name the secret kind only.
use super::pairing::{consent_code, exchange_request, grant_device, register_reference};
use super::standard_small::{
    json_request, mcp_call, mcp_text, mint_code, pause_for, register_and_token,
};
use super::*;
use fintether_protocol::Principal;
use std::time::{Duration, Instant};

const CLIENT: &str = "https://reference.example/client.json";

fn reference_token(app: &OwnerApp, owner: &Principal, device: &str) -> Vec<String> {
    let mut s = app.pairing_store.lock();
    register_reference(&mut s, owner);
    let code = consent_code(&mut s, owner, device, 1_000_000);
    let issued = s
        .token_oauth(owner, exchange_request(&code), 1_000_000)
        .unwrap();
    let mut secrets = vec![code, issued.access_token.clone()];
    if let Ok(v) = serde_json::to_value(&issued) {
        if let Some(r) = v.get("refresh_token").and_then(|r| r.as_str()) {
            secrets.push(r.to_string());
        }
    }
    secrets
}

fn audit_events(dir: &std::path::Path) -> (String, Vec<serde_json::Value>) {
    let path = dir.join("auth/owner-audit.jsonl");
    let report = fintether_audit::verify_chain(&path).unwrap();
    assert!(report.ok, "S-1: gateway owner audit chain must verify");
    assert!(
        report.records > 0,
        "S-1: gateway owner audit must not be empty"
    );
    let text = std::fs::read_to_string(&path).unwrap();
    let events = text
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .collect();
    (text, events)
}

fn field<'a>(e: &'a serde_json::Value, k: &str) -> Option<&'a serde_json::Value> {
    e.get(k).or_else(|| e.get("payload").and_then(|f| f.get(k)))
}

fn scan_tree(root: &std::path::Path, needles: &[(&str, String)]) -> usize {
    let mut hits = 0;
    let mut stack = vec![root.to_path_buf()];
    while let Some(p) = stack.pop() {
        if p.is_dir() {
            for e in std::fs::read_dir(&p).unwrap() {
                stack.push(e.unwrap().path());
            }
        } else if let Ok(bytes) = std::fs::read(&p) {
            for (kind, n) in needles {
                if !n.is_empty() && bytes.windows(n.len()).any(|w| w == n.as_bytes()) {
                    eprintln!("S-3 match: {kind} in {}", p.display());
                    hits += 1;
                }
            }
        }
    }
    hits
}

/// S-1 + S-2 + S-3: one owner approval journey; gateway audit chain verifies, §10 minimum approval
/// events carry request_id / call_id / grant_id / args_digest / client correlation, and no secret
/// generated in the run appears in any on-disk file or this process's environment/cmdline.
#[tokio::test]
async fn s1_s2_s3_gateway_audit_chain_event_coverage_and_secret_scan() {
    let (dir, app, _clock) = make();
    provision(&app).await;
    let device = grant_device(&app, 41);
    let owner = app.state.lock().owner.clone().unwrap();
    let secrets = reference_token(&app, &owner, &device.device.device_id);
    let (cookie, csrf) = login(&app).await;
    let pairing_code = mint_code(&app, &cookie, &csrf).await;
    let record = pause_for(
        &app,
        &owner,
        &secrets[1],
        &device.device.device_id,
        CLIENT,
        1_000_000,
    );
    // Production admission path (device_ws / mcp_adapter) records the pending approval.
    app.owner_audit.approval(&record).unwrap();
    let decision = app
        .route(
            Context::PublicTls,
            peer(),
            json_request(
                &format!("/v1/approvals/{}/decision", record.needs.request_id),
                serde_json::json!({
                    "request_id": record.needs.request_id,
                    "args_digest": record.needs.args_digest,
                    "decision": "approve"
                }),
                Some((&cookie, &csrf)),
            ),
        )
        .await;
    assert_eq!(decision.status(), 200, "owner decision must succeed");
    let poll = app
        .route(
            Context::PublicTls,
            peer(),
            mcp_call(
                &secrets[1],
                "get_task",
                serde_json::json!({"request_id": record.needs.request_id}),
            ),
        )
        .await;
    assert_eq!(poll.status(), 200);

    // S-1
    let (text, events) = audit_events(dir.path());
    // S-2: needs_approval issued + owner decision, correlated.
    let approvals: Vec<_> = events
        .iter()
        .filter(|e| e["kind"] == "approval")
        .filter(|e| {
            field(e, "request_id").and_then(|v| v.as_str()) == Some(&record.needs.request_id)
        })
        .collect();
    assert!(
        approvals.len() >= 2,
        "S-2: pending and decided approval events required, got {}",
        approvals.len()
    );
    let states: Vec<_> = approvals
        .iter()
        .filter_map(|e| field(e, "state").map(|s| s.to_string()))
        .collect();
    assert!(
        states.iter().any(|s| s.contains("pending")),
        "S-2 states {states:?}"
    );
    assert!(
        states.iter().any(|s| s.contains("approved")),
        "S-2 states {states:?}"
    );
    for e in &approvals {
        assert_eq!(
            field(e, "call_id").and_then(|v| v.as_str()),
            Some(record.call.call_id.as_str())
        );
        assert_eq!(
            field(e, "args_digest").and_then(|v| v.as_str()),
            Some(record.needs.args_digest.as_str())
        );
        assert_eq!(
            field(e, "grant_id").and_then(|v| v.as_str()),
            Some(format!("id:{}", record.grant_id).as_str())
        );
        assert!(field(e, "client_id_digest")
            .and_then(|v| v.as_str())
            .is_some_and(|d| d.starts_with("sha256:")));
        assert!(field(e, "policy_version")
            .and_then(|v| v.as_str())
            .is_some_and(|p| !p.is_empty()));
        assert_eq!(
            field(e, "device_id").and_then(|v| v.as_str()),
            Some(device.device.device_id.as_str())
        );
    }
    // S-3 (§9.3 oracle 4, in-process scope)
    let needles = vec![
        ("oauth_code", secrets[0].clone()),
        ("access_token", secrets[1].clone()),
        ("refresh_token", secrets.get(2).cloned().unwrap_or_default()),
        ("pairing_code", pairing_code.clone()),
        ("owner_password", PASSWORD.to_string()),
        (
            "owner_session_cookie",
            cookie
                .split_once('=')
                .map(|(_, v)| v.to_string())
                .unwrap_or_default(),
        ),
        ("owner_csrf", csrf.clone()),
    ];
    for (kind, n) in &needles {
        assert!(
            !n.is_empty() || *kind == "refresh_token",
            "S-3 needle {kind} must be captured"
        );
        assert!(
            !text.contains(n.as_str()),
            "S-3: {kind} found in gateway audit"
        );
    }
    assert_eq!(
        scan_tree(dir.path(), &needles),
        0,
        "S-3: secret found in gateway data dir"
    );
    #[cfg(target_os = "linux")]
    for proc_file in ["/proc/self/cmdline", "/proc/self/environ"] {
        let bytes = std::fs::read(proc_file).unwrap_or_default();
        for (kind, n) in &needles {
            if !n.is_empty() {
                assert!(
                    !bytes.windows(n.len()).any(|w| w == n.as_bytes()),
                    "S-3: {kind} found in {proc_file}"
                );
            }
        }
    }
}

/// AC-5 (response-body oracle, Standard single-owner/cross-grant scope): a second client grant on a
/// second device sees nothing of the first grant's device_id / call_id / request_id / target.
#[tokio::test]
async fn ac5_cross_grant_responses_contain_no_other_grant_identifiers() {
    let (_dir, app, _clock) = make();
    provision(&app).await;
    let one = grant_device(&app, 43);
    let two = grant_device(&app, 44);
    let owner = app.state.lock().owner.clone().unwrap();
    let token1 = reference_token(&app, &owner, &one.device.device_id)[1].clone();
    let token2 = {
        let mut s = app.pairing_store.lock();
        register_and_token(
            &mut s,
            &owner,
            &two.device.device_id,
            "https://other.example/client.json",
            "http://127.0.0.1:23457/callback",
            1_000_000,
        )
    };
    let record = pause_for(
        &app,
        &owner,
        &token1,
        &one.device.device_id,
        CLIENT,
        1_000_000,
    );
    let forbidden = [
        one.device.device_id.clone(),
        record.call.call_id.clone(),
        record.needs.request_id.clone(),
        record.needs.args_digest.clone(),
        record.needs.nonce.clone(),
    ];
    let probes = [
        (
            "get_task",
            serde_json::json!({"request_id": record.needs.request_id}),
        ),
        (
            "get_task",
            serde_json::json!({"request_id": record.call.call_id}),
        ),
        (
            "fs_read",
            serde_json::json!({"device_id": one.device.device_id, "path": "owned.txt"}),
        ),
    ];
    let mut bodies = vec![];
    for (name, args) in probes {
        let r = app
            .route(Context::PublicTls, peer(), mcp_call(&token2, name, args))
            .await;
        bodies.push(r.body().clone());
    }
    let mut list = req("POST", "/mcp", ORIGIN, "", &[]);
    list.headers_mut()
        .insert("content-type", "application/json".parse().unwrap());
    list.headers_mut()
        .insert("authorization", format!("Bearer {token2}").parse().unwrap());
    *list.body_mut() =
        serde_json::json!({"jsonrpc":"2.0","id":"l","method":"tools/list"}).to_string();
    bodies.push(
        app.route(Context::PublicTls, peer(), list)
            .await
            .body()
            .clone(),
    );
    for (i, body) in bodies.iter().enumerate() {
        for f in &forbidden {
            assert!(
                !body.contains(f.as_str()),
                "AC-5: probe {i} leaked another grant's identifier"
            );
        }
    }
    let task = mcp_text(&bodies[0]);
    assert_eq!(task["error_code"], "not_found", "AC-5 get_task: {task}");
    // Per-device default grants are not shared across machines (B-9/B-10 aspect).
    let grants = app.pairing_store.lock().list_grants(&owner).unwrap();
    let other = grants
        .iter()
        .find(|g| g.client_id == "https://other.example/client.json")
        .unwrap();
    let shown = format!("{other:?}");
    assert!(
        !shown.contains(one.device.device_id.as_str()),
        "AC-5: second grant spans first device"
    );
}

fn p95(mut v: Vec<Duration>) -> Duration {
    v.sort();
    v[(v.len() * 95).div_ceil(100) - 1]
}

/// AC-6 (in-process loopback proxy, 100 runs): approval admission → needs_approval record p95 ≤ 1 s;
/// owner decision → state visible via get_task p95 ≤ 2 s. Excludes device/network transit.
#[tokio::test]
async fn ac6_in_process_approval_latency_p95_within_design_bounds() {
    let (_dir, app, _clock) = make();
    provision(&app).await;
    let device = grant_device(&app, 45);
    let owner = app.state.lock().owner.clone().unwrap();
    let token = reference_token(&app, &owner, &device.device.device_id)[1].clone();
    let (cookie, csrf) = login(&app).await;
    let (mut admit, mut visible) = (vec![], vec![]);
    for _ in 0..100 {
        let t0 = Instant::now();
        let record = pause_for(
            &app,
            &owner,
            &token,
            &device.device.device_id,
            CLIENT,
            1_000_000,
        );
        app.owner_audit.approval(&record).unwrap();
        admit.push(t0.elapsed());
        let t1 = Instant::now();
        let d = app
            .route(
                Context::PublicTls,
                peer(),
                json_request(
                    &format!("/v1/approvals/{}/decision", record.needs.request_id),
                    serde_json::json!({
                        "request_id": record.needs.request_id,
                        "args_digest": record.needs.args_digest,
                        "decision": "deny"
                    }),
                    Some((&cookie, &csrf)),
                ),
            )
            .await;
        assert_eq!(d.status(), 200, "AC-6 decision: {}", d.body());
        let poll = app
            .route(
                Context::PublicTls,
                peer(),
                mcp_call(
                    &token,
                    "get_task",
                    serde_json::json!({"request_id": record.needs.request_id}),
                ),
            )
            .await;
        assert_eq!(poll.status(), 200);
        let task = mcp_text(poll.body());
        assert_ne!(task["error_code"], "not_found", "AC-6 get_task: {task}");
        assert_ne!(
            task["state"], "pending",
            "AC-6 decision not visible: {task}"
        );
        visible.push(t1.elapsed());
    }
    let (a, v) = (p95(admit), p95(visible));
    eprintln!("AC-6 in-process p95: admission={a:?} decision_to_get_task={v:?} (n=100)");
    assert!(a <= Duration::from_secs(1), "AC-6 needs_approval p95 {a:?}");
    assert!(
        v <= Duration::from_secs(2),
        "AC-6 decision→get_task p95 {v:?}"
    );
}

/// S-2 (fixed by CORRELATION_ID_KEYS): §10 needs device_id correlation (enrollment bind, approvals),
/// but fintether-audit `redact_value` replaces any >=32-char all-hex string with "<redacted>", and
/// Standard device_ids are 32 hex chars, so the gateway owner audit loses device_id.
#[test]
fn s2_device_id_survives_gateway_audit_redaction() {
    let device_id = "f31f5d967197f8859f3fb184cee0857f";
    let out = fintether_audit::redact_value(serde_json::json!({ "device_id": device_id }));
    assert_eq!(out["device_id"], device_id);
}
