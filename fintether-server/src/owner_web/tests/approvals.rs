use super::*;
#[tokio::test]
async fn approval_detail_requires_owner_even_when_request_unknown() {
    let (_dir, app, _) = make();
    provision(&app).await;
    let path = "/v1/approvals/01J00000000000000000000000";
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            req("GET", path, ORIGIN, "", &[])
        )
        .await
        .status(),
        401
    );
    let (cookie, _) = login(&app).await;
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            req("GET", path, ORIGIN, &cookie, &[])
        )
        .await
        .status(),
        404
    );
}

use super::pairing::{consent_code, exchange_request, grant_device, register_reference};
use fintether_protocol::owner_read::{ApprovalTarget, NeedsApproval, ReadArguments, ReadCall};
pub(super) fn pause(
    app: &OwnerApp,
    owner: &Principal,
    token: &str,
    device: &str,
    key: &str,
    now: i64,
) -> crate::pairing_store::ApprovalRecord {
    let args = ReadArguments {
        content: None,
        path: "owned.txt".into(),
        ..Default::default()
    };
    let call = ReadCall {
        call_id: uuid::Uuid::new_v4().to_string(),
        client_id: "https://reference.example/client.json".into(),
        grant_id: app.pairing_store.lock().list_grants(owner).unwrap()[0]
            .grant_id
            .clone(),
        device_id: device.into(),
        tool: "fs_read".into(),
        args_digest: ReadCall::args_digest(&args).unwrap(),
        arguments: args,
        intent: fintether_protocol::tool::ToolIntent::Read,
        expires_at: now + 10000,
    };
    let need = NeedsApproval {
        request_id: ulid::Ulid::new().to_string(),
        device_id: device.into(),
        call_id: call.call_id.clone(),
        tool: call.tool.clone(),
        intent: call.intent,
        args_digest: call.args_digest.clone(),
        policy_version: "sha256:fixture-policy:builtin-fs-read-v1".into(),
        summary: "read <owned.txt>".into(),
        target: ApprovalTarget {
            kind: "path".into(),
            value: "owned.txt".into(),
        },
        long_running: false,
        expires_at: now + 600000,
        nonce: hex::encode(rand::random::<[u8; 16]>()),
    };
    app.pairing_store
        .lock()
        .pause_approval(
            owner,
            token,
            call,
            need,
            crate::pairing_store::ApprovalKeys {
                device_key: key.into(),
                gateway_signing_key_id: app.signer.signing_key_id().into(),
            },
            now,
        )
        .unwrap()
}

/// Missing owner form `csrf` is 403 before any mutation (not 400/404).
#[tokio::test]
async fn owner_form_missing_csrf_is_forbidden_before_state_change() {
    let (_dir, app, _) = make();
    provision(&app).await;
    let device = grant_device(&app, 106);
    let owner = app.state.lock().owner.clone().unwrap();
    let token = {
        let mut s = app.pairing_store.lock();
        register_reference(&mut s, &owner);
        let code = consent_code(&mut s, &owner, &device.device.device_id, 1000000);
        s.token_oauth(&owner, exchange_request(&code), 1000000)
            .unwrap()
            .access_token
    };
    let r = pause(
        &app,
        &owner,
        &token,
        &device.device.device_id,
        &device.device.public_key_hex,
        1000000,
    );
    let path = format!("/v1/approvals/{}", r.needs.request_id);
    let decision = format!("{path}/decision");
    let (cookie, csrf) = login(&app).await;
    let missing = req(
        "POST",
        &decision,
        ORIGIN,
        &cookie,
        &[
            ("request_id", &r.needs.request_id),
            ("args_digest", &r.needs.args_digest),
            ("decision", "deny"),
        ],
    );
    assert_eq!(
        app.route(Context::PublicTls, peer(), missing)
            .await
            .status(),
        403,
        "missing csrf on approval decision form"
    );
    let detail = app
        .route(
            Context::PublicTls,
            peer(),
            req("GET", &path, ORIGIN, &cookie, &[]),
        )
        .await;
    assert!(
        detail.body().contains("pending"),
        "missing csrf must not decide approval"
    );
    let wrong = req(
        "POST",
        &decision,
        ORIGIN,
        &cookie,
        &[
            ("csrf", "not-the-session-token"),
            ("request_id", &r.needs.request_id),
            ("args_digest", &r.needs.args_digest),
            ("decision", "deny"),
        ],
    );
    assert_eq!(
        app.route(Context::PublicTls, peer(), wrong).await.status(),
        403,
        "wrong csrf on approval decision form"
    );
    let logout_missing = req("POST", "/owner/logout", ORIGIN, &cookie, &[]);
    assert_eq!(
        app.route(Context::PublicTls, peer(), logout_missing)
            .await
            .status(),
        403,
        "missing csrf on logout form"
    );
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            req("GET", "/owner", ORIGIN, &cookie, &[])
        )
        .await
        .status(),
        200,
        "logout without csrf must not end session"
    );
    let _ = csrf;
}

#[tokio::test]
async fn canonical_approval_owner_http_is_single_use_fresh_guarded_and_durable() {
    let (dir, app, clock) = make();
    provision(&app).await;
    let device = grant_device(&app, 105);
    let owner = app.state.lock().owner.clone().unwrap();
    let token = {
        let mut s = app.pairing_store.lock();
        register_reference(&mut s, &owner);
        let code = consent_code(&mut s, &owner, &device.device.device_id, 1000000);
        s.token_oauth(&owner, exchange_request(&code), 1000000)
            .unwrap()
            .access_token
    };
    let r = pause(
        &app,
        &owner,
        &token,
        &device.device.device_id,
        &device.device.public_key_hex,
        1000000,
    );
    let path = format!("/v1/approvals/{}", r.needs.request_id);
    let decision = format!("{path}/decision");
    let (cookie, csrf) = login(&app).await;
    let before = app
        .route(
            Context::PublicTls,
            peer(),
            req("GET", &path, ORIGIN, &cookie, &[]),
        )
        .await;
    assert_eq!(before.status(), 200);
    assert!(before.body().contains("pending"));
    // /v1 is the JSON owner API; wording belongs to the protected HTML page.
    assert!(before.headers()["content-type"]
        .to_str()
        .unwrap()
        .starts_with("application/json"));
    let page_path = format!("/approvals/{}", r.needs.request_id);
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            req("GET", &page_path, ORIGIN, "", &[])
        )
        .await
        .status(),
        401
    );
    let mut agent_page = req("GET", &page_path, ORIGIN, &cookie, &[]);
    agent_page
        .headers_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    assert_eq!(
        app.route(Context::PublicTls, peer(), agent_page)
            .await
            .status(),
        401
    );
    let page = app
        .route(
            Context::PublicTls,
            peer(),
            req("GET", &page_path, ORIGIN, &cookie, &[]),
        )
        .await;
    assert_eq!(page.status(), 200);
    assert!(page.headers()["content-type"]
        .to_str()
        .unwrap()
        .starts_with("text/html"));
    assert!(page.body().contains("exact paused operation"));
    assert!(!page.body().contains("Mutable tools remain unavailable"));
    assert!(page
        .body()
        .contains("No permission for future calls is created"));
    assert!(page.body().contains(&format!("action=\"{decision}\"")));
    let post = |digest: &str, csrf: &str| {
        req(
            "POST",
            &decision,
            ORIGIN,
            &cookie,
            &[
                ("csrf", csrf),
                ("request_id", &r.needs.request_id),
                ("args_digest", digest),
                ("decision", "approve"),
            ],
        )
    };
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            post(&r.needs.args_digest, "invalid")
        )
        .await
        .status(),
        403
    );
    assert_eq!(
        app.route(Context::PublicTls, peer(), post("sha256:wrong", &csrf))
            .await
            .status(),
        409
    );
    let mut cross = post(&r.needs.args_digest, &csrf);
    cross
        .headers_mut()
        .insert("origin", "https://evil.example".parse().unwrap());
    assert_eq!(
        app.route(Context::PublicTls, peer(), cross).await.status(),
        403
    );
    let mut agent = post(&r.needs.args_digest, &csrf);
    agent
        .headers_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    assert_eq!(
        app.route(Context::PublicTls, peer(), agent).await.status(),
        401
    );
    let result = app
        .route(
            Context::PublicTls,
            peer(),
            post(&r.needs.args_digest, &csrf),
        )
        .await;
    assert_eq!(result.status(), 200);
    assert!(result.body().contains("approved") && result.body().contains("false"));
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            post(&r.needs.args_digest, &csrf)
        )
        .await
        .status(),
        409
    );
    let mut wrong = serde_json::to_value(&owner).unwrap();
    wrong["subject"] = serde_json::json!("different-owner");
    let wrong: Principal = serde_json::from_value(wrong).unwrap();
    assert_eq!(
        app.pairing_store
            .lock()
            .approval_detail(&wrong, &r.needs.request_id, 1000001)
            .err(),
        Some(crate::pairing_store::PairingError::Denied)
    );
    let mut reopened = PairingStore::open(dir.path().join("auth/owner.sqlite3"), ORIGIN).unwrap();
    let restored = reopened
        .approval_detail(&owner, &r.needs.request_id, 1000001)
        .unwrap();
    assert_eq!(restored.state, "approved");
    assert_eq!(restored.needs, r.needs);
    assert_eq!(restored.device_key, device.device.public_key_hex);
    assert_eq!(
        reopened
            .poll_approval(&owner, "foreign-grant", &r.needs.request_id, 1000001)
            .err(),
        Some(crate::pairing_store::PairingError::NotFound)
    );
    clock.0.store(1901, Ordering::SeqCst);
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            post(&r.needs.args_digest, &csrf)
        )
        .await
        .status(),
        401
    );
    clock.0.store(1000, Ordering::SeqCst);
    let denied = pause(
        &app,
        &owner,
        &token,
        &device.device.device_id,
        &device.device.public_key_hex,
        1000000,
    );
    assert_eq!(
        reopened
            .decide_approval(
                &owner,
                &denied.needs.request_id,
                &denied.needs.args_digest,
                "deny",
                app.signer.signing_key_id(),
                1000001
            )
            .unwrap()
            .state,
        "denied"
    );
    let expired = pause(
        &app,
        &owner,
        &token,
        &device.device.device_id,
        &device.device.public_key_hex,
        1000000,
    );
    assert!(reopened
        .decide_approval(
            &owner,
            &expired.needs.request_id,
            &expired.needs.args_digest,
            "approve",
            app.signer.signing_key_id(),
            1600001
        )
        .is_err());
    assert_eq!(
        reopened
            .approval_detail(&owner, &expired.needs.request_id, 1600001)
            .unwrap()
            .state,
        "expired"
    );
    let key_drift = pause(
        &app,
        &owner,
        &token,
        &device.device.device_id,
        &device.device.public_key_hex,
        1000000,
    );
    assert!(reopened
        .decide_approval(
            &owner,
            &key_drift.needs.request_id,
            &key_drift.needs.args_digest,
            "approve",
            "changed-signing-key",
            1000001
        )
        .is_err());
    assert_eq!(
        reopened
            .approval_detail(&owner, &key_drift.needs.request_id, 1000001)
            .unwrap()
            .state,
        "cancelled"
    );
    let revoked = pause(
        &app,
        &owner,
        &token,
        &device.device.device_id,
        &device.device.public_key_hex,
        1000000,
    );
    let claimed = reopened
        .start_approval(&owner, &r.needs.request_id, 1000001)
        .unwrap();
    let dispatch = fintether_protocol::owner_read::ApprovalDispatch {
        call: claimed.call.clone(),
        decision: fintether_protocol::owner_read::ApprovalDecision::from_needs(
            &claimed.needs,
            "approve",
            claimed.decided_at.unwrap(),
        ),
    };
    reopened
        .check_approval_dispatch(&owner, &dispatch, app.signer.signing_key_id(), 1000001)
        .unwrap();
    assert!(
        reopened
            .start_approval(&owner, &r.needs.request_id, 1000001)
            .is_err(),
        "single-use dispatch claim"
    );
    assert!(reopened
        .check_approval_dispatch(&owner, &dispatch, "wrong-key", 1000001)
        .is_err());
    reopened.revoke_grant(&owner, &r.grant_id, 1000001).unwrap();
    assert!(
        reopened
            .check_approval_dispatch(&owner, &dispatch, app.signer.signing_key_id(), 1000001)
            .is_err(),
        "revoked in-flight approval cannot dispatch/accept result"
    );

    assert_eq!(
        reopened
            .approval_detail(&owner, &revoked.needs.request_id, 1000001)
            .unwrap()
            .state,
        "cancelled"
    );
    assert_eq!(
        reopened
            .approval_detail(&owner, &r.needs.request_id, 1000001)
            .unwrap()
            .state,
        "cancelled"
    );
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            post(&r.needs.args_digest, &csrf)
        )
        .await
        .status(),
        410
    );
}

#[tokio::test]
async fn completed_terminal_data_poll_does_not_extend_original_expiry() {
    let (_dir, app, _clock) = make();
    provision(&app).await;
    let device = grant_device(&app, 106);
    let owner = app.state.lock().owner.clone().unwrap();
    let token = {
        let mut s = app.pairing_store.lock();
        register_reference(&mut s, &owner);
        let code = consent_code(&mut s, &owner, &device.device.device_id, 1000000);
        s.token_oauth(&owner, exchange_request(&code), 1000000)
            .unwrap()
            .access_token
    };
    let r = pause(
        &app,
        &owner,
        &token,
        &device.device.device_id,
        &device.device.public_key_hex,
        1000000,
    );
    let mut s = app.pairing_store.lock();
    s.decide_approval(
        &owner,
        &r.needs.request_id,
        &r.needs.args_digest,
        "approve",
        app.signer.signing_key_id(),
        1000001,
    )
    .unwrap();
    s.start_approval(&owner, &r.needs.request_id, 1000001)
        .unwrap();
    let result = fintether_protocol::owner_read::ReadResult {
        call_id: r.call.call_id.clone(),
        request_digest: r.call.digest().unwrap(),
        result: Some(serde_json::json!({"content":"UNIT_PRIVATE_RESULT"})),
        error_code: None,
        approval: None,
    };
    s.finish_approval(&owner, &r.needs.request_id, Some(result.clone()), 1000002)
        .unwrap();
    let mut foreign = owner.clone();
    foreign.issuer = "https://foreign.example".into();
    assert!(s
        .stored_terminal_ack(
            &foreign,
            &device.device.device_id,
            &r.needs.request_id,
            app.signer.signing_key_id(),
            1000002
        )
        .is_err());
    assert!(s
        .terminal_ack_candidates(&foreign, &device.device.device_id, 1000002)
        .unwrap()
        .is_empty());
    assert_eq!(
        s.terminal_ack_candidates(&owner, &device.device.device_id, 1000002)
            .unwrap()
            .len(),
        1
    );
    assert!(s
        .stored_terminal_ack(
            &owner,
            &device.device.device_id,
            &r.needs.request_id,
            app.signer.signing_key_id(),
            1000002
        )
        .unwrap()
        .is_some());
    assert!(s
        .stored_terminal_ack(
            &owner,
            &device.device.device_id,
            &r.needs.request_id,
            "wrong-key",
            1000002
        )
        .unwrap()
        .is_none());
    assert!(s
        .stored_terminal_ack(
            &owner,
            "wrong-device",
            &r.needs.request_id,
            app.signer.signing_key_id(),
            1000002
        )
        .unwrap()
        .is_none());
    let ack = result.ack().unwrap();
    for field in ["call_id", "request_digest", "result_digest"] {
        let mut v = serde_json::to_value(&ack).unwrap();
        v[field] = serde_json::json!("wrong");
        let bad = serde_json::from_value(v).unwrap();
        assert!(s
            .confirm_terminal_ack(
                &owner,
                &device.device.device_id,
                app.signer.signing_key_id(),
                &bad,
                1000002
            )
            .is_err());
    }
    assert!(s
        .confirm_terminal_ack(
            &foreign,
            &device.device.device_id,
            app.signer.signing_key_id(),
            &ack,
            1000002
        )
        .is_err());
    assert!(s
        .confirm_terminal_ack(
            &owner,
            "wrong-device",
            app.signer.signing_key_id(),
            &ack,
            1000002
        )
        .is_err());
    assert!(s
        .confirm_terminal_ack(&owner, &device.device.device_id, "wrong-key", &ack, 1000002)
        .is_err());
    assert!(s
        .confirm_terminal_ack(
            &owner,
            &device.device.device_id,
            app.signer.signing_key_id(),
            &ack,
            r.needs.expires_at + 1
        )
        .is_err());
    s.confirm_terminal_ack(
        &owner,
        &device.device.device_id,
        app.signer.signing_key_id(),
        &ack,
        1000002,
    )
    .unwrap();
    s.confirm_terminal_ack(
        &owner,
        &device.device.device_id,
        app.signer.signing_key_id(),
        &ack,
        1000002,
    )
    .unwrap();
    assert!(
        s.terminal_ack_candidates(&owner, &device.device.device_id, 1000002)
            .unwrap()
            .is_empty(),
        "confirmed deletion no longer occupies replay window"
    );
    assert!(s
        .terminal_ack_candidates(&owner, &device.device.device_id, r.needs.expires_at + 1)
        .unwrap()
        .is_empty());
    assert!(s
        .stored_terminal_ack(
            &owner,
            &device.device.device_id,
            &r.needs.request_id,
            app.signer.signing_key_id(),
            r.needs.expires_at + 1
        )
        .unwrap()
        .is_none());
    assert!(s
        .poll_approval(&owner, &r.grant_id, &r.needs.request_id, r.needs.expires_at)
        .unwrap()
        .result
        .is_some());
    assert!(
        s.poll_approval(
            &owner,
            &r.grant_id,
            &r.needs.request_id,
            r.needs.expires_at + 1
        )
        .is_err(),
        "terminal DATA poll must not extend original expiry"
    );
}

#[tokio::test]
async fn own_pending_cancel_is_exact_current_single_use_and_cleanup_is_termination_only() {
    let (_dir, app, _) = make();
    provision(&app).await;
    let device = grant_device(&app, 117);
    let owner = app.state.lock().owner.clone().unwrap();
    let token = {
        let mut s = app.pairing_store.lock();
        register_reference(&mut s, &owner);
        let code = consent_code(&mut s, &owner, &device.device.device_id, 1000000);
        s.token_oauth(&owner, exchange_request(&code), 1000000)
            .unwrap()
            .access_token
    };
    let r = pause(
        &app,
        &owner,
        &token,
        &device.device.device_id,
        &device.device.public_key_hex,
        1000000,
    );
    {
        let mut s = app.pairing_store.lock();
        for field in ["tenant_id", "issuer", "subject"] {
            let mut v = serde_json::to_value(&owner).unwrap();
            v[field] = serde_json::json!("wrong");
            let foreign = serde_json::from_value(v).unwrap();
            assert!(s
                .cancel_approval(&foreign, &token, &r.needs.request_id, 1000001)
                .is_err());
        }
        assert!(s
            .cancel_approval(&owner, &token, "01J00000000000000000000000", 1000001)
            .is_err());
        assert_eq!(
            s.cancel_approval(&owner, &token, &r.needs.request_id, 1000001)
                .unwrap()
                .state,
            "cancelled"
        );
        assert!(s
            .cancel_approval(&owner, &token, &r.needs.request_id, 1000001)
            .is_err());
        assert!(s
            .decide_approval(
                &owner,
                &r.needs.request_id,
                &r.needs.args_digest,
                "approve",
                app.signer.signing_key_id(),
                1000001
            )
            .is_err());
        assert!(s
            .cancelled_pauses(
                &owner,
                &device.device.device_id,
                "changed-device-key",
                app.signer.signing_key_id(),
                std::slice::from_ref(&r.needs.request_id),
                1000001
            )
            .is_err());
        assert!(s
            .cancelled_pauses(
                &owner,
                &device.device.device_id,
                &device.device.public_key_hex,
                "changed-signing-key",
                std::slice::from_ref(&r.needs.request_id),
                1000001
            )
            .is_err());
        assert!(s
            .cancelled_pauses(
                &owner,
                &device.device.device_id,
                &device.device.public_key_hex,
                app.signer.signing_key_id(),
                &vec![r.needs.request_id.clone(); 17],
                1000001
            )
            .is_err());
    }
    let expired = pause(
        &app,
        &owner,
        &token,
        &device.device.device_id,
        &device.device.public_key_hex,
        1000000,
    );
    {
        let mut s = app.pairing_store.lock();
        let now = expired.needs.expires_at + 1;
        assert!(
            s.authorize_mcp(&owner, &token, now).is_ok(),
            "expiry negative uses live access, not token expiry"
        );
        assert!(s
            .cancel_approval(&owner, &token, &expired.needs.request_id, now)
            .is_err());
        assert_eq!(
            s.cancelled_pauses(
                &owner,
                &device.device.device_id,
                &device.device.public_key_hex,
                app.signer.signing_key_id(),
                std::slice::from_ref(&expired.needs.request_id),
                now
            )
            .unwrap()[0]
                .state,
            "expired"
        );
    }
    let approved = pause(
        &app,
        &owner,
        &token,
        &device.device.device_id,
        &device.device.public_key_hex,
        1000000,
    );
    {
        let mut s = app.pairing_store.lock();
        s.decide_approval(
            &owner,
            &approved.needs.request_id,
            &approved.needs.args_digest,
            "approve",
            app.signer.signing_key_id(),
            1000001,
        )
        .unwrap();
        assert_eq!(
            s.cancel_approval(&owner, &token, &approved.needs.request_id, 1000001)
                .unwrap()
                .state,
            "cancelled"
        );
    }
    let executing = pause(
        &app,
        &owner,
        &token,
        &device.device.device_id,
        &device.device.public_key_hex,
        1000000,
    );
    {
        let mut s = app.pairing_store.lock();
        s.decide_approval(
            &owner,
            &executing.needs.request_id,
            &executing.needs.args_digest,
            "approve",
            app.signer.signing_key_id(),
            1000001,
        )
        .unwrap();
        s.start_approval(&owner, &executing.needs.request_id, 1000001)
            .unwrap();
        assert!(
            s.cancel_approval(&owner, &token, &executing.needs.request_id, 1000001)
                .is_err(),
            "pending-only API makes no active rollback promise"
        );
        s.revoke_grant(&owner, &r.grant_id, 1000001).unwrap();
        assert!(s
            .cancel_approval(&owner, &token, &executing.needs.request_id, 1000001)
            .is_err());
        let stops = s
            .cancelled_pauses(
                &owner,
                &device.device.device_id,
                &device.device.public_key_hex,
                app.signer.signing_key_id(),
                &[r.needs.request_id, executing.needs.request_id],
                1000001,
            )
            .unwrap();
        assert_eq!(
            stops.len(),
            2,
            "current enrolled owner/key may terminate exact revoked-grant pauses"
        );
        assert!(stops
            .iter()
            .all(|r| r.state == "cancelled" && r.result.is_none()));
    }
}

#[tokio::test]
async fn terminal_ack_sweep_is_fair_across_reopen_not_newest256_starvation() {
    use std::collections::HashSet;
    let (dir, app, _) = make();
    provision(&app).await;
    let device = grant_device(&app, 119);
    let owner = app.state.lock().owner.clone().unwrap();
    let token = {
        let mut s = app.pairing_store.lock();
        register_reference(&mut s, &owner);
        let code = consent_code(&mut s, &owner, &device.device.device_id, 1000000);
        s.token_oauth(&owner, exchange_request(&code), 1000000)
            .unwrap()
            .access_token
    };
    let r = pause(
        &app,
        &owner,
        &token,
        &device.device.device_id,
        &device.device.public_key_hex,
        1000000,
    );
    // Owned store-only backlog, NOT executed calls or tool-result acceptance.
    let db = rusqlite::Connection::open(dir.path().join("auth/owner.sqlite3")).unwrap();
    for i in 0..301 {
        let mut record = r.clone();
        record.needs.request_id = ulid::Ulid::new().to_string();
        record.call.call_id = uuid::Uuid::new_v4().to_string();
        record.needs.call_id = record.call.call_id.clone();
        record.state = "succeeded".into();
        record.result = Some(fintether_protocol::owner_read::ReadResult {
            call_id: record.call.call_id.clone(),
            request_digest: record.call.digest().unwrap(),
            result: Some(serde_json::json!({"fixture":"STORE_ONLY"})),
            error_code: None,
            approval: None,
        });
        db.execute(
            "INSERT INTO standard_approvals VALUES(?1,?2,?3,?4,?5,'succeeded',?6,?7)",
            rusqlite::params![
                record.needs.request_id,
                serde_json::to_string(&owner).unwrap(),
                record.grant_id,
                record.call.device_id,
                record.call.call_id,
                record.needs.expires_at,
                serde_json::to_string(&record).unwrap()
            ],
        )
        .unwrap();
        assert!(i < 301);
    }
    let mut visited = HashSet::new();
    for _ in 0..20 {
        let mut reopened =
            PairingStore::open(dir.path().join("auth/owner.sqlite3"), ORIGIN).unwrap();
        let ids = reopened
            .terminal_ack_candidates(&owner, &device.device.device_id, 1000001)
            .unwrap();
        assert!(ids.len() <= 16);
        visited.extend(ids);
    }
    assert_eq!(visited.len(),301,"ACK sweeps must eventually visit every unexpired terminal despite >256 newer rows and process reopen");
}

#[tokio::test]
async fn mcp_request_fence_preserves_existing_approval_context_and_never_retries_uncertainty() {
    use crate::pairing_store::McpRequestClaim;
    let (dir, app, _) = make();
    provision(&app).await;
    let device = grant_device(&app, 121);
    let owner = app.state.lock().owner.clone().unwrap();
    let token = {
        let mut s = app.pairing_store.lock();
        register_reference(&mut s, &owner);
        let code = consent_code(&mut s, &owner, &device.device.device_id, 1000000);
        s.token_oauth(&owner, exchange_request(&code), 1000000)
            .unwrap()
            .access_token
    };
    let r = pause(
        &app,
        &owner,
        &token,
        &device.device.device_id,
        &device.device.public_key_hex,
        1000000,
    );
    let keys = || crate::pairing_store::ApprovalKeys {
        device_key: device.device.public_key_hex.clone(),
        gateway_signing_key_id: app.signer.signing_key_id().into(),
    };
    let mut s = app.pairing_store.lock();
    match s
        .claim_mcp_request(&owner, &token, &r.call, keys(), 1000001)
        .unwrap()
    {
        McpRequestClaim::Existing(v) => assert_eq!(v.approval.unwrap(), r.needs),
        McpRequestClaim::Dispatch => {
            panic!("existing canonical call must be adopted without a second dispatch/pause")
        }
    };
    for field in ["tenant_id", "issuer", "subject"] {
        let mut v = serde_json::to_value(&owner).unwrap();
        v[field] = serde_json::json!("foreign");
        let foreign = serde_json::from_value(v).unwrap();
        assert!(s
            .claim_mcp_request(&foreign, &token, &r.call, keys(), 1000001)
            .is_err());
    }
    let mut changed = r.call.clone();
    changed.arguments.path = "other.txt".into();
    changed.args_digest = ReadCall::args_digest(&changed.arguments).unwrap();
    assert!(s
        .claim_mcp_request(&owner, &token, &changed, keys(), 1000001)
        .is_err());
    let mut changed = r.call.clone();
    changed.client_id = "foreign".into();
    assert!(s
        .claim_mcp_request(&owner, &token, &changed, keys(), 1000001)
        .is_err());
    let mut changed = r.call.clone();
    changed.grant_id = "foreign".into();
    assert!(s
        .claim_mcp_request(&owner, &token, &changed, keys(), 1000001)
        .is_err());
    let mut changed = r.call.clone();
    changed.device_id = "foreign".into();
    assert!(s
        .claim_mcp_request(&owner, &token, &changed, keys(), 1000001)
        .is_err());
    let mut wrong = keys();
    wrong.gateway_signing_key_id = "changed".into();
    assert!(s
        .claim_mcp_request(&owner, &token, &r.call, wrong, 1000001)
        .is_err());
    let mut wrong = keys();
    wrong.device_key = "changed".into();
    assert!(s
        .claim_mcp_request(&owner, &token, &r.call, wrong, 1000001)
        .is_err());
    let mut later = r.call.clone();
    later.expires_at += 9000;
    match s
        .claim_mcp_request(&owner, &token, &later, keys(), 1009000)
        .unwrap()
    {
        McpRequestClaim::Existing(v) => assert_eq!(v.approval.unwrap(), r.needs),
        _ => panic!("no new pause/nonce/expiry"),
    };
    let mut read = r.call.clone();
    read.call_id = uuid::Uuid::new_v4().to_string();
    assert!(matches!(
        s.claim_mcp_request(&owner, &token, &read, keys(), 1000001)
            .unwrap(),
        McpRequestClaim::Dispatch
    ));
    let data = fintether_protocol::owner_read::ReadResult {
        call_id: read.call_id.clone(),
        request_digest: read.digest().unwrap(),
        result: Some(serde_json::json!({"content":"UNIT_ONLY_DATA"})),
        error_code: None,
        approval: None,
    };
    s.complete_mcp_request(&owner, &token, &read, &data, 1000002)
        .unwrap();
    drop(s);
    let mut reopened = PairingStore::open(dir.path().join("auth/owner.sqlite3"), ORIGIN).unwrap();
    match reopened
        .claim_mcp_request(&owner, &token, &read, keys(), 1000003)
        .unwrap()
    {
        McpRequestClaim::Existing(v) => assert_eq!(v.digest().unwrap(), data.digest().unwrap()),
        _ => panic!("restart returns DATA only"),
    };
    let now = read.expires_at + 1;
    let mut retry = read.clone();
    retry.expires_at = now + 10000;
    match reopened
        .claim_mcp_request(&owner, &token, &retry, keys(), now)
        .unwrap()
    {
        McpRequestClaim::Existing(v) => {
            assert!(v.result.is_none() && v.error_code.as_deref() == Some("request_uncertain"))
        }
        _ => panic!("expired claim cannot become new execution"),
    };
    assert!(reopened
        .complete_mcp_request(&owner, &token, &read, &data, now)
        .is_err());
    let db = rusqlite::Connection::open(dir.path().join("auth/owner.sqlite3")).unwrap();
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM standard_mcp_requests WHERE terminal IS NOT NULL",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0,
        "expired DATA pruned but fences remain"
    );
    reopened.revoke_grant(&owner, &r.grant_id, 1000003).unwrap();
    assert!(reopened
        .claim_mcp_request(&owner, &token, &r.call, keys(), 1000003)
        .is_err());
}

#[tokio::test]
async fn reconnect_missing_pause_preserves_expiry_boundary_and_lost_pause_cancellation() {
    // Existing canonical boundary is strictly now > expires_at, not >=.
    for (offset, present, expected) in [
        (-1, false, "cancelled"),
        (0, false, "cancelled"),
        (0, true, "pending"),
        (1, false, "expired"),
        (1, true, "expired"),
    ] {
        let (_dir, app, _clock) = make();
        provision(&app).await;
        let device = grant_device(&app, 105);
        let owner = app.state.lock().owner.clone().unwrap();
        let token = {
            let mut s = app.pairing_store.lock();
            register_reference(&mut s, &owner);
            let code = consent_code(&mut s, &owner, &device.device.device_id, 1000000);
            s.token_oauth(&owner, exchange_request(&code), 1000000)
                .unwrap()
                .access_token
        };
        let r = pause(
            &app,
            &owner,
            &token,
            &device.device.device_id,
            &device.device.public_key_hex,
            1000000,
        );
        let now = r.needs.expires_at + offset;
        let ids = if present {
            vec![r.needs.request_id.clone()]
        } else {
            vec![]
        };
        let mut store = app.pairing_store.lock();
        let foreign = Principal {
            subject: "foreign-owner".into(),
            ..owner.clone()
        };
        store
            .reconcile_approvals(&foreign, &device.device.device_id, &[], now)
            .unwrap();
        // Observe at creation time first: a foreign Principal must not mutate it.
        assert_eq!(
            store
                .approval_detail(&owner, &r.needs.request_id, 1000000)
                .unwrap()
                .state,
            "pending"
        );
        store
            .reconcile_approvals(&owner, &device.device.device_id, &ids, now)
            .unwrap();
        // Read at creation time deliberately: do NOT let detail's own expiry
        // refresh mask what the reconnect path actually persisted.
        let observed = store
            .approval_detail(&owner, &r.needs.request_id, 1000000)
            .unwrap();
        assert_eq!(
            observed.state, expected,
            "offset={offset} present={present}"
        );
        assert_eq!(
            observed.needs, r.needs,
            "never reconstruct a pause or widen its expiry"
        );
        assert!(observed.result.is_none());
        store
            .reconcile_approvals(&owner, &device.device.device_id, &ids, now)
            .unwrap();
        assert_eq!(
            store
                .approval_detail(&owner, &r.needs.request_id, 1000000)
                .unwrap()
                .state,
            expected
        );
    }
}
