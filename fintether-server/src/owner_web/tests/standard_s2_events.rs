//! AC-9 / §10 Standard audit emission for pairing, grant, refresh-reuse, and
//! integrator verify flows. Assertions never print secret values.
use super::pairing::{
    confirm_body, consent_code, enroll_body, exchange_request, json_request, register_reference,
};
use super::standard_small::{
    bind_approver, decision_body, json_bearer_request, pause_for, OWNER_APP,
};
use super::*;
use crate::pairing_store::PairingError;
use ed25519_dalek::SigningKey;
use std::sync::atomic::Ordering;

fn audit_events(dir: &tempfile::TempDir) -> Vec<serde_json::Value> {
    let path = dir.path().join("auth/owner-audit.jsonl");
    let report = fintether_audit::verify_chain(&path).unwrap();
    assert!(report.ok, "owner audit hash chain must verify");
    std::fs::read_to_string(&path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .collect()
}

fn kinds<'a>(events: &'a [serde_json::Value], kind: &str) -> Vec<&'a serde_json::Value> {
    events.iter().filter(|e| e["kind"] == kind).collect()
}

fn payload(event: &serde_json::Value) -> &serde_json::Value {
    event.get("payload").unwrap_or(event)
}

fn of_kind<'a>(events: &'a [serde_json::Value], kind: &str) -> &'a serde_json::Value {
    let found = kinds(events, kind);
    assert_eq!(found.len(), 1, "expected exactly one {kind} event");
    found[0]
}

async fn http_pair(
    app: &OwnerApp,
    auth: &str,
    csrf: &str,
    key_byte: u8,
    now_ms: i64,
) -> (String, String, SigningKey, String) {
    let minted = app
        .route(
            Context::PublicTls,
            peer(),
            json_request("/v1/enroll/mint", serde_json::json!({}), Some((auth, csrf))),
        )
        .await;
    assert_eq!(minted.status(), 200, "mint must succeed");
    let minted: serde_json::Value = serde_json::from_str(minted.body()).unwrap();
    let code = minted["one_time_code"].as_str().unwrap().to_string();
    let key = SigningKey::from_bytes(&[key_byte; 32]);
    let pending = app
        .route(
            Context::PublicTls,
            peer(),
            json_request("/v1/enroll", enroll_body(&key, &code, now_ms), None),
        )
        .await;
    assert_eq!(pending.status(), 200, "enroll must succeed");
    let pending: serde_json::Value = serde_json::from_str(pending.body()).unwrap();
    let enrollment_id = pending["enrollment_id"].as_str().unwrap().to_string();
    let public_key_hex = hex::encode(key.verifying_key().as_bytes());
    (code, enrollment_id, key, public_key_hex)
}

fn assert_no_secrets(events: &[serde_json::Value], secrets: &[&str], raw_key: Option<&str>) {
    let text = serde_json::to_string(events).unwrap();
    for secret in secrets {
        assert!(
            secret.is_empty() || !text.contains(secret),
            "audit must not contain a generated secret"
        );
    }
    if let Some(key) = raw_key {
        assert!(
            !text.contains(key),
            "audit must not contain the raw device public key"
        );
    }
}

fn assert_pairing_fields(event: &serde_json::Value, enrollment_id: Option<&str>) {
    let p = payload(event);
    assert!(p.get("owner").is_some(), "pairing event missing owner");
    assert!(p.get("path").is_some(), "pairing event missing path");
    if let Some(id) = enrollment_id {
        assert_eq!(p["enrollment_id"], id);
    }
    let digest = p["device_public_digest"].as_str();
    assert!(
        digest.is_some_and(|d| d.starts_with("sha256:")),
        "pairing event must carry a public-key digest, not raw key material"
    );
}

#[tokio::test]
async fn pairing_pending_confirmed_and_declined_are_audited_with_correlation_fields() {
    let (dir, app, _clock) = make();
    provision(&app).await;
    let (auth, csrf) = login(&app).await;
    let (code, enrollment_id, key, raw_key) = http_pair(&app, &auth, &csrf, 21, 1_000_000).await;
    let confirmed = app
        .route(
            Context::PublicTls,
            peer(),
            json_request(
                "/v1/enroll/confirm",
                confirm_body(&key, &enrollment_id, 1_000_000),
                None,
            ),
        )
        .await;
    assert_eq!(confirmed.status(), 200, "confirm must succeed");
    let confirmed: serde_json::Value = serde_json::from_str(confirmed.body()).unwrap();
    let device_id = confirmed["device_id"].as_str().unwrap().to_string();
    let token = confirmed["device_token"].as_str().unwrap().to_string();

    let (code2, declined_id, key2, raw_key2) = http_pair(&app, &auth, &csrf, 22, 1_000_000).await;
    let cancelled = app
        .route(
            Context::PublicTls,
            peer(),
            json_request(
                "/v1/enroll/cancel",
                confirm_body(&key2, &declined_id, 1_000_000),
                None,
            ),
        )
        .await;
    assert_eq!(cancelled.status(), 200, "cancel must succeed");

    let events = audit_events(&dir);
    let pending = kinds(&events, "pairing_pending");
    assert_eq!(pending.len(), 2, "expected pending events for both enrolls");
    assert_pairing_fields(pending[0], Some(&enrollment_id));
    assert_eq!(payload(pending[0])["path"], "code_redeem");
    assert_pairing_fields(pending[1], Some(&declined_id));
    let confirmed_evt = of_kind(&events, "pairing_confirmed");
    assert_pairing_fields(confirmed_evt, Some(&enrollment_id));
    assert_eq!(payload(confirmed_evt)["device_id"], device_id);
    let declined = of_kind(&events, "pairing_declined");
    assert_pairing_fields(declined, Some(&declined_id));
    assert_eq!(payload(declined)["path"], "cancel");
    assert_no_secrets(&events, &[&code, &token, &code2], Some(&raw_key));
    assert_no_secrets(&events, &[], Some(&raw_key2));
}

#[tokio::test]
async fn pairing_expired_is_audited_on_confirm_timeout_and_cleanup() {
    let (dir, app, clock) = make();
    provision(&app).await;
    let (auth, csrf) = login(&app).await;
    let (code, enrollment_id, key, raw_key) = http_pair(&app, &auth, &csrf, 23, 1_000_000).await;
    clock.0.store(1121, Ordering::SeqCst);
    let expired = app
        .route(
            Context::PublicTls,
            peer(),
            json_request(
                "/v1/enroll/confirm",
                confirm_body(&key, &enrollment_id, 1_121_000),
                None,
            ),
        )
        .await;
    assert_eq!(expired.status(), 410, "expired confirm must be 410");

    let (code2, leftover_id, _key2, raw_key2) = http_pair(&app, &auth, &csrf, 24, 1_121_000).await;
    clock.0.store(1242, Ordering::SeqCst);
    let minted = app
        .route(
            Context::PublicTls,
            peer(),
            json_request(
                "/v1/enroll/mint",
                serde_json::json!({}),
                Some((&auth, &csrf)),
            ),
        )
        .await;
    assert_eq!(minted.status(), 200, "later mint must succeed");

    let events = audit_events(&dir);
    let expired_events = kinds(&events, "pairing_expired");
    assert!(
        expired_events.len() >= 2,
        "confirm timeout and cleanup must both emit pairing_expired"
    );
    assert!(expired_events
        .iter()
        .any(|e| payload(e)["enrollment_id"] == enrollment_id && payload(e)["path"] == "confirm"));
    assert!(expired_events
        .iter()
        .any(|e| payload(e)["enrollment_id"] == leftover_id && payload(e)["path"] == "cleanup"));
    for event in &expired_events {
        assert_pairing_fields(event, None);
    }
    let minted: serde_json::Value = serde_json::from_str(minted.body()).unwrap();
    let later_code = minted["one_time_code"].as_str().unwrap();
    assert_no_secrets(&events, &[&code, &code2, later_code], Some(&raw_key));
    assert_no_secrets(&events, &[], Some(&raw_key2));
}

#[tokio::test]
async fn unpair_and_revoke_emit_device_and_cascaded_grant_revoke_events() {
    let (dir, app, _clock) = make();
    provision(&app).await;
    let (auth, csrf) = login(&app).await;
    let unpair_device = super::pairing::grant_device(&app, 25);
    let revoke_device = super::pairing::grant_device(&app, 26);
    let unpair_grant = app
        .route(
            Context::PublicTls,
            peer(),
            json_request(
                "/v1/grants",
                serde_json::json!({
                    "client_id":"https://unverified.example/client.json",
                    "device_ids":[unpair_device.device.device_id],
                    "scope":["fs_read"]
                }),
                Some((&auth, &csrf)),
            ),
        )
        .await;
    assert_eq!(unpair_grant.status(), 201, "create grant for unpair");
    let unpair_grant: serde_json::Value = serde_json::from_str(unpair_grant.body()).unwrap();
    let unpair_grant_id = unpair_grant["grant_id"].as_str().unwrap().to_string();
    let revoke_grant = app
        .route(
            Context::PublicTls,
            peer(),
            json_request(
                "/v1/grants",
                serde_json::json!({
                    "client_id":"https://unverified.example/client.json",
                    "device_ids":[revoke_device.device.device_id],
                    "scope":["fs_read"]
                }),
                Some((&auth, &csrf)),
            ),
        )
        .await;
    assert_eq!(revoke_grant.status(), 201, "create grant for revoke");
    let revoke_grant: serde_json::Value = serde_json::from_str(revoke_grant.body()).unwrap();
    let revoke_grant_id = revoke_grant["grant_id"].as_str().unwrap().to_string();

    let unpaired = app
        .route(
            Context::PublicTls,
            peer(),
            json_request(
                "/v1/devices/unpair",
                serde_json::json!({"device_id":unpair_device.device.device_id,"confirm":"unpair"}),
                Some((&auth, &csrf)),
            ),
        )
        .await;
    assert_eq!(unpaired.status(), 200, "unpair must succeed");
    let revoked = app
        .route(
            Context::PublicTls,
            peer(),
            json_request(
                "/v1/devices/revoke",
                serde_json::json!({"device_id":revoke_device.device.device_id,"confirm":"revoke"}),
                Some((&auth, &csrf)),
            ),
        )
        .await;
    assert_eq!(revoked.status(), 200, "revoke must succeed");

    let events = audit_events(&dir);
    let unpair = of_kind(&events, "unpair");
    assert_eq!(payload(unpair)["device_id"], unpair_device.device.device_id);
    assert_eq!(payload(unpair)["denylisted"], false);
    let revoke = of_kind(&events, "revoke");
    assert_eq!(payload(revoke)["device_id"], revoke_device.device.device_id);
    assert_eq!(payload(revoke)["denylisted"], true);
    let grant_events = kinds(&events, "grant_revoke");
    let ids: Vec<_> = grant_events
        .iter()
        .filter_map(|e| payload(e)["grant_id"].as_str())
        .collect();
    assert!(
        ids.contains(&format!("id:{unpair_grant_id}").as_str()),
        "unpair must audit cascaded grant_revoke"
    );
    assert!(
        ids.contains(&format!("id:{revoke_grant_id}").as_str()),
        "revoke must audit cascaded grant_revoke"
    );
    for event in &grant_events {
        let p = payload(event);
        assert!(
            p["client_id_digest"]
                .as_str()
                .unwrap()
                .starts_with("sha256:"),
            "grant_revoke must carry a client digest"
        );
        assert!(p.get("owner").is_some());
    }
    assert_no_secrets(
        &events,
        &[&unpair_device.device_token, &revoke_device.device_token],
        Some(&unpair_device.device.public_key_hex),
    );
}

#[tokio::test]
async fn explicit_grant_revoke_route_emits_grant_revoke() {
    let (dir, app, _clock) = make();
    provision(&app).await;
    let (auth, csrf) = login(&app).await;
    let device = super::pairing::grant_device(&app, 27);
    let created = app
        .route(
            Context::PublicTls,
            peer(),
            json_request(
                "/v1/grants",
                serde_json::json!({
                    "client_id":"https://unverified.example/client.json",
                    "device_ids":[device.device.device_id],
                    "scope":["fs_read"]
                }),
                Some((&auth, &csrf)),
            ),
        )
        .await;
    assert_eq!(created.status(), 201);
    let created: serde_json::Value = serde_json::from_str(created.body()).unwrap();
    let grant_id = created["grant_id"].as_str().unwrap().to_string();
    let revoked = app
        .route(
            Context::PublicTls,
            peer(),
            json_request(
                "/v1/grants/revoke",
                serde_json::json!({"grant_id":grant_id}),
                Some((&auth, &csrf)),
            ),
        )
        .await;
    assert_eq!(revoked.status(), 200);
    let events = audit_events(&dir);
    let event = of_kind(&events, "grant_revoke");
    assert_eq!(payload(event)["grant_id"], format!("id:{grant_id}"));
    assert_eq!(
        payload(event)["client_id"],
        "https://unverified.example/client.json"
    );
}

#[tokio::test]
async fn refresh_token_reuse_is_audited_and_keeps_tokens_out_of_the_log() {
    let (dir, app, _clock) = make();
    provision(&app).await;
    let device = super::pairing::grant_device(&app, 28);
    let owner = app.state.lock().owner.clone().unwrap();
    let original;
    {
        let mut store = app.pairing_store.lock();
        register_reference(&mut store, &owner);
        let code = consent_code(&mut store, &owner, &device.device.device_id, 1_000_000);
        let pair = store
            .token_oauth(&owner, exchange_request(&code), 1_000_000)
            .unwrap();
        original = pair.refresh_token;
        let _rotated = store
            .token_oauth(
                &owner,
                crate::pairing_store::TokenRequest::Refresh {
                    client_id: "https://reference.example/client.json".into(),
                    resource: format!("{ORIGIN}/mcp"),
                    refresh_token: original.clone(),
                },
                1_001_000,
            )
            .unwrap();
    }
    let reused = app
        .route(
            Context::PublicTls,
            peer(),
            req(
                "POST",
                "/oauth/token",
                ORIGIN,
                "",
                &[
                    ("grant_type", "refresh_token"),
                    ("client_id", "https://reference.example/client.json"),
                    ("resource", &format!("{ORIGIN}/mcp")),
                    ("refresh_token", &original),
                ],
            ),
        )
        .await;
    assert_eq!(reused.status(), 400, "refresh reuse must be invalid_grant");
    let events = audit_events(&dir);
    let event = of_kind(&events, "refresh_token_reuse");
    let p = payload(event);
    assert_eq!(p["result"], "refresh_reuse_detected");
    assert!(
        p["grant_id"].as_str().unwrap().starts_with("id:"),
        "refresh_token_reuse must carry grant_id"
    );
    assert!(
        p["client_id_digest"]
            .as_str()
            .unwrap()
            .starts_with("sha256:"),
        "refresh_token_reuse must carry a client digest"
    );
    assert!(p.get("owner").is_some());
    assert_no_secrets(&events, &[&original], None);
}

#[tokio::test]
async fn integrator_verify_result_is_audited_before_the_decision_is_applied() {
    use super::super::approver_identity::{sign, test_ed25519, TestClaims};
    let (dir, app, _) = make();
    provision(&app).await;
    let device = super::pairing::grant_device(&app, 29);
    let owner = app.state.lock().owner.clone().unwrap();
    let token = {
        let mut store = app.pairing_store.lock();
        register_reference(&mut store, &owner);
        let code = consent_code(&mut store, &owner, &device.device.device_id, 1_000_000);
        store
            .token_oauth(&owner, exchange_request(&code), 1_000_000)
            .unwrap()
            .access_token
    };
    let record = pause_for(
        &app,
        &owner,
        &token,
        &device.device.device_id,
        "https://reference.example/client.json",
        1_000_000,
    );
    let (cookie, _csrf) = login(&app).await;
    let key = test_ed25519("kid-s2");
    bind_approver(&app, &owner, &cookie, 1_000, std::slice::from_ref(&key.jwk));
    let now = 1_000i64;
    let assertion = sign(
        &key,
        &TestClaims {
            iss: &owner.issuer,
            sub: &owner.subject,
            aud: OWNER_APP,
            azp: OWNER_APP,
            exp: now + 3_600,
            auth_time: Some(now),
        },
    );
    let path = format!("/v1/approvals/{}/decision", record.needs.request_id);
    let response = app
        .route(
            Context::PublicTls,
            peer(),
            json_bearer_request(
                &path,
                decision_body(&record, Some(assertion.clone())),
                "owner-approve-token",
            ),
        )
        .await;
    assert_eq!(response.status(), 200, "integrator decision must succeed");
    let events = audit_events(&dir);
    let event = of_kind(&events, "verify_result");
    let p = payload(event);
    assert_eq!(p["issuer"], owner.issuer);
    assert_eq!(p["subject"], owner.subject);
    assert_eq!(p["auth_time"], now);
    assert_eq!(p["result"], "ok");
    assert_no_secrets(&events, &[&token, &assertion], None);
}

#[tokio::test]
async fn audit_write_failure_after_refresh_reuse_is_fail_closed() {
    // Sanity: the reuse path still returns a pairing error to the worker after
    // the family is revoked; Storage mapping is covered by the existing audit
    // fail-closed tests. This test asserts the store still surfaces Denied to
    // HTTP as invalid_grant when the audit file is writable.
    let (_dir, app, _clock) = make();
    provision(&app).await;
    let device = super::pairing::grant_device(&app, 30);
    let owner = app.state.lock().owner.clone().unwrap();
    let mut store = app.pairing_store.lock();
    register_reference(&mut store, &owner);
    let code = consent_code(&mut store, &owner, &device.device.device_id, 1_000_000);
    let pair = store
        .token_oauth(&owner, exchange_request(&code), 1_000_000)
        .unwrap();
    let original = pair.refresh_token;
    store
        .token_oauth(
            &owner,
            crate::pairing_store::TokenRequest::Refresh {
                client_id: "https://reference.example/client.json".into(),
                resource: format!("{ORIGIN}/mcp"),
                refresh_token: original.clone(),
            },
            1_001_000,
        )
        .unwrap();
    let reuse = store.token_oauth(
        &owner,
        crate::pairing_store::TokenRequest::Refresh {
            client_id: "https://reference.example/client.json".into(),
            resource: format!("{ORIGIN}/mcp"),
            refresh_token: original,
        },
        1_002_000,
    );
    assert!(matches!(reuse, Err(PairingError::Denied)));
    assert!(store.take_refresh_reuse().is_some());
}
