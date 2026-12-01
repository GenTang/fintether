//! Optional gateway extension hooks: approval gate and mounted owner routes.
//! Stubs are `TestGate` and `TestRoutes`; mounted paths use `/v1/example/`.
use super::pairing::{consent_code, exchange_request, grant_device, register_reference};
use super::standard_small::{bind_approver, decision_body, json_bearer_request, pause_for};
use super::*;
use crate::pairing_store::ApprovalRecord;

const CLIENT: &str = "https://reference.example/client.json";
/// SHA-256 of the approval page rendered by the baseline gateway (no hooks),
/// with the session CSRF token and request id replaced by placeholders.
const APPROVAL_PAGE_NO_HOOKS_SHA256: &str =
    "0e7a7088c580d0f3f4a6eb071dfb226be36a1e387dd8c6c908ff6ac2e8357514";

fn sha256_hex(text: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(text.as_bytes()))
}

struct Owner {
    owner: Principal,
    token: String,
    device: String,
    cookie: String,
    csrf: String,
}

async fn signed_in_owner(app: &OwnerApp, key_byte: u8) -> Owner {
    provision(app).await;
    let device = grant_device(app, key_byte);
    let owner = app.state.lock().owner.clone().unwrap();
    let token = {
        let mut s = app.pairing_store.lock();
        register_reference(&mut s, &owner);
        let code = consent_code(&mut s, &owner, &device.device.device_id, 1_000_000);
        s.token_oauth(&owner, exchange_request(&code), 1_000_000)
            .unwrap()
            .access_token
    };
    let (cookie, csrf) = login(app).await;
    Owner {
        owner,
        token,
        device: device.device.device_id,
        cookie,
        csrf,
    }
}

fn pending(app: &OwnerApp, o: &Owner) -> ApprovalRecord {
    pause_for(app, &o.owner, &o.token, &o.device, CLIENT, 1_000_000)
}

fn state(app: &OwnerApp, o: &Owner, r: &ApprovalRecord) -> String {
    app.pairing_store
        .lock()
        .approval_detail(&o.owner, &r.needs.request_id, 1_000_001)
        .unwrap()
        .state
}

fn decision_path(r: &ApprovalRecord) -> String {
    format!("/v1/approvals/{}/decision", r.needs.request_id)
}

fn form_decision(
    o: &Owner,
    r: &ApprovalRecord,
    decision: &str,
    extra: &[(&str, &str)],
) -> Request<String> {
    let mut fields = vec![
        ("csrf", o.csrf.as_str()),
        ("request_id", r.needs.request_id.as_str()),
        ("args_digest", r.needs.args_digest.as_str()),
        ("decision", decision),
    ];
    fields.extend_from_slice(extra);
    req("POST", &decision_path(r), ORIGIN, &o.cookie, &fields)
}

fn json_decision(o: &Owner, r: &ApprovalRecord, decision: &str) -> Request<String> {
    json_post(
        &decision_path(r),
        &o.cookie,
        Some(&o.csrf),
        &serde_json::json!({
            "request_id": r.needs.request_id,
            "args_digest": r.needs.args_digest,
            "decision": decision,
        })
        .to_string(),
        Some(ORIGIN),
    )
}

async fn approval_page(app: &OwnerApp, o: &Owner, r: &ApprovalRecord) -> String {
    let page = app
        .route(
            Context::PublicTls,
            peer(),
            req(
                "GET",
                &format!("/approvals/{}", r.needs.request_id),
                ORIGIN,
                &o.cookie,
                &[],
            ),
        )
        .await;
    assert_eq!(page.status(), 200);
    page.body()
        .replace(&o.csrf, "{CSRF}")
        .replace(&r.needs.request_id, "{REQUEST_ID}")
}

fn signed_approve(app: &OwnerApp, o: &Owner, r: &ApprovalRecord) -> Request<String> {
    use super::super::approver_identity::{sign, test_ed25519, TestClaims};
    let key = test_ed25519("kid-hooks");
    bind_approver(
        app,
        &o.owner,
        &o.cookie,
        1_000,
        std::slice::from_ref(&key.jwk),
    );
    let claims = TestClaims {
        iss: &o.owner.issuer,
        sub: &o.owner.subject,
        aud: super::standard_small::OWNER_APP,
        azp: super::standard_small::OWNER_APP,
        exp: 1_000 + 3_600,
        auth_time: Some(1_000),
    };
    json_bearer_request(
        &decision_path(r),
        decision_body(r, Some(sign(&key, &claims))),
        "owner-approve-token",
    )
}

/// The Standard approval flow with whatever hooks `app` holds. Used to pin
/// that installing no gate and no mount leaves every observable unchanged.
async fn standard_flow(app: &OwnerApp, o: &Owner) {
    let r = pending(app, o);
    let page = approval_page(app, o, &r).await;
    assert_eq!(sha256_hex(&page), APPROVAL_PAGE_NO_HOOKS_SHA256, "{page}");

    let deny = app
        .route(
            Context::PublicTls,
            peer(),
            form_decision(o, &r, "deny", &[]),
        )
        .await;
    assert_eq!(deny.status(), 200, "{}", deny.body());
    assert_eq!(state(app, o, &r), "denied");

    let r = pending(app, o);
    let approve = app
        .route(
            Context::PublicTls,
            peer(),
            form_decision(o, &r, "approve", &[]),
        )
        .await;
    assert_eq!(approve.status(), 200, "{}", approve.body());
    assert_eq!(state(app, o, &r), "approved");

    let r = pending(app, o);
    let approve = app
        .route(Context::PublicTls, peer(), json_decision(o, &r, "approve"))
        .await;
    assert_eq!(approve.status(), 200, "{}", approve.body());
    assert_eq!(state(app, o, &r), "approved");

    let r = pending(app, o);
    let password = app
        .route(
            Context::PublicTls,
            peer(),
            form_decision(o, &r, "approve", &[("password", PASSWORD)]),
        )
        .await;
    assert_eq!(
        password.status(),
        400,
        "no gate: password field not accepted"
    );
    assert_eq!(state(app, o, &r), "pending");

    let signed = app
        .route(Context::PublicTls, peer(), signed_approve(app, o, &r))
        .await;
    assert_eq!(signed.status(), 200, "{}", signed.body());
    assert_eq!(state(app, o, &r), "approved");

    for (method, path, expected) in [
        ("GET", "/v1/example/", 404),
        ("GET", "/v1/example/x", 404),
        ("GET", "/v1/unknown-area/thing", 404),
    ] {
        let response = app
            .route(
                Context::PublicTls,
                peer(),
                req(method, path, ORIGIN, &o.cookie, &[]),
            )
            .await;
        assert_eq!(response.status(), expected, "{method} {path}");
    }
    let form_post = app
        .route(
            Context::PublicTls,
            peer(),
            req(
                "POST",
                "/v1/example/x",
                ORIGIN,
                &o.cookie,
                &[("csrf", &o.csrf)],
            ),
        )
        .await;
    assert_eq!(form_post.status(), 404);
    let json = app
        .route(
            Context::PublicTls,
            peer(),
            json_post(
                "/v1/example/x",
                &o.cookie,
                Some(&o.csrf),
                "{}",
                Some(ORIGIN),
            ),
        )
        .await;
    assert_eq!(
        json.status(),
        415,
        "unknown JSON POST keeps the existing refusal"
    );
}

#[tokio::test]
async fn no_hooks_behaviour_unchanged() {
    let (_dir, app, _) = make();
    let o = signed_in_owner(&app, 140).await;
    standard_flow(&app, &o).await;
}
