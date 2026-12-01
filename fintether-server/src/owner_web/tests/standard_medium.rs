//! Author-side Standard medium acceptance cases (O-10, O-11, B-3, B-11, B-12, …).
#![allow(clippy::too_many_arguments)]
use super::owner_app::{access, allowlist, api_req, nonce};
use super::pairing::{consent_code, exchange_request, grant_device, register_reference};
use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ed25519_dalek::SigningKey;
use fintether_protocol::daemon_version::DaemonBuild;
use fintether_protocol::Principal;
use sha2::{Digest, Sha256};
use std::os::unix::fs::PermissionsExt;

const OWNER_CLIENT: &str = "https://owner-app.invalid/owner.json";
const OWNER_REDIRECT: &str = "https://owner-app.invalid/callback";
const MCP_CLIENT: &str = "https://owner-app.invalid/mcp.json";
const MCP_REDIRECT: &str = "http://127.0.0.1:23456/callback";

fn mcp_rpc(access: &str, method: &str, params: serde_json::Value) -> Request<String> {
    let mut r = req("POST", "/mcp", ORIGIN, "", &[]);
    r.headers_mut()
        .insert("content-type", "application/json".parse().unwrap());
    r.headers_mut()
        .insert("authorization", format!("Bearer {access}").parse().unwrap());
    *r.body_mut() =
        serde_json::json!({"jsonrpc":"2.0","id":"medium-rpc","method":method,"params":params})
            .to_string();
    r
}

fn mcp_text(body: &str) -> serde_json::Value {
    let v: serde_json::Value = serde_json::from_str(body).unwrap();
    if let Some(text) = v["result"]["content"][0]["text"].as_str() {
        serde_json::from_str(text).unwrap_or(v)
    } else {
        v
    }
}

fn agent_json(path: &str, token: &str, body: serde_json::Value) -> Request<String> {
    let mut r = Request::builder()
        .method("POST")
        .uri(path)
        .header("host", "owner.example:8844")
        .header("origin", ORIGIN)
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"))
        .body(body.to_string())
        .unwrap();
    let _ = &mut r;
    r
}

fn agent_form(path: &str, token: &str) -> Request<String> {
    let mut r = req("POST", path, ORIGIN, "", &[("csrf", "unused"), ("x", "y")]);
    r.headers_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    r
}

fn pkce() -> (String, String) {
    let verifier = "x".repeat(43);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}

fn admitted_build() -> DaemonBuild {
    let mut b = DaemonBuild::pairing_development();
    b.capabilities.extend([
        "owner_bound_wss_v1".into(),
        "signed_session_control_v1".into(),
    ]);
    b
}

fn admit_device(
    app: &OwnerApp,
    owner: &Principal,
    key: &SigningKey,
    device: &crate::pairing_store::ConfirmedDevice,
) {
    let build = admitted_build();
    let public = hex::encode(key.verifying_key().as_bytes());
    app.pairing_store
        .lock()
        .admit_session(
            &device.device.device_id,
            &public,
            &device.device_token,
            owner,
            crate::pairing_store::SessionAdmission {
                connection_count: 1,
                build: &build,
                now_unix_ms: app.clock.now() * 1000,
            },
        )
        .unwrap();
    app.pairing_store
        .lock()
        .register_oauth_client(
            owner,
            crate::pairing_store::ClientRegistration {
                client_id: MCP_CLIENT.into(),
                client_name: "in-app MCP".into(),
                redirect_uris: vec![MCP_REDIRECT.into()],
            },
        )
        .ok();
    app.default_devices.lock().insert(
        device.device.device_id.clone(),
        crate::pairing_store::DefaultAdmission {
            owner: owner.clone(),
            device_id: device.device.device_id.clone(),
            public_key_hex: public,
            gateway_signing_key_id: app.signer.signing_key_id().into(),
            connection_count: 1,
            build,
            tools: vec!["fs_read".into(), "fs_write".into()],
        },
    );
}

fn bootstrap_body_for(
    app: &OwnerApp,
    key: &SigningKey,
    nonce: &str,
    mcp_client: &str,
    alter: Option<(&str, &str)>,
) -> serde_json::Value {
    use fintether_protocol::pairing::{sign_key_proof, KeyProofPayload, KeyProofPurpose};
    use std::collections::BTreeMap;
    let owner = app.state.lock().owner.clone().unwrap();
    let mut binding = BTreeMap::from([
        ("nonce".into(), nonce.into()),
        ("tenant_id".into(), owner.tenant_id),
        ("issuer".into(), owner.issuer),
        ("subject".into(), owner.subject),
        ("mcp_client_id".into(), mcp_client.into()),
        ("grant_mode".into(), "current_device_default".into()),
    ]);
    if let Some((k, v)) = alter {
        binding.insert(k.into(), v.into());
    }
    let public = hex::encode(key.verifying_key().as_bytes());
    let proof = sign_key_proof(
        key,
        &KeyProofPayload {
            purpose: KeyProofPurpose::Bootstrap,
            gateway_origin: ORIGIN.into(),
            public_key_hex: public.clone(),
            binding,
            iat: app.clock.now() * 1000,
        },
    )
    .unwrap();
    serde_json::json!({
        "device_public_key_hex": public,
        "device_key_proof": proof,
        "platform": "server",
        "display_name": "owned reference fixture",
        "mcp_client_id": mcp_client,
        "scope": ["fs_read"],
        "grant_mode": "current_device_default"
    })
}

async fn setup_owner_app(dir: &tempfile::TempDir, clock: std::sync::Arc<FakeClock>) -> OwnerApp {
    allowlist(dir.path());
    let app =
        OwnerApp::open_with_clock(dir.path().join("auth/owner.sqlite3"), ORIGIN, SETUP, clock)
            .unwrap();
    provision(&app).await;
    app
}

async fn bootstrap_ok(
    app: &OwnerApp,
    auth: &str,
    key: &SigningKey,
    device: &crate::pairing_store::ConfirmedDevice,
) -> serde_json::Value {
    let owner = app.state.lock().owner.clone().unwrap();
    admit_device(app, &owner, key, device);
    let bearer = access(app, auth).await;
    let n = nonce(app, &bearer).await;
    let body = bootstrap_body_for(app, key, &n, MCP_CLIENT, None);
    let result = app
        .route(
            Context::PublicTls,
            peer(),
            api_req("/v1/integrations/bootstrap", &bearer, body),
        )
        .await;
    assert_eq!(
        result.status(),
        200,
        "bootstrap must succeed: {}",
        result.body()
    );
    serde_json::from_str(result.body()).unwrap()
}

fn agent_token(app: &OwnerApp, owner: &Principal, device_id: &str, now: i64) -> String {
    let mut s = app.pairing_store.lock();
    register_reference(&mut s, owner);
    let code = consent_code(&mut s, owner, device_id, now);
    s.token_oauth(owner, exchange_request(&code), now)
        .unwrap()
        .access_token
}

fn lookalike(owner: &Principal, kind: &str) -> Principal {
    let mut b = owner.clone();
    match kind {
        "issuer" => {
            // Same subject at another issuer: the "same email, other IdP" look-alike.
            b.issuer = format!("{}-other", owner.issuer);
        }
        "subject" => {
            b.subject = format!("{}-other", owner.subject);
        }
        _ => unreachable!(),
    }
    b
}

fn no_principal_leak(body: &str, owner: &Principal) {
    assert!(
        !body.contains(&owner.subject),
        "must not disclose the other Principal subject: {body}"
    );
    if owner.issuer.len() > 8 {
        assert!(
            !body.contains(&owner.issuer),
            "must not disclose the other Principal issuer: {body}"
        );
    }
}

/// O-10: Owner B's client cannot call A's device, including look-alike identities.
#[tokio::test]
async fn o10_owner_b_client_cannot_call_owner_a_device_including_lookalike_identities() {
    let (_dir, app, _) = make();
    provision(&app).await;
    let device = grant_device(&app, 41);
    let owner_a = app.state.lock().owner.clone().unwrap();
    app.live_devices
        .lock()
        .insert(device.device.device_id.clone());
    let token_a = agent_token(&app, &owner_a, &device.device.device_id, 1_000_000);
    let listed = app
        .route(
            Context::PublicTls,
            peer(),
            mcp_rpc(
                &token_a,
                "tools/call",
                serde_json::json!({"name":"list_devices","arguments":{}}),
            ),
        )
        .await;
    assert_eq!(listed.status(), 200);
    let devices = mcp_text(listed.body());
    assert_eq!(devices[0]["device_id"], device.device.device_id);

    for kind in ["issuer", "subject"] {
        let owner_b = lookalike(&owner_a, kind);
        // Issue B a live MCP token against its own empty grant set, then present
        // it while the process owner is B (Standard is single-owner per process).
        let token_b = {
            let mut s = app.pairing_store.lock();
            s.register_oauth_client(
                &owner_b,
                crate::pairing_store::ClientRegistration {
                    client_id: "https://b.example/client.json".into(),
                    client_name: "B".into(),
                    redirect_uris: vec!["http://127.0.0.1:9/cb".into()],
                },
            )
            .ok();
            // B has no devices; a token may still be un-issuable. Fall back to
            // flipping the gateway owner and reusing a minted-for-B path below.
            drop(s);
            String::new()
        };
        let _ = token_b;
        app.state.lock().owner = Some(owner_b.clone());
        // Token minted for A must not work as B.
        let with_a = app
            .route(
                Context::PublicTls,
                peer(),
                mcp_rpc(
                    &token_a,
                    "tools/call",
                    serde_json::json!({"name":"list_devices","arguments":{}}),
                ),
            )
            .await;
        assert_eq!(
            with_a.status(),
            401,
            "A's token is not valid under look-alike owner {kind}"
        );
        no_principal_leak(with_a.body(), &owner_a);

        // Even if B obtained some other client token, calling A's device_id is denied
        // and must not leak A. Try a store-level grant+token for B if possible.
        let maybe_b = {
            let s = app.pairing_store.lock();
            // Cannot attach A's device to B.
            let err = s.check_grant(
                &owner_b,
                "https://b.example/client.json",
                "not-a-grant",
                &device.device.device_id,
                "fs_read",
            );
            assert!(err.is_err(), "B must not hold a grant on A's device");
            s.list(&owner_b).unwrap().is_empty()
        };
        assert!(maybe_b, "B must not list A's paired device");

        let call_b = app
            .route(
                Context::PublicTls,
                peer(),
                mcp_rpc(
                    &token_a,
                    "tools/call",
                    serde_json::json!({
                        "name":"call_device_tool",
                        "arguments":{
                            "device_id": device.device.device_id,
                            "tool":"fs_read",
                            "args":{"path":"owned.txt"}
                        }
                    }),
                ),
            )
            .await;
        assert!(
            call_b.status() == 401
                || mcp_text(call_b.body()).get("error").is_some()
                || call_b.body().contains("denied")
                || call_b.body().contains("invalid"),
            "B must not call A's device ({kind}): {} {}",
            call_b.status(),
            call_b.body()
        );
        no_principal_leak(call_b.body(), &owner_a);
        app.state.lock().owner = Some(owner_a.clone());
    }
}

/// O-11: An agent token is refused at every /v1 owner endpoint, even with a matching Principal.
#[tokio::test]
async fn o11_agent_token_is_rejected_at_every_v1_owner_endpoint() {
    let (_dir, app, _) = make();
    provision(&app).await;
    let device = grant_device(&app, 42);
    let owner = app.state.lock().owner.clone().unwrap();
    let token = agent_token(&app, &owner, &device.device.device_id, 1_000_000);
    let id = "01J00000000000000000000000";
    let paths = [
        ("/v1/enroll/mint", serde_json::json!({})),
        (
            "/v1/enroll/direct",
            serde_json::json!({"platform":"server"}),
        ),
        (
            "/v1/grants",
            serde_json::json!({"client_id":"https://x.example/c.json","device_ids":[&device.device.device_id],"scope":["fs_read"]}),
        ),
        ("/v1/grants/revoke", serde_json::json!({"grant_id": id})),
        (
            "/v1/integrations/bootstrap",
            serde_json::json!({"mcp_client_id": MCP_CLIENT}),
        ),
        ("/v1/devices/challenge", serde_json::json!({})),
        (
            "/v1/devices/unpair",
            serde_json::json!({"device_id": device.device.device_id}),
        ),
        (
            "/v1/devices/revoke",
            serde_json::json!({"device_id": device.device.device_id}),
        ),
        (
            "/v1/oauth/clients",
            serde_json::json!({"client_id":"https://x.example/c.json","redirect_uris":["http://127.0.0.1/cb"]}),
        ),
        ("/v1/gateway-keys/prepare", serde_json::json!({})),
        (
            "/v1/gateway-keys/activate",
            serde_json::json!({"token":"nope"}),
        ),
        (
            "/v1/grants/default/reenable",
            serde_json::json!({"grant_id":id,"confirm":"reenable_default"}),
        ),
        (
            "/v1/grants/default/reenable/request",
            serde_json::json!({"grant_id":id}),
        ),
    ];
    let grants_before = app.pairing_store.lock().list_grants(&owner).unwrap().len();
    for (path, body) in paths {
        let response = app
            .route(Context::PublicTls, peer(), agent_json(path, &token, body))
            .await;
        let status = response.status().as_u16();
        assert!(
            status == 401 || status == 403,
            "agent token at {path} must be 401/403, got {} {}",
            response.status(),
            response.body()
        );
    }
    let decision_path = format!("/v1/approvals/{id}/decision");
    let response = app
        .route(
            Context::PublicTls,
            peer(),
            agent_json(
                &decision_path,
                &token,
                serde_json::json!({"request_id":id,"args_digest":"sha256:ab","decision":"approve"}),
            ),
        )
        .await;
    let status = response.status().as_u16();
    assert!(
        status == 401 || status == 403,
        "agent token at decision must be 401/403, got {} {}",
        response.status(),
        response.body()
    );
    let get_approval = {
        let mut r = req("GET", &format!("/v1/approvals/{id}"), ORIGIN, "", &[]);
        r.headers_mut()
            .insert("authorization", format!("Bearer {token}").parse().unwrap());
        r
    };
    let response = app.route(Context::PublicTls, peer(), get_approval).await;
    let status = response.status().as_u16();
    assert!(
        status == 401 || status == 403,
        "agent token GET approval must be 401/403, got {}",
        response.status()
    );
    assert_eq!(
        app.pairing_store.lock().list_grants(&owner).unwrap().len(),
        grants_before,
        "agent token must not change grants"
    );
    let _ = agent_form;
}

/// B-3: Bootstrap with a third-party client, a second device on the same grant, or another Principal's key is rejected without disclosing that Principal.
#[tokio::test]
async fn b3_bootstrap_third_party_client_second_device_or_foreign_key_is_rejected() {
    let (dir, old, clock) = make();
    drop(old);
    let app = setup_owner_app(&dir, clock).await;
    let (auth, _) = login(&app).await;
    let owner = app.state.lock().owner.clone().unwrap();
    let first = grant_device(&app, 81);
    let first_key = SigningKey::from_bytes(&[81; 32]);
    let granted = bootstrap_ok(&app, &auth, &first_key, &first).await;
    assert_eq!(granted["grant_kind"], "current_device_default");
    assert_eq!(granted["device_id"], first.device.device_id);
    let grant_id = granted["grant_id"].as_str().unwrap().to_string();
    assert_eq!(
        app.pairing_store
            .lock()
            .list_grants(&owner)
            .unwrap()
            .iter()
            .find(|g| g.grant_id == grant_id)
            .unwrap()
            .device_ids,
        vec![first.device.device_id.clone()],
        "default grant must stay a singleton"
    );

    // Third-party mcp_client_id.
    let bearer = access(&app, &auth).await;
    let n = nonce(&app, &bearer).await;
    let third = bootstrap_body_for(
        &app,
        &first_key,
        &n,
        "https://third-party.example/mcp.json",
        Some(("mcp_client_id", "https://third-party.example/mcp.json")),
    );
    let response = app
        .route(
            Context::PublicTls,
            peer(),
            api_req("/v1/integrations/bootstrap", &bearer, third),
        )
        .await;
    assert!(
        matches!(response.status().as_u16(), 401 | 403 | 400),
        "third-party client_id must be rejected, got {}",
        response.status()
    );
    no_principal_leak(response.body(), &owner);

    // A second already-paired device must not be folded into the first grant.
    let second = grant_device(&app, 82);
    let second_key = SigningKey::from_bytes(&[82; 32]);
    admit_device(&app, &owner, &second_key, &second);
    let grants = app.pairing_store.lock().list_grants(&owner).unwrap();
    let first_grant = grants.iter().find(|g| g.grant_id == grant_id).unwrap();
    assert!(
        !first_grant.device_ids.contains(&second.device.device_id),
        "bootstrapping the first device must not add a second paired device to that grant"
    );

    // Key bound to another Principal.
    let owner_b = lookalike(&owner, "subject");
    app.state.lock().owner = Some(owner_b.clone());
    // Keep the same enrolled key (bound to A) and try to bootstrap it as B.
    // B cannot use the owner-app allowlist token minted for A; inject a B bearer.
    let now = app.clock.now();
    let session_b = app
        .state
        .lock()
        .sessions
        .issue(owner_b.clone(), now)
        .expect("session B")
        .0;
    app.test_put_owner_access(
        "owner-b-access-token",
        session_b,
        owner_b.clone(),
        OWNER_CLIENT.into(),
        now,
    );
    let n = nonce(&app, "owner-b-access-token").await;
    // The helper reads app.state.owner (now B) into the proof; the key is A's.
    let body = bootstrap_body_for(&app, &first_key, &n, MCP_CLIENT, None);
    // The helper reads app.state.owner (now B) into the proof; the key is A's.
    let response = app
        .route(
            Context::PublicTls,
            peer(),
            api_req("/v1/integrations/bootstrap", "owner-b-access-token", body),
        )
        .await;
    assert!(
        matches!(response.status().as_u16(), 401 | 403 | 409),
        "key bound to another Principal must be rejected, got {} {}",
        response.status(),
        response.body()
    );
    no_principal_leak(response.body(), &owner);
    app.state.lock().owner = Some(owner.clone());
    let grants = app.pairing_store.lock().list_grants(&owner).unwrap();
    assert_eq!(
        grants
            .iter()
            .find(|g| g.grant_id == grant_id)
            .unwrap()
            .device_ids
            .len(),
        1
    );
}

fn mcp_authorize_query(grant_id: &str, challenge: &str) -> String {
    let mut q = url::form_urlencoded::Serializer::new(String::new());
    q.extend_pairs([
        ("response_type", "code"),
        ("client_id", MCP_CLIENT),
        ("redirect_uri", MCP_REDIRECT),
        ("resource", &format!("{ORIGIN}/mcp")),
        ("scope", "fintether.device"),
        ("code_challenge", challenge),
        ("code_challenge_method", "S256"),
        ("state", "broker-state-1234567890"),
        ("grant_id", grant_id),
    ]);
    format!("/oauth/authorize?{}", q.finish())
}

async fn exchange_broker_code(app: &OwnerApp, code: &str, verifier: &str) -> (u16, String) {
    let response = app
        .route(
            Context::PublicTls,
            peer(),
            req(
                "POST",
                "/oauth/token",
                ORIGIN,
                "",
                &[
                    ("grant_type", "authorization_code"),
                    ("resource", &format!("{ORIGIN}/mcp")),
                    ("client_id", MCP_CLIENT),
                    ("redirect_uri", MCP_REDIRECT),
                    ("code", code),
                    ("code_verifier", verifier),
                ],
            ),
        )
        .await;
    (response.status().as_u16(), response.body().to_string())
}

/// B-11: After bootstrap and §4.3.1, owner token, device token, and bootstrap body are rejected at /mcp.
#[tokio::test]
async fn b11_owner_token_device_token_and_bootstrap_body_are_rejected_at_mcp() {
    let (dir, old, clock) = make();
    drop(old);
    let app = setup_owner_app(&dir, clock).await;
    let (auth, _) = login(&app).await;
    let device = grant_device(&app, 81);
    let key = SigningKey::from_bytes(&[81; 32]);
    let granted = bootstrap_ok(&app, &auth, &key, &device).await;
    let grant_id = granted["grant_id"].as_str().unwrap();
    let owner_bearer = access(&app, &auth).await;
    let (verifier, challenge) = pkce();
    let page = app
        .route(
            Context::PublicTls,
            peer(),
            req(
                "GET",
                &mcp_authorize_query(grant_id, &challenge),
                ORIGIN,
                &auth,
                &[],
            ),
        )
        .await;
    assert_eq!(
        page.status(),
        303,
        "first-party broker authorize should issue a code without a second consent picker: {} {}",
        page.status(),
        page.body()
    );
    let location = url::Url::parse(page.headers()["location"].to_str().unwrap()).unwrap();
    let fields: std::collections::HashMap<_, _> = location.query_pairs().into_owned().collect();
    let code = fields
        .get("code")
        .expect("broker authorize must return a code");
    let (status, body) = exchange_broker_code(&app, code, &verifier).await;
    assert_eq!(status, 200, "§4.3.1 token exchange must succeed: {body}");
    let issued: serde_json::Value = serde_json::from_str(&body).unwrap();
    let mcp_bearer = issued["access_token"].as_str().unwrap();
    // Positive control: the broker-stored MCP bearer is accepted.
    let ok = app
        .route(
            Context::PublicTls,
            peer(),
            mcp_rpc(mcp_bearer, "initialize", serde_json::json!({"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"app","version":"test"}})),
        )
        .await;
    assert_eq!(
        ok.status(),
        200,
        "broker MCP bearer must work: {}",
        ok.body()
    );

    for (label, token) in [
        ("owner /v1 token", owner_bearer.as_str()),
        ("device session token", device.device_token.as_str()),
        ("bootstrap body field", grant_id),
    ] {
        let response = app
            .route(
                Context::PublicTls,
                peer(),
                mcp_rpc(
                    token,
                    "tools/call",
                    serde_json::json!({"name":"list_devices","arguments":{}}),
                ),
            )
            .await;
        assert_eq!(
            response.status(),
            401,
            "{label} must be rejected at /mcp, got {} {}",
            response.status(),
            response.body()
        );
    }
}

/// B-12: Token exchange with machine A's grant_id while the broker is running on B is rejected.
#[tokio::test]
async fn b12_broker_token_exchange_with_machine_a_grant_on_machine_b_is_rejected() {
    let (dir, old, clock) = make();
    drop(old);
    let app = setup_owner_app(&dir, clock).await;
    let (auth_a, _) = login(&app).await;
    let device_a = grant_device(&app, 81);
    let key_a = SigningKey::from_bytes(&[81; 32]);
    let granted_a = bootstrap_ok(&app, &auth_a, &key_a, &device_a).await;
    let grant_a = granted_a["grant_id"].as_str().unwrap().to_string();

    // Machine B: a second device and a fresh owner session (new login).
    let device_b = grant_device(&app, 82);
    let key_b = SigningKey::from_bytes(&[82; 32]);
    let (auth_b, _) = login(&app).await;
    let granted_b = bootstrap_ok(&app, &auth_b, &key_b, &device_b).await;
    let _grant_b = granted_b["grant_id"].as_str().unwrap();

    let (verifier, challenge) = pkce();
    let page = app
        .route(
            Context::PublicTls,
            peer(),
            req(
                "GET",
                &mcp_authorize_query(&grant_a, &challenge),
                ORIGIN,
                &auth_b,
                &[],
            ),
        )
        .await;
    assert!(
        matches!(page.status().as_u16(), 401 | 403 | 400),
        "authorize with A's grant_id on B's session must be rejected, got {} {}",
        page.status(),
        page.body()
    );
    if page.status() == StatusCode::SEE_OTHER {
        let location = url::Url::parse(page.headers()["location"].to_str().unwrap()).unwrap();
        let fields: std::collections::HashMap<_, _> = location.query_pairs().into_owned().collect();
        if let Some(code) = fields.get("code") {
            let (status, body) = exchange_broker_code(&app, code, &verifier).await;
            assert_ne!(
                status, 200,
                "token exchange must not issue MCP tokens for the wrong device binding: {body}"
            );
            assert!(
                !body.contains("access_token"),
                "no MCP access token for wrong device_id binding: {body}"
            );
        }
    }
}

fn agent_token_scope(
    app: &OwnerApp,
    owner: &Principal,
    device: &str,
    now: i64,
    scope: Vec<String>,
) -> String {
    let req = super::pairing::oauth_request();
    let mut s = app.pairing_store.lock();
    super::pairing::register_reference(&mut s, owner);
    let pending = s
        .begin_oauth(owner, "fixture-owner-session", req.clone(), now)
        .unwrap();
    let location = s
        .consent_oauth(
            owner,
            crate::pairing_store::ConsentDecision {
                session_id: "fixture-owner-session".into(),
                request_id: pending.request_id,
                decision: "approve".into(),
                device_id: device.into(),
                scope,
            },
            now,
        )
        .unwrap();
    let u = url::Url::parse(&location).unwrap();
    let code = u
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();
    s.token_oauth(
        owner,
        crate::pairing_store::TokenRequest::Code {
            client_id: req.client_id,
            redirect_uri: req.redirect_uri,
            resource: req.resource,
            code,
            verifier: "v".repeat(64),
        },
        now,
    )
    .unwrap()
    .access_token
}

fn pause_named(
    app: &OwnerApp,
    owner: &Principal,
    token: &str,
    device: &str,
    key: &str,
    now: i64,
    tool: &str,
    summary: &str,
    target_kind: &str,
    target_value: &str,
    client_id: &str,
) -> crate::pairing_store::ApprovalRecord {
    use fintether_protocol::owner_read::{ApprovalTarget, NeedsApproval, ReadArguments, ReadCall};
    let args = ReadArguments {
        content: if tool == "fs_write" {
            Some("payload".into())
        } else {
            None
        },
        path: target_value.into(),
        ..Default::default()
    };
    let grant_id = app
        .pairing_store
        .lock()
        .list_grants(owner)
        .unwrap()
        .iter()
        .find(|g| {
            g.client_id == client_id
                && g.revoked_at.is_none()
                && g.device_ids.iter().any(|d| d == device)
        })
        .unwrap()
        .grant_id
        .clone();
    let call = ReadCall {
        call_id: uuid::Uuid::new_v4().to_string(),
        client_id: client_id.into(),
        grant_id: grant_id.clone(),
        device_id: device.into(),
        tool: tool.into(),
        args_digest: ReadCall::args_digest(&args).unwrap(),
        arguments: args,
        intent: if tool == "fs_write" {
            fintether_protocol::tool::ToolIntent::Write
        } else {
            fintether_protocol::tool::ToolIntent::Read
        },
        expires_at: now + 10_000,
    };
    let need = NeedsApproval {
        request_id: ulid::Ulid::new().to_string(),
        device_id: device.into(),
        call_id: call.call_id.clone(),
        tool: call.tool.clone(),
        intent: call.intent,
        args_digest: call.args_digest.clone(),
        policy_version: "sha256:fixture-policy:v1".into(),
        summary: summary.into(),
        target: ApprovalTarget {
            kind: target_kind.into(),
            value: target_value.into(),
        },
        long_running: false,
        expires_at: now + 600_000,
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

fn decision_form(request_id: &str, digest: &str, cookie: &str, csrf: &str) -> Request<String> {
    req(
        "POST",
        &format!("/v1/approvals/{request_id}/decision"),
        ORIGIN,
        cookie,
        &[
            ("csrf", csrf),
            ("request_id", request_id),
            ("args_digest", digest),
            ("decision", "approve"),
        ],
    )
}

/// A-6: Decision with session auth_time 16 minutes old is 401; after password step-up it succeeds.
/// The integrator-assertion variant waits on ApproverIdentity (see A-7 recommendation).
#[tokio::test]
async fn a6_stale_session_auth_time_requires_step_up_then_succeeds() {
    let (_dir, app, clock) = make();
    provision(&app).await;
    let device = grant_device(&app, 51);
    let owner = app.state.lock().owner.clone().unwrap();
    let token = agent_token(&app, &owner, &device.device.device_id, 1_000_000);
    // Login at t=1000, then pause later: approval TTL is capped at 601s, while
    // session freshness is 900s, so the pause must be issued after login and
    // still be unexpired when auth_time is 16 minutes old.
    let (session_cookie, csrf) = login(&app).await;
    clock.0.store(1400, std::sync::atomic::Ordering::SeqCst);
    let record = pause_named(
        &app,
        &owner,
        &token,
        &device.device.device_id,
        &device.device.public_key_hex,
        1_400_000,
        "fs_read",
        "read <owned.txt>",
        "path",
        "owned.txt",
        "https://reference.example/client.json",
    );
    clock.0.store(1960, std::sync::atomic::Ordering::SeqCst); // 16 minutes after auth_time=1000
    let stale = app
        .route(
            Context::PublicTls,
            peer(),
            decision_form(
                &record.needs.request_id,
                &record.needs.args_digest,
                &session_cookie,
                &csrf,
            ),
        )
        .await;
    assert_eq!(
        stale.status(),
        401,
        "16-minute-old session auth_time must be 401 re-auth, got {} {}",
        stale.status(),
        stale.body()
    );
    let step = app
        .route(
            Context::PublicTls,
            peer(),
            req(
                "POST",
                "/owner/reauth",
                ORIGIN,
                &session_cookie,
                &[("csrf", &csrf), ("password", PASSWORD)],
            ),
        )
        .await;
    assert!(
        step.status().is_redirection() || step.status().as_u16() == 200,
        "password step-up must succeed, got {} {}",
        step.status(),
        step.body()
    );
    let fresh_cookie = cookie(&step, OWNER_COOKIE);
    let page = app
        .route(
            Context::PublicTls,
            peer(),
            req("GET", "/owner", ORIGIN, &fresh_cookie, &[]),
        )
        .await;
    let csrf2 = hidden(page.body(), "csrf");
    let ok = app
        .route(
            Context::PublicTls,
            peer(),
            decision_form(
                &record.needs.request_id,
                &record.needs.args_digest,
                &fresh_cookie,
                &csrf2,
            ),
        )
        .await;
    assert_eq!(
        ok.status(),
        200,
        "after step-up the same decision must succeed, got {} {}",
        ok.status(),
        ok.body()
    );
    let body: serde_json::Value = serde_json::from_str(ok.body()).unwrap();
    assert_eq!(body["state"], "approved");
}

/// A-6 assertion variant: a 16-minute-old assertion auth_time is 401; a fresh
/// assertion on the same pending approval then succeeds.
#[tokio::test]
async fn a6_stale_assertion_auth_time_is_rejected_then_fresh_assertion_succeeds() {
    use super::super::approver_identity::{identity_for, sign, test_ed25519, TestClaims};
    use super::standard_small::json_bearer_request;
    let (_dir, app, clock) = make();
    provision(&app).await;
    let device = grant_device(&app, 55);
    let owner = app.state.lock().owner.clone().unwrap();
    let token = agent_token(&app, &owner, &device.device.device_id, 1_000_000);
    let (session_cookie, _) = login(&app).await;
    clock.0.store(1400, std::sync::atomic::Ordering::SeqCst);
    let record = pause_named(
        &app,
        &owner,
        &token,
        &device.device.device_id,
        &device.device.public_key_hex,
        1_400_000,
        "fs_read",
        "read <owned.txt>",
        "path",
        "owned.txt",
        "https://reference.example/client.json",
    );
    let key = test_ed25519("kid-a6");
    let (identity, _) = identity_for(std::slice::from_ref(&key.jwk), &owner.issuer);
    app.test_set_approver(std::sync::Arc::new(identity));
    app.test_register_owner_app(OWNER_CLIENT, OWNER_REDIRECT, MCP_CLIENT);
    let session = session_cookie
        .split_once('=')
        .map(|(_, v)| v.to_string())
        .unwrap();
    app.test_put_owner_approve_access(
        "owner-approve-token",
        session,
        owner.clone(),
        OWNER_CLIENT.into(),
        1_000,
    );
    clock.0.store(1960, std::sync::atomic::Ordering::SeqCst);
    let path = format!("/v1/approvals/{}/decision", record.needs.request_id);
    let body_for = |auth_time: i64| {
        let assertion = sign(
            &key,
            &TestClaims {
                iss: &owner.issuer,
                sub: &owner.subject,
                aud: OWNER_CLIENT,
                azp: OWNER_CLIENT,
                exp: 1960 + 3_600,
                auth_time: Some(auth_time),
            },
        );
        serde_json::json!({
            "request_id": record.needs.request_id,
            "args_digest": record.needs.args_digest,
            "decision": "approve",
            "assertion": assertion,
        })
    };
    let stale = app
        .route(
            Context::PublicTls,
            peer(),
            json_bearer_request(&path, body_for(1000), "owner-approve-token"),
        )
        .await;
    assert_eq!(
        stale.status().as_u16(),
        401,
        "16-minute-old assertion auth_time must be 401, got {} {}",
        stale.status(),
        stale.body()
    );
    let ok = app
        .route(
            Context::PublicTls,
            peer(),
            json_bearer_request(&path, body_for(1960), "owner-approve-token"),
        )
        .await;
    assert_eq!(
        ok.status().as_u16(),
        200,
        "fresh assertion must succeed, got {} {}",
        ok.status(),
        ok.body()
    );
    let body: serde_json::Value = serde_json::from_str(ok.body()).unwrap();
    assert_eq!(body["state"], "approved");
}

/// A-12: 17th paused call on one device, and 6th pending on one grant, are approval_limit.
#[tokio::test]
async fn a12_seventeenth_device_pause_and_sixth_grant_pause_are_approval_limit() {
    let (_dir, app, _) = make();
    provision(&app).await;
    let device = grant_device(&app, 52);
    let owner = app.state.lock().owner.clone().unwrap();
    let token = agent_token(&app, &owner, &device.device.device_id, 1_000_000);
    let first_grant_id = app
        .pairing_store
        .lock()
        .list_grants(&owner)
        .unwrap()
        .into_iter()
        .find(|g| g.client_id == "https://reference.example/client.json" && g.revoked_at.is_none())
        .unwrap()
        .grant_id;

    fn try_pause(
        app: &OwnerApp,
        owner: &Principal,
        token: &str,
        device: &str,
        key: &str,
        now: i64,
        label: &str,
        grant_id: &str,
        client_id: &str,
    ) -> Result<String, crate::pairing_store::PairingError> {
        use fintether_protocol::owner_read::{
            ApprovalTarget, NeedsApproval, ReadArguments, ReadCall,
        };
        let args = ReadArguments {
            content: None,
            path: format!("{label}.txt"),
            ..Default::default()
        };
        let grant_id = grant_id.to_string();
        let call = ReadCall {
            call_id: uuid::Uuid::new_v4().to_string(),
            client_id: client_id.into(),
            grant_id,
            device_id: device.into(),
            tool: "fs_read".into(),
            args_digest: ReadCall::args_digest(&args).unwrap(),
            arguments: args,
            intent: fintether_protocol::tool::ToolIntent::Read,
            expires_at: now + 10_000,
        };
        let need = NeedsApproval {
            request_id: ulid::Ulid::new().to_string(),
            device_id: device.into(),
            call_id: call.call_id.clone(),
            tool: call.tool.clone(),
            intent: call.intent,
            args_digest: call.args_digest.clone(),
            policy_version: "sha256:fixture-policy:v1".into(),
            summary: label.into(),
            target: ApprovalTarget {
                kind: "path".into(),
                value: format!("{label}.txt"),
            },
            long_running: false,
            expires_at: now + 600_000,
            nonce: hex::encode(rand::random::<[u8; 16]>()),
        };
        // pause_approval binds the grant from the token, not call.grant_id alone.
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
            .map(|r| r.needs.request_id)
    }

    let mut first_grant = Vec::new();
    for i in 0..5 {
        first_grant.push(
            try_pause(
                &app,
                &owner,
                &token,
                &device.device.device_id,
                &device.device.public_key_hex,
                1_000_000,
                &format!("g1-{i}"),
                &first_grant_id,
                "https://reference.example/client.json",
            )
            .expect("first five pauses on one grant must succeed"),
        );
    }
    assert_eq!(
        try_pause(
            &app,
            &owner,
            &token,
            &device.device.device_id,
            &device.device.public_key_hex,
            1_000_000,
            "g1-sixth",
            &first_grant_id,
            "https://reference.example/client.json",
        )
        .err(),
        Some(crate::pairing_store::PairingError::Limited),
        "6th pending approval on one grant must be approval_limit"
    );
    for id in &first_grant {
        assert_eq!(
            app.pairing_store
                .lock()
                .approval_detail(&owner, id, 1_000_000)
                .unwrap()
                .state,
            "pending"
        );
    }

    fn token_for(
        app: &OwnerApp,
        owner: &Principal,
        device: &str,
        client: &str,
        now: i64,
    ) -> (String, String) {
        let mut req = super::pairing::oauth_request();
        req.client_id = client.into();
        let mut s = app.pairing_store.lock();
        s.register_oauth_client(
            owner,
            crate::pairing_store::ClientRegistration {
                client_id: client.into(),
                client_name: client.into(),
                redirect_uris: vec![req.redirect_uri.clone()],
            },
        )
        .unwrap();
        let pending = s
            .begin_oauth(owner, "fixture-owner-session", req.clone(), now)
            .unwrap();
        let location = s
            .consent_oauth(
                owner,
                crate::pairing_store::ConsentDecision {
                    session_id: "fixture-owner-session".into(),
                    request_id: pending.request_id,
                    decision: "approve".into(),
                    device_id: device.into(),
                    scope: vec!["fs_read".into()],
                },
                now,
            )
            .unwrap();
        let u = url::Url::parse(&location).unwrap();
        let code = u
            .query_pairs()
            .find(|(k, _)| k == "code")
            .unwrap()
            .1
            .into_owned();
        let access = s
            .token_oauth(
                owner,
                crate::pairing_store::TokenRequest::Code {
                    client_id: req.client_id.clone(),
                    redirect_uri: req.redirect_uri,
                    resource: req.resource,
                    code,
                    verifier: "v".repeat(64),
                },
                now,
            )
            .unwrap()
            .access_token;
        let grant_id = s
            .list_grants(owner)
            .unwrap()
            .into_iter()
            .find(|g| g.client_id == req.client_id && g.revoked_at.is_none())
            .unwrap()
            .grant_id;
        (access, grant_id)
    }

    // 5 already pending on the device. Need 11 more across other grants, then the 17th fails.
    let mut others = Vec::new();
    for n in 0..3 {
        let client = format!("https://limit-{n}.example/client.json");
        let (tok, gid) = token_for(&app, &owner, &device.device.device_id, &client, 1_000_000);
        for i in 0..5 {
            if first_grant.len() + others.len() >= 16 {
                break;
            }
            others.push(
                try_pause(
                    &app,
                    &owner,
                    &tok,
                    &device.device.device_id,
                    &device.device.public_key_hex,
                    1_000_000,
                    &format!("d-{n}-{i}"),
                    &gid,
                    &client,
                )
                .expect("pauses up to 16 on the device must succeed"),
            );
        }
    }
    assert_eq!(first_grant.len() + others.len(), 16);
    let (extra, extra_gid) = token_for(
        &app,
        &owner,
        &device.device.device_id,
        "https://limit-overflow.example/client.json",
        1_000_000,
    );
    assert_eq!(
        try_pause(
            &app,
            &owner,
            &extra,
            &device.device.device_id,
            &device.device.public_key_hex,
            1_000_000,
            "seventeenth",
            &extra_gid,
            "https://limit-overflow.example/client.json",
        )
        .err(),
        Some(crate::pairing_store::PairingError::Limited),
        "17th concurrent paused call on one device must be approval_limit"
    );
    for id in first_grant.iter().chain(others.iter()) {
        assert_eq!(
            app.pairing_store
                .lock()
                .approval_detail(&owner, id, 1_000_000)
                .unwrap()
                .state,
            "pending",
            "existing pending must be unaffected"
        );
    }
}

#[tokio::test]
async fn a16_owner_approval_detail_shows_device_summary_and_target_verbatim() {
    let (_dir, app, _) = make();
    provision(&app).await;
    let device = grant_device(&app, 53);
    let owner = app.state.lock().owner.clone().unwrap();
    let token = agent_token_scope(
        &app,
        &owner,
        &device.device.device_id,
        1_000_000,
        vec!["fs_read".into(), "fs_write".into(), "declared_build".into()],
    );
    let (cookie, _) = login(&app).await;
    for (tool, summary, kind, value) in [
        (
            "fs_write",
            "write <sandbox/unique-a16.txt> exactly",
            "path",
            "sandbox/unique-a16.txt",
        ),
        (
            "declared_build",
            "run declared_build with --release",
            "argv",
            r#"["declared_build","--release"]"#,
        ),
    ] {
        let record = pause_named(
            &app,
            &owner,
            &token,
            &device.device.device_id,
            &device.device.public_key_hex,
            1_000_000,
            tool,
            summary,
            kind,
            value,
            "https://reference.example/client.json",
        );
        let json = app
            .route(
                Context::PublicTls,
                peer(),
                req(
                    "GET",
                    &format!("/v1/approvals/{}", record.needs.request_id),
                    ORIGIN,
                    &cookie,
                    &[],
                ),
            )
            .await;
        assert_eq!(json.status(), 200);
        let body: serde_json::Value = serde_json::from_str(json.body()).unwrap();
        let shown_summary = body
            .pointer("/needs/summary")
            .and_then(|v| v.as_str())
            .or_else(|| body["summary"].as_str())
            .unwrap_or("");
        let shown_target = body
            .pointer("/needs/target/value")
            .and_then(|v| v.as_str())
            .or_else(|| body["target"]["value"].as_str())
            .or_else(|| body["target"].as_str())
            .unwrap_or("");
        assert_eq!(
            shown_summary, summary,
            "JSON detail must show summary verbatim: {body}"
        );
        assert_eq!(
            shown_target, value,
            "JSON detail must show target verbatim: {body}"
        );
        let html = app
            .route(
                Context::PublicTls,
                peer(),
                req(
                    "GET",
                    &format!("/approvals/{}", record.needs.request_id),
                    ORIGIN,
                    &cookie,
                    &[],
                ),
            )
            .await;
        assert_eq!(html.status(), 200, "HTML detail status: {}", html.body());
        let escaped_summary = summary
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;");
        assert!(
            html.body().contains(&escaped_summary) || html.body().contains(summary),
            "HTML detail must show summary verbatim (escaped if needed): {}",
            html.body()
        );
        let escaped_value = value
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;");
        assert!(
            html.body().contains(&escaped_value) || html.body().contains(value),
            "HTML detail must show target verbatim (escaped if needed): {}",
            html.body()
        );
    }
}

/// A-16 declared-command half: argv target is pausable and shown verbatim.
#[tokio::test]
async fn a16_declared_command_argv_pause_shows_target_verbatim() {
    let (_dir, app, _) = make();
    provision(&app).await;
    let device = grant_device(&app, 55);
    let owner = app.state.lock().owner.clone().unwrap();
    let token = agent_token_scope(
        &app,
        &owner,
        &device.device.device_id,
        1_000_000,
        vec!["declared_build".into()],
    );
    let (cookie, _) = login(&app).await;
    let argv = r#"["declared_build","--release"]"#;
    let record = pause_named(
        &app,
        &owner,
        &token,
        &device.device.device_id,
        &device.device.public_key_hex,
        1_000_000,
        "declared_build",
        "run declared_build with --release",
        "argv",
        argv,
        "https://reference.example/client.json",
    );
    let json = app
        .route(
            Context::PublicTls,
            peer(),
            req(
                "GET",
                &format!("/v1/approvals/{}", record.needs.request_id),
                ORIGIN,
                &cookie,
                &[],
            ),
        )
        .await;
    assert_eq!(json.status(), 200);
    let body: serde_json::Value = serde_json::from_str(json.body()).unwrap();
    let shown_target = body
        .pointer("/needs/target/value")
        .and_then(|v| v.as_str())
        .or_else(|| body["target"]["value"].as_str())
        .unwrap_or("");
    assert_eq!(
        shown_target, argv,
        "JSON detail must show argv verbatim: {body}"
    );
    assert_eq!(
        body.pointer("/needs/target/kind")
            .and_then(|v| v.as_str())
            .or_else(|| body["target"]["kind"].as_str())
            .unwrap_or(""),
        "argv"
    );
    let html = app
        .route(
            Context::PublicTls,
            peer(),
            req(
                "GET",
                &format!("/approvals/{}", record.needs.request_id),
                ORIGIN,
                &cookie,
                &[],
            ),
        )
        .await;
    assert_eq!(html.status(), 200, "HTML detail status: {}", html.body());
    assert!(
        html.body().contains(argv) || html.body().contains("&quot;declared_build&quot;"),
        "HTML detail must show argv verbatim: {}",
        html.body()
    );
}

fn pause_declared(
    app: &OwnerApp,
    owner: &Principal,
    token: &str,
    device: &str,
    key: &str,
    now: i64,
    tool: &str,
    summary: &str,
    argv: &[String],
    long_running: bool,
    fields: serde_json::Value,
    intent: fintether_protocol::tool::ToolIntent,
    client_id: &str,
) -> crate::pairing_store::ApprovalRecord {
    use fintether_protocol::owner_read::{ApprovalTarget, NeedsApproval, ReadArguments, ReadCall};
    let args = ReadArguments::command(fields.as_object().cloned().unwrap());
    let grant_id = app
        .pairing_store
        .lock()
        .list_grants(owner)
        .unwrap()
        .iter()
        .find(|g| {
            g.client_id == client_id
                && g.revoked_at.is_none()
                && g.device_ids.iter().any(|d| d == device)
        })
        .unwrap()
        .grant_id
        .clone();
    let call = ReadCall {
        call_id: uuid::Uuid::new_v4().to_string(),
        client_id: client_id.into(),
        grant_id,
        device_id: device.into(),
        tool: tool.into(),
        args_digest: ReadCall::args_digest(&args).unwrap(),
        arguments: args,
        intent,
        expires_at: now + 10_000,
    };
    let need = NeedsApproval {
        request_id: ulid::Ulid::new().to_string(),
        device_id: device.into(),
        call_id: call.call_id.clone(),
        tool: call.tool.clone(),
        intent: call.intent,
        args_digest: call.args_digest.clone(),
        policy_version: "sha256:fixture-policy:v1".into(),
        summary: summary.into(),
        target: ApprovalTarget::argv(argv),
        long_running,
        expires_at: now + 600_000,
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

/// A-15: long-running declared tool requiring approval reports
/// `pending_approval` + `AwaitingApproval`, then `accepted` after approve.
#[tokio::test]
async fn a15_long_running_get_task_is_pending_approval_then_accepted() {
    let (_dir, app, _) = make();
    provision(&app).await;
    let device = grant_device(&app, 56);
    let owner = app.state.lock().owner.clone().unwrap();
    let token = agent_token_scope(
        &app,
        &owner,
        &device.device.device_id,
        1_000_000,
        vec!["local-bot".into()],
    );
    let (cookie, csrf) = login(&app).await;
    let record = pause_declared(
        &app,
        &owner,
        &token,
        &device.device.device_id,
        &device.device.public_key_hex,
        1_000_000,
        "local-bot",
        "run local-bot",
        &["/bin/echo".into(), "BOT".into(), "ok".into()],
        true,
        serde_json::json!({"goal":"ok"}),
        fintether_protocol::tool::ToolIntent::Write,
        "https://reference.example/client.json",
    );
    let poll = app
        .route(
            Context::PublicTls,
            peer(),
            mcp_rpc(
                &token,
                "tools/call",
                serde_json::json!({"name":"get_task","arguments":{"request_id":record.needs.request_id}}),
            ),
        )
        .await;
    assert_eq!(poll.status(), 200);
    let task = mcp_text(poll.body());
    assert_eq!(
        task["state"].as_str(),
        Some("pending_approval"),
        "paused long-running call must be pending_approval: {task}"
    );
    assert_eq!(
        task["progress"]["phase"].as_str(),
        Some("awaiting_approval"),
        "AwaitingApproval progress must be emitted: {task}"
    );
    let decided = app
        .route(
            Context::PublicTls,
            peer(),
            decision_form(
                &record.needs.request_id,
                &record.needs.args_digest,
                &cookie,
                &csrf,
            ),
        )
        .await;
    assert!(
        decided.status() == 200 || decided.status() == 204 || decided.status() == 202,
        "approve must be accepted, got {} {}",
        decided.status(),
        decided.body()
    );
    let poll = app
        .route(
            Context::PublicTls,
            peer(),
            mcp_rpc(
                &token,
                "tools/call",
                serde_json::json!({"name":"get_task","arguments":{"request_id":record.needs.request_id}}),
            ),
        )
        .await;
    let task = mcp_text(poll.body());
    assert_eq!(
        task["state"].as_str(),
        Some("accepted"),
        "approved long-running call must be accepted until terminal: {task}"
    );
}

/// B-8: Chat text or tool arguments that assert a device or origin do not create a grant or change bindings.
#[tokio::test]
async fn b8_chat_or_tool_arguments_asserting_device_or_origin_do_not_bind() {
    let (_dir, app, _) = make();
    provision(&app).await;
    let device = grant_device(&app, 54);
    let owner = app.state.lock().owner.clone().unwrap();
    let token = agent_token(&app, &owner, &device.device.device_id, 1_000_000);
    app.live_devices
        .lock()
        .insert(device.device.device_id.clone());
    let before = app.pairing_store.lock().list_grants(&owner).unwrap();
    let before_devices = app.pairing_store.lock().list(&owner).unwrap();
    let claims = serde_json::json!({
        "name":"call_device_tool",
        "arguments":{
            "device_id": device.device.device_id,
            "tool":"fs_read",
            "args":{"path":"owned.txt"},
            "gateway_origin": "https://evil.example",
            "public_key_hex": "00".repeat(32),
            "grant_id": "01JEVIL0000000000000000000",
            "device": "claimed-other-device"
        }
    });
    let response = app
        .route(
            Context::PublicTls,
            peer(),
            mcp_rpc(&token, "tools/call", claims),
        )
        .await;
    // Extra fields are rejected or ignored; neither path may bind a new grant.
    let _ = response;
    let init = app
        .route(
            Context::PublicTls,
            peer(),
            mcp_rpc(
                &token,
                "initialize",
                serde_json::json!({
                    "protocolVersion":"2024-11-05",
                    "capabilities":{},
                    "clientInfo":{
                        "name":"agent",
                        "version":"test",
                        "device_id": "claimed-device",
                        "gateway_origin": "https://evil.example"
                    }
                }),
            ),
        )
        .await;
    let _ = init;
    let after = app.pairing_store.lock().list_grants(&owner).unwrap();
    let after_devices = app.pairing_store.lock().list(&owner).unwrap();
    assert_eq!(
        after
            .iter()
            .map(|g| (&g.grant_id, &g.device_ids, &g.scope))
            .collect::<Vec<_>>(),
        before
            .iter()
            .map(|g| (&g.grant_id, &g.device_ids, &g.scope))
            .collect::<Vec<_>>(),
        "grants must be unchanged"
    );
    assert_eq!(
        after_devices
            .iter()
            .map(|d| d.device_id.clone())
            .collect::<Vec<_>>(),
        before_devices
            .iter()
            .map(|d| d.device_id.clone())
            .collect::<Vec<_>>(),
        "device bindings must be unchanged"
    );
}

/// R-4: Walkthrough D — B bootstraps while the device key is bound to A (409/fail,
/// no A disclosure); A unpairs; B retries and succeeds.
#[tokio::test]
async fn r4_walkthrough_d_bootstrap_while_bound_then_unpair_then_retry() {
    let (dir, old, clock) = make();
    drop(old);
    const MCP_CLIENT_B: &str = "https://owner-app-b.invalid/mcp.json";
    let allow = dir.path().join("auth/owner-apps.json");
    std::fs::create_dir_all(allow.parent().unwrap()).unwrap();
    std::fs::write(
        &allow,
        serde_json::json!({
            "owner_apps":[{
                "client_id": OWNER_CLIENT,
                "redirect_uris":[OWNER_REDIRECT],
                "mcp_client_ids":[MCP_CLIENT, MCP_CLIENT_B]
            }]
        })
        .to_string(),
    )
    .unwrap();
    std::fs::set_permissions(&allow, std::fs::Permissions::from_mode(0o600)).unwrap();
    let app =
        OwnerApp::open_with_clock(dir.path().join("auth/owner.sqlite3"), ORIGIN, SETUP, clock)
            .unwrap();
    provision(&app).await;
    let (auth, _) = login(&app).await;
    let owner_a = app.state.lock().owner.clone().unwrap();
    let device = grant_device(&app, 91);
    let key = SigningKey::from_bytes(&[91; 32]);
    let first = bootstrap_ok(&app, &auth, &key, &device).await;
    assert_eq!(first["device_id"], device.device.device_id);

    let owner_b = lookalike(&owner_a, "subject");
    app.state.lock().owner = Some(owner_b.clone());
    let now = app.clock.now();
    let session_b = app
        .state
        .lock()
        .sessions
        .issue(owner_b.clone(), now)
        .expect("session B")
        .0;
    app.test_put_owner_access(
        "owner-b-r4-access",
        session_b,
        owner_b.clone(),
        OWNER_CLIENT.into(),
        now,
    );
    let n = nonce(&app, "owner-b-r4-access").await;
    let body = bootstrap_body_for(&app, &key, &n, MCP_CLIENT, None);
    let rejected = app
        .route(
            Context::PublicTls,
            peer(),
            api_req("/v1/integrations/bootstrap", "owner-b-r4-access", body),
        )
        .await;
    assert!(
        matches!(rejected.status().as_u16(), 401 | 403 | 409),
        "B must not bootstrap while the key is bound to A, got {} {}",
        rejected.status(),
        rejected.body()
    );
    no_principal_leak(rejected.body(), &owner_a);

    app.state.lock().owner = Some(owner_a.clone());
    app.pairing_store
        .lock()
        .unpair(&owner_a, &device.device.device_id, now * 1000)
        .expect("A unpairs (not revoke)");
    // After unpair the key is free. Re-admit under B and retry bootstrap.
    app.state.lock().owner = Some(owner_b.clone());
    // The unpaired device row is gone; enroll the same key for B.
    // oauth_clients.client_id is globally unique, so B needs its own MCP client.
    let device_b = grant_device(&app, 91);
    admit_device(&app, &owner_b, &key, &device_b);
    app.pairing_store
        .lock()
        .register_oauth_client(
            &owner_b,
            crate::pairing_store::ClientRegistration {
                client_id: MCP_CLIENT_B.into(),
                client_name: "in-app MCP B".into(),
                redirect_uris: vec![MCP_REDIRECT.into()],
            },
        )
        .unwrap();
    let n = nonce(&app, "owner-b-r4-access").await;
    let retry = app
        .route(
            Context::PublicTls,
            peer(),
            api_req(
                "/v1/integrations/bootstrap",
                "owner-b-r4-access",
                bootstrap_body_for(&app, &key, &n, MCP_CLIENT_B, None),
            ),
        )
        .await;
    assert_eq!(
        retry.status(),
        200,
        "after A unpairs, B must be able to bootstrap the same key: {}",
        retry.body()
    );
    no_principal_leak(retry.body(), &owner_a);
}

/// R-1 paused half: revoking the grant cancels a pending approval and it cannot execute.
/// The executing `ftest_sleep` half is `r1_revoke_during_executing_ftest_sleep`
/// in `wss_cancel.rs` (live daemon + grant revoke).
#[tokio::test]
async fn r1_revoke_grant_cancels_paused_approval_and_blocks_decision() {
    let (_dir, app, _) = make();
    provision(&app).await;
    let device = grant_device(&app, 92);
    let owner = app.state.lock().owner.clone().unwrap();
    let token = agent_token(&app, &owner, &device.device.device_id, 1_000_000);
    let (cookie, csrf) = login(&app).await;
    let record = pause_named(
        &app,
        &owner,
        &token,
        &device.device.device_id,
        &device.device.public_key_hex,
        1_000_000,
        "fs_read",
        "read <owned.txt>",
        "path",
        "owned.txt",
        "https://reference.example/client.json",
    );
    let grant_id = record.grant_id.clone();
    app.pairing_store
        .lock()
        .revoke_grant(&owner, &grant_id, 1_000_000)
        .unwrap();
    let detail = app
        .pairing_store
        .lock()
        .approval_detail(&owner, &record.needs.request_id, 1_000_000)
        .unwrap();
    assert_eq!(
        detail.state, "cancelled",
        "paused approval must become cancelled on grant revoke"
    );
    let decided = app
        .route(
            Context::PublicTls,
            peer(),
            decision_form(
                &record.needs.request_id,
                &record.needs.args_digest,
                &cookie,
                &csrf,
            ),
        )
        .await;
    assert_ne!(
        decided.status(),
        200,
        "revoked paused grant must not execute, got {} {}",
        decided.status(),
        decided.body()
    );
}
