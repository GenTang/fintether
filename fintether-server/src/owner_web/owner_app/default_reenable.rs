//! Trusted gateway review of a fresh owner-app/device-proof request.
//! Preparation and navigation NEVER restore authority. No credentials in HTML.
use super::*;
const PREFIX: &str = "/owner/grants/default/reenable/";
fn grants_redirect() -> Response<String> {
    let mut r = redirect();
    r.headers_mut()
        .insert("location", "/owner/grants".parse().unwrap());
    r
}
impl OwnerApp {
    pub(in crate::owner_web) async fn owner_default_reenable_request(
        &self,
        req: Request<String>,
    ) -> Result<Response<String>, StatusCode> {
        if req.method() != "POST" {
            return Err(StatusCode::METHOD_NOT_ALLOWED);
        }
        let actor = self.owner_api_actor(&req)?;
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Input {
            grant_id: String,
            proof: BootstrapInput,
        }
        let r: Input = serde_json::from_str(req.body()).map_err(|_| StatusCode::BAD_REQUEST)?;
        if ulid::Ulid::from_string(&r.grant_id).is_err() || r.proof.device_key_proof.len() > 4096 {
            return Err(StatusCode::BAD_REQUEST);
        }
        let raw = r
            .proof
            .device_key_proof
            .split_once('.')
            .and_then(|(v, _)| URL_SAFE_NO_PAD.decode(v).ok())
            .ok_or(StatusCode::UNAUTHORIZED)?;
        let payload: fintether_protocol::pairing::KeyProofPayload =
            serde_json::from_slice(&raw).map_err(|_| StatusCode::UNAUTHORIZED)?;
        let nonce = payload
            .binding
            .get("nonce")
            .ok_or(StatusCode::UNAUTHORIZED)?;
        let now = self.clock.now();
        let nonce_expires = {
            let mut api = self.owner_api.lock();
            api.prune(now);
            if api.reenable_reviews.len() >= LIMIT {
                return Err(StatusCode::TOO_MANY_REQUESTS);
            }
            api.nonces
                .get(nonce)
                .ok_or(StatusCode::UNAUTHORIZED)?
                .issued
                .saturating_add(NONCE_TTL)
        };
        self.consume_bootstrap_proof(&actor, &r.proof)?;
        // The binding is trusted only AFTER the existing exact signature/actor
        // validation above. Keep the ORIGINAL nonce deadline, never a new TTL.
        let review = ReenableReview {
            actor,
            previous: r.grant_id,
            proof: r.proof,
            binding: payload.binding,
            window: ReenableWindow {
                issued: now,
                expires: nonce_expires.min(
                    payload
                        .iat
                        .saturating_add(fintether_protocol::pairing::KEY_PROOF_SLOP_MS as i64)
                        / 1000,
                ),
            },
        };
        self.default_reenable_view(&review).await?;
        self.owner_audit
            .owner_app(
                "default_reenable_review",
                &review.actor.principal,
                &review.actor.client,
                "prepared",
            )
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let mut api = self.owner_api.lock();
        api.prune(self.clock.now());
        if api.reenable_reviews.len() >= LIMIT {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        if !review.live(self.clock.now()) {
            return Err(StatusCode::GONE);
        }
        let key = ulid::Ulid::new().to_string();
        api.reenable_reviews.insert(key.clone(), review);
        super::super::pairing::json_response(
            &serde_json::json!({"approval_url":format!("{}{}{}",self.origin,PREFIX,key)}),
        )
    }
    fn default_reenable_review(
        &self,
        key: &str,
        id: &str,
        s: &Session,
    ) -> Result<ReenableReview, StatusCode> {
        let now = self.clock.now();
        let mut api = self.owner_api.lock();
        api.prune(now);
        let p = api.reenable_reviews.get(key).ok_or(StatusCode::GONE)?;
        if p.actor.session != id || p.actor.principal != s.principal {
            return Err(StatusCode::UNAUTHORIZED);
        }
        fintether_protocol::pairing::verify_key_proof(
            &p.proof.device_key_proof,
            fintether_protocol::pairing::KeyProofPurpose::Bootstrap,
            &self.origin,
            &p.proof.device_public_key_hex,
            &p.binding,
            now.checked_mul(1000)
                .ok_or(StatusCode::SERVICE_UNAVAILABLE)?,
        )
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
        Ok(p.clone())
    }
    async fn default_reenable_view(
        &self,
        p: &ReenableReview,
    ) -> Result<(String, String, String, String), StatusCode> {
        let actor = p.actor.clone();
        let previous = p.previous.clone();
        let proof = p.proof.clone();
        let expected = actor.principal.clone();
        let devices = self.default_devices.clone();
        let policy = self.daemon_policy.clone();
        let signer = self.signer.clone();
        self.pairing_work(
            Some(super::super::pairing::OwnerGuard {
                id: actor.session,
                csrf: None,
                fresh: true,
            }),
            move |store, owner, _| {
                use crate::pairing_store::PairingError::Denied;
                if owner != expected {
                    return Err(Denied);
                }
                let live = devices.lock();
                let a = live
                    .values()
                    .find(|a| a.owner == owner && a.public_key_hex == proof.device_public_key_hex)
                    .ok_or(Denied)?;
                if a.gateway_signing_key_id != signer.signing_key_id()
                    || policy.lock().admit(&a.build).is_err()
                {
                    return Err(Denied);
                }
                let grants = store.list_grants(&owner)?;
                let g = grants
                    .iter()
                    .find(|g| {
                        g.grant_id == previous
                            && g.grant_kind == "current_device_default"
                            && g.revoked_at.is_some()
                            && g.client_id == proof.mcp_client_id
                            && g.device_ids == [a.device_id.clone()]
                    })
                    .ok_or(Denied)?;
                if grants.iter().any(|v| {
                    v.grant_kind == "current_device_default"
                        && v.revoked_at.is_none()
                        && v.client_id == g.client_id
                        && v.device_ids == g.device_ids
                }) {
                    return Err(Denied);
                }
                let device = store
                    .list(&owner)?
                    .into_iter()
                    .find(|d| d.device_id == a.device_id)
                    .ok_or(Denied)?;
                let scope: Vec<_> = g
                    .scope
                    .iter()
                    .filter(|t| proof.scope.contains(t) && a.tools.contains(t))
                    .cloned()
                    .collect();
                if scope.is_empty() {
                    return Err(Denied);
                }
                Ok((
                    device.display_name,
                    a.device_id.clone(),
                    g.client_id.clone(),
                    scope.join(" "),
                ))
            },
        )
        .await
    }
    pub(in crate::owner_web) fn owner_default_reenable_links(
        &self,
        s: &Session,
        id: &str,
        previous: &str,
    ) -> Vec<String> {
        let mut api = self.owner_api.lock();
        api.prune(self.clock.now());
        api.reenable_reviews
            .iter()
            .filter(|(_, p)| {
                p.actor.session == id && p.actor.principal == s.principal && p.previous == previous
            })
            .map(|(key, _)| format!("{PREFIX}{key}"))
            .collect()
    }
    pub(in crate::owner_web) async fn owner_default_reenable_page(
        &self,
        req: Request<String>,
        id: String,
    ) -> Result<Response<String>, StatusCode> {
        let key = req
            .uri()
            .path()
            .strip_prefix(PREFIX)
            .filter(|v| ulid::Ulid::from_string(v).is_ok())
            .ok_or(StatusCode::NOT_FOUND)?
            .to_owned();
        let s = self.owner_api_session(&id)?;
        let p = self.default_reenable_review(&key, &id, &s)?;
        if req.method() == "GET" {
            let (name, device, client, scope) = self.default_reenable_view(&p).await?;
            let action = format!("{PREFIX}{key}");
            return Ok(html(200,&format!("<h1>Re-enable this machine's default?</h1><p>No permission is restored by opening this page. Confirm only if you initiated this request in your trusted owner app.</p><dl><dt>Device</dt><dd>{} · {}</dd><dt>Unverified MCP client ID</dt><dd>{}</dd><dt>Previous disabled grant</dt><dd>{}</dd><dt>Maximum tools (current policy may further narrow)</dt><dd>{}</dd></dl><p>This restores only this device/client default with a NEW grant ID. Old credentials stay revoked. Roots cannot widen; writes still require owner approval. The gateway remains in the authorization trust boundary.</p><form method=\"post\" action=\"{}\">{}<button name=\"decision\" value=\"cancel\">Keep disabled</button><button name=\"decision\" value=\"reenable_default\">Re-enable this default</button></form>",escape(&name),escape(&device),escape(&client),escape(&p.previous),escape(&scope),escape(&action),hidden("csrf",&s.csrf))));
        }
        if req.method() != "POST" {
            return Err(StatusCode::METHOD_NOT_ALLOWED);
        }
        let f = form(&req, &["csrf", "decision"])?;
        if !session::secret_eq(&s.csrf, &f["csrf"]) {
            return Err(StatusCode::FORBIDDEN);
        }
        if !matches!(f["decision"].as_str(), "cancel" | "reenable_default") {
            return Err(StatusCode::BAD_REQUEST);
        }
        // Atomic single-use claim after the exact owner/CSRF checks. Any later
        // failure burns this attempt; never retry uncertain grant creation.
        let p = self
            .owner_api
            .lock()
            .reenable_reviews
            .remove(&key)
            .ok_or(StatusCode::GONE)?;
        if f["decision"] == "cancel" {
            return Ok(grants_redirect());
        }
        self.default_reenable_view(&p).await?;
        let result = self
            .apply_default(
                p.actor,
                p.proof,
                Some(ReenableContext {
                    previous: p.previous,
                    csrf: f["csrf"].clone(),
                    window: Some(p.window),
                }),
            )
            .await?;
        if !result.status().is_success() {
            return Ok(result);
        }
        Ok(grants_redirect())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn review_pruning_never_extends_original_nonce_deadline_or_survives_clock_rollback() {
        let proof:BootstrapInput=serde_json::from_value(serde_json::json!({"device_public_key_hex":"unit","device_key_proof":"unit","platform":"server","display_name":"unit","mcp_client_id":"https://unit.invalid/mcp","scope":["fs_read"],"grant_mode":"current_device_default"})).unwrap();
        let p = ReenableReview {
            actor: Actor {
                session: "unit".into(),
                principal: Principal {
                    tenant_id: "unit".into(),
                    issuer: "unit".into(),
                    subject: "unit".into(),
                },
                client: "https://unit.invalid/app".into(),
            },
            previous: "unit".into(),
            proof,
            binding: BTreeMap::new(),
            window: ReenableWindow {
                issued: 100,
                expires: 110,
            },
        };
        assert!(p.live(109));
        assert!(!p.live(110));
        assert!(!p.live(99));
        let mut api = OwnerApi::default();
        api.reenable_reviews.insert("unit".into(), p.clone());
        api.prune(109);
        assert_eq!(api.reenable_reviews["unit"].window.expires, 110);
        api.prune(110);
        assert!(api.reenable_reviews.is_empty());
        api.reenable_reviews.insert("unit".into(), p);
        api.prune(99);
        assert!(api.reenable_reviews.is_empty());
    }
}
