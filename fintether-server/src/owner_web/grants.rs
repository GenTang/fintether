//! Protected owner grant management. No agent or bearer authority is accepted.
use super::pairing::{json_response, OwnerGuard};
use super::*;
use crate::pairing_store::CreateGrant;
use serde::Deserialize;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Revoke {
    grant_id: String,
}
impl OwnerApp {
    pub(super) async fn grant_route(
        &self,
        req: Request<String>,
        id: String,
    ) -> Result<Response<String>, StatusCode> {
        let guard = |csrf, fresh| {
            Some(OwnerGuard {
                id: id.clone(),
                csrf,
                fresh,
            })
        };
        match (req.method().as_str(), req.uri().path()) {
            ("GET", "/v1/grants") => {
                let grants = self
                    .pairing_work(guard(None, false), |store, owner, _| {
                        store.list_grants(&owner)
                    })
                    .await?;
                json_response(&grants)
            }
            ("GET", "/owner/grants") => {
                let (devices, grants) = self
                    .pairing_work(guard(None, false), |store, owner, _| {
                        Ok((store.list(&owner)?, store.list_grants(&owner)?))
                    })
                    .await?;
                let session = self
                    .state
                    .lock()
                    .sessions
                    .get(&id, self.clock.now())
                    .ok_or(StatusCode::UNAUTHORIZED)?;
                let mut body=format!("<h1>Agent grants</h1><p>Client identifiers below are not identity guarantees. Grants require separate MCP authorization and current device/policy checks; a grant is not a credential. Device policy and the execution backend determine effective execution access. Managed provisioning uses environment:read and environment:prepare; environment:prepare includes dependency verification that can execute third-party code. Dynamic code requires workspace:read/write/execute permissions and separate local owner consent for the exact workspace, environments and expiry. Consent permits changing task code under the daemon OS account permissions.</p><p>One paired device per grant; no wildcard scope. Disabling a default persists across restart and automatic bootstrap cannot re-enable it. Explicit re-enable requires fresh owner confirmation and device proof.</p><form method=\"post\" action=\"/v1/grants\">{}<label>Unverified client ID (HTTPS metadata URL) <input name=\"client_id\" type=\"url\" maxlength=\"2048\" required></label><label>Device <select name=\"device_id\" required>",hidden("csrf",&session.csrf));
                for device in devices {
                    body.push_str(&format!(
                        "<option value=\"{}\">{} · {}</option>",
                        escape(&device.device_id),
                        escape(&device.display_name),
                        escape(&device.device_id)
                    ));
                }
                body.push_str("</select></label><label>Explicit tool names (space separated) <input name=\"scope\" maxlength=\"2048\" required></label><button type=\"submit\">Confirm this client and device grant</button></form><ul>");
                for grant in grants {
                    let host = url::Url::parse(&grant.client_id)
                        .ok()
                        .and_then(|u| u.host_str().map(str::to_owned))
                        .unwrap_or_default();
                    body.push_str(&format!(
                        "<li><strong>Unverified: {}</strong> · {} · {} · {} · {} · {}",
                        escape(&host),
                        escape(&grant.client_id),
                        escape(&grant.device_ids.join(", ")),
                        escape(&grant.scope.join(", ")),
                        escape(grant.grant_kind),
                        if grant.revoked_at.is_some() {
                            "revoked"
                        } else {
                            "active intent (not a credential)"
                        }
                    ));
                    if grant.revoked_at.is_none() {
                        body.push_str(&format!("<form method=\"post\" action=\"/v1/grants/revoke\">{}{}<button type=\"submit\">Revoke this grant</button></form>",hidden("csrf",&session.csrf),hidden("grant_id",&grant.grant_id)));
                    }
                    if grant.revoked_at.is_some() && grant.grant_kind == "current_device_default" {
                        body.push_str("<p>This machine's default is disabled. Request a fresh device proof in your trusted owner app to review an explicit re-enable. Opening a link never restores permission.</p>");
                        for path in
                            self.owner_default_reenable_links(&session, &id, &grant.grant_id)
                        {
                            body.push_str(&format!(
                                "<a href=\"{}\">Review re-enable for this machine</a>",
                                escape(&path)
                            ));
                        }
                    }
                    body.push_str("</li>");
                }
                body.push_str(
                    "</ul><a href=\"/owner\">Account</a> · <a href=\"/owner/devices\">Devices</a>",
                );
                Ok(html(200, &body))
            }
            ("POST", "/v1/grants") => {
                let (body, csrf) = if one_header(&req, "content-type") == Some("application/json") {
                    (
                        serde_json::from_str::<CreateGrant>(req.body())
                            .map_err(|_| StatusCode::BAD_REQUEST)?,
                        one_header(&req, "x-csrf-token")
                            .ok_or(StatusCode::FORBIDDEN)?
                            .to_string(),
                    )
                } else {
                    let f = form(&req, &["csrf", "client_id", "device_id", "scope"])?;
                    (
                        CreateGrant {
                            client_id: f["client_id"].clone(),
                            device_ids: vec![f["device_id"].clone()],
                            scope: f["scope"].split_whitespace().map(str::to_owned).collect(),
                        },
                        f["csrf"].clone(),
                    )
                };
                let grant = self
                    .pairing_work(guard(Some(csrf), true), move |store, owner, now| {
                        store.create_grant(&owner, body, now)
                    })
                    .await?;
                let mut response = json_response(&grant)?;
                *response.status_mut() = StatusCode::CREATED;
                Ok(response)
            }
            ("POST", "/v1/grants/revoke") => {
                let (grant_id, csrf) =
                    if one_header(&req, "content-type") == Some("application/json") {
                        (
                            serde_json::from_str::<Revoke>(req.body())
                                .map_err(|_| StatusCode::BAD_REQUEST)?
                                .grant_id,
                            one_header(&req, "x-csrf-token")
                                .ok_or(StatusCode::FORBIDDEN)?
                                .to_string(),
                        )
                    } else {
                        let f = form(&req, &["csrf", "grant_id"])?;
                        (f["grant_id"].clone(), f["csrf"].clone())
                    };
                let audit = self.owner_audit.clone();
                let grant = self
                    .pairing_work(guard(Some(csrf), true), move |store, owner, now| {
                        let grant = store.revoke_grant(&owner, &grant_id, now)?;
                        audit
                            .grant_revoke(&grant)
                            .map_err(|_| crate::pairing_store::PairingError::Storage)?;
                        Ok(grant)
                    })
                    .await?;
                json_response(&grant)
            }
            _ => Err(StatusCode::NOT_FOUND),
        }
    }
}
