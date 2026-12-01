//! Public current-file-signer discovery, not a rotation or trust-reset authority.
use super::pairing::json_response;
use super::*;

impl OwnerApp {
    pub(super) async fn prepare_gateway_successor(
        &self,
        req: Request<String>,
        id: String,
    ) -> Result<Response<String>, StatusCode> {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Confirmation {
            confirm: String,
        }
        if req.method() != "POST" {
            return Err(StatusCode::METHOD_NOT_ALLOWED);
        }
        let (confirm, csrf) = if one_header(&req, "content-type") == Some("application/json") {
            (
                serde_json::from_str::<Confirmation>(req.body())
                    .map_err(|_| StatusCode::BAD_REQUEST)?
                    .confirm,
                one_header(&req, "x-csrf-token")
                    .ok_or(StatusCode::FORBIDDEN)?
                    .to_owned(),
            )
        } else {
            let f = form(&req, &["csrf", "confirm"])?;
            (f["confirm"].clone(), f["csrf"].clone())
        };
        if confirm != "prepare" {
            return Err(StatusCode::BAD_REQUEST);
        }
        let signer = self.signer.clone();
        let audit = self.owner_audit.clone();
        let keys = self
            .pairing_work(
                Some(super::pairing::OwnerGuard {
                    id,
                    csrf: Some(csrf),
                    fresh: true,
                }),
                move |_, owner, _| {
                    audit
                        .owner_app(
                            "gateway_successor_prepare_attempt",
                            &owner,
                            "gateway-signing",
                            "authorized",
                        )
                        .map_err(|_| crate::pairing_store::PairingError::Denied)?;
                    let keys = signer
                        .prepare_successor(&owner)
                        .map_err(|_| crate::pairing_store::PairingError::Storage)?;
                    audit
                        .owner_app(
                            "gateway_successor_prepared",
                            &owner,
                            "gateway-signing",
                            "current_key_unchanged",
                        )
                        .map_err(|_| crate::pairing_store::PairingError::Denied)?;
                    Ok(keys)
                },
            )
            .await?;
        json_response(&serde_json::json!({"keys":keys,"state":"prepared","activated":false}))
    }
    pub(super) async fn activate_gateway_successor(
        &self,
        req: Request<String>,
        id: String,
    ) -> Result<Response<String>, StatusCode> {
        if req.method() != "POST" {
            return Err(StatusCode::METHOD_NOT_ALLOWED);
        }
        let f = form(&req, &["csrf", "confirm", "successor_id"])?;
        if f["confirm"] != "activate" {
            return Err(StatusCode::BAD_REQUEST);
        }
        let successor = f["successor_id"].clone();
        let signer = self.signer.clone();
        let audit = self.owner_audit.clone();
        let at = self.clock.now_ms();
        let keys = self
            .pairing_work(
                Some(super::pairing::OwnerGuard {
                    id,
                    csrf: Some(f["csrf"].clone()),
                    fresh: true,
                }),
                move |_, owner, _| {
                    audit
                        .owner_app(
                            "gateway_successor_activate_attempt",
                            &owner,
                            "gateway-signing",
                            "authorized",
                        )
                        .map_err(|_| crate::pairing_store::PairingError::Denied)?;
                    let keys = signer
                        .activate_successor(&owner, &successor, at)
                        .map_err(|_| crate::pairing_store::PairingError::Denied)?;
                    audit
                        .owner_app(
                            "gateway_successor_activated",
                            &owner,
                            "gateway-signing",
                            "restart_required",
                        )
                        .map_err(|_| crate::pairing_store::PairingError::Denied)?;
                    Ok(keys)
                },
            )
            .await?;
        json_response(&serde_json::json!({"keys":keys,"state":"restart_required","activated":true}))
    }
    pub(super) fn current_gateway_key_roster(&self) -> Result<Response<String>, StatusCode> {
        let owner = self
            .state
            .lock()
            .owner
            .as_ref()
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?
            .clone();
        let keys = self
            .signer
            .successor_public_roster(&owner)
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let body = serde_json::json!({"keys": keys});
        Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/json")
            .header("cache-control", "no-store")
            .body(body.to_string())
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
    }
}
