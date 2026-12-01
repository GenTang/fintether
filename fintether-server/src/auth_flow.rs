use std::sync::Arc;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ed25519_dalek::VerifyingKey;
use fintether_protocol::auth::{
    hello_proof_signable_bytes, DeviceAuthChallenge, DeviceAuthProof, AUTH_CHALLENGE_TTL_MS,
};
use fintether_protocol::envelope::{
    now_ms, Envelope, EnvelopePayload, SignablePayload, PROTOCOL_VERSION,
};
use fintether_protocol::hello::DeviceHello;
use fintether_protocol::keys::{device_id_from_public, verify_signature};
use fintether_protocol::{ErrorCode, WS_CLOSE_DEVICE_REVOKED, WS_CLOSE_DUPLICATE_SESSION};
use tokio::sync::mpsc;
use tracing::warn;
use uuid::Uuid;

use super::Gateway;
use crate::security::DuplicateSessionPolicy;
use crate::state::{DeviceSession, PendingAuth, SharedState};

#[derive(Debug)]
pub struct KeyCopiedError {
    pub code: u16,
}

impl std::fmt::Display for KeyCopiedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "key_copied:{}", self.code)
    }
}

impl std::error::Error for KeyCopiedError {}

#[derive(Debug)]
pub struct DuplicateSessionError {
    pub code: u16,
}

impl std::fmt::Display for DuplicateSessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "duplicate_session:{}", self.code)
    }
}

impl std::error::Error for DuplicateSessionError {}

#[derive(Debug)]
pub struct DeviceRevokedError {
    pub code: u16,
}

impl std::fmt::Display for DeviceRevokedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "device permanently revoked; re-enrollment denied")
    }
}

impl std::error::Error for DeviceRevokedError {}

pub fn auth_rejection_close(msg: &str) -> (u16, String) {
    if msg.contains("re-enrollment denied") || msg.contains("device permanently revoked") {
        (
            WS_CLOSE_DEVICE_REVOKED,
            "device permanently revoked; re-enrollment denied".into(),
        )
    } else if msg.contains("duplicate_session") {
        (WS_CLOSE_DUPLICATE_SESSION, "duplicate_session".into())
    } else {
        (1008, "auth_rejected".into())
    }
}

use crate::traits::Authority;
use ed25519_dalek::Signer;

impl Gateway {
    async fn audit_auth_failure(&self, device_id: Option<&str>, reason: &str) {
        let _ = self
            .audit
            .record_event(
                "auth_failure",
                serde_json::json!({
                    "device_id": device_id,
                    "reason": reason,
                }),
            )
            .await;
    }

    /// Pre-auth: validate token and key material only; no session/presence/revoke side effects.
    pub(crate) async fn begin_device_auth(
        &self,
        hello: &DeviceHello,
        out_tx: mpsc::Sender<String>,
    ) -> anyhow::Result<DeviceAuthChallenge> {
        let now = now_ms();
        self.state
            .pending_auth
            .lock()
            .retain(|_, p| now <= p.challenge.expires_unix_ms);
        let token = match self
            .authority
            .lookup_device_token_for_hello(&hello.token)
            .await
        {
            Ok(t) => t,
            Err(_) => {
                self.audit_auth_failure(Some(&hello.device_id), "invalid_token")
                    .await;
                anyhow::bail!(ErrorCode::Unauthorized.as_str());
            }
        };
        if token.device_id != hello.device_id {
            self.audit_auth_failure(Some(&hello.device_id), "token_device_mismatch")
                .await;
            anyhow::bail!(ErrorCode::Unauthorized.as_str());
        }

        let pk_bytes = hex::decode(&hello.public_key)?;
        let arr: [u8; 32] = pk_bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("bad public key"))?;
        let presented = VerifyingKey::from_bytes(&arr)?;
        let enrolled = self.authority.device_public_key(&hello.device_id).await?;
        if enrolled != presented {
            self.audit_auth_failure(Some(&hello.device_id), "public_key_mismatch")
                .await;
            anyhow::bail!(ErrorCode::Unauthorized.as_str());
        }
        if device_id_from_public(&presented) != hello.device_id {
            self.audit_auth_failure(Some(&hello.device_id), "device_id_mismatch")
                .await;
            anyhow::bail!(ErrorCode::Unauthorized.as_str());
        }

        let nonce = Uuid::new_v4().to_string();
        let issued = now_ms();
        let challenge = DeviceAuthChallenge {
            v: PROTOCOL_VERSION,
            device_id: hello.device_id.clone(),
            nonce: nonce.clone(),
            connection_count: hello.connection_count,
            issued_unix_ms: issued,
            expires_unix_ms: issued + AUTH_CHALLENGE_TTL_MS,
        };

        self.state.pending_auth.lock().insert(
            nonce.clone(),
            PendingAuth {
                challenge: challenge.clone(),
                user_id: token.user_id,
                outbound: out_tx,
                connection_count: hello.connection_count,
                policy_version: hello.policy_version.clone(),
            },
        );

        Ok(challenge)
    }

    /// Post-signature: enforce monotonic session policy; never auto-revoke on hello alone.
    pub(crate) async fn complete_device_auth(
        &self,
        proof: &DeviceAuthProof,
        connection_id: Uuid,
    ) -> anyhow::Result<DeviceSession> {
        let spent = self.state.spent_nonces.lock().contains_key(&proof.nonce);
        if spent {
            anyhow::bail!(ErrorCode::AuthNonceReplay.as_str());
        }

        let pending = self
            .state
            .pending_auth
            .lock()
            .remove(&proof.nonce)
            .ok_or_else(|| anyhow::anyhow!(ErrorCode::AuthNonceExpired.as_str()))?;

        if pending.challenge.device_id != proof.device_id
            || pending.challenge.connection_count != proof.connection_count
        {
            anyhow::bail!(ErrorCode::InvalidAuthProof.as_str());
        }

        if now_ms() > pending.challenge.expires_unix_ms {
            anyhow::bail!(ErrorCode::AuthNonceExpired.as_str());
        }

        if !fintether_protocol::envelope::validate_timestamp(proof.ts_unix_ms, now_ms()) {
            anyhow::bail!(ErrorCode::AuthNonceExpired.as_str());
        }

        let pk = self.authority.device_public_key(&proof.device_id).await?;
        let bytes = hello_proof_signable_bytes(
            &proof.nonce,
            &proof.device_id,
            proof.connection_count,
            proof.ts_unix_ms,
        );
        let sig = B64.decode(&proof.signature).unwrap_or_default();
        if !verify_signature(&pk, &bytes, &sig) {
            self.audit_auth_failure(Some(&proof.device_id), "invalid_auth_proof")
                .await;
            anyhow::bail!(ErrorCode::InvalidAuthProof.as_str());
        }

        if self.authority.device_is_revoked(&proof.device_id).await? {
            self.audit_auth_failure(Some(&proof.device_id), "device_revoked")
                .await;
            return Err(DeviceRevokedError {
                code: WS_CLOSE_DEVICE_REVOKED,
            }
            .into());
        }

        if let Some(pv) = &pending.policy_version {
            self.state
                .device_policy_version
                .lock()
                .insert(proof.device_id.clone(), pv.clone());
        }

        let policy = DuplicateSessionPolicy::from_env();
        let has_live = self.state.sessions.lock().contains_key(&proof.device_id);

        if matches!(policy, DuplicateSessionPolicy::RejectNewer) && has_live {
            let user_id = pending.user_id.clone();
            warn!(
                device_id = %proof.device_id,
                owner = %user_id,
                "duplicate_session rejected (reject-newer policy)"
            );
            let _ = self
                .notifier
                .duplicate_session_alert(&proof.device_id, &user_id)
                .await;
            let _ = self
                .audit
                .record_event(
                    "duplicate_session",
                    serde_json::json!({
                        "device_id": proof.device_id,
                        "user_id": user_id,
                        "connection_count": proof.connection_count,
                        "policy": "reject-newer",
                    }),
                )
                .await;
            return Err(DuplicateSessionError {
                code: WS_CLOSE_DUPLICATE_SESSION,
            }
            .into());
        }

        let seen = self
            .authority
            .device_connection_count(&proof.device_id)
            .await?;
        if proof.connection_count < seen && has_live {
            self.audit_auth_failure(Some(&proof.device_id), "stale_connection_count")
                .await;
            return Err(DuplicateSessionError {
                code: WS_CLOSE_DUPLICATE_SESSION,
            }
            .into());
        }

        self.state
            .spent_nonces
            .lock()
            .insert(proof.nonce.clone(), now_ms());

        self.authority
            .set_device_connection_count(&proof.device_id, proof.connection_count)
            .await?;
        let _ = self.authority.extend_device_token(&proof.device_id).await;

        {
            let mut counts = self.state.connection_counts.lock();
            let e = counts.entry(proof.device_id.clone()).or_insert(0);
            *e = (*e).max(proof.connection_count);
        }

        let policy_version = self
            .state
            .device_policy_version
            .lock()
            .get(&proof.device_id)
            .cloned();
        let _ = self
            .audit
            .record_event(
                "connect",
                serde_json::json!({
                    "device_id": proof.device_id,
                    "user_id": pending.user_id,
                    "connection_count": proof.connection_count,
                    "policy_version": policy_version,
                    "connection_id": connection_id.to_string(),
                }),
            )
            .await;

        Ok(DeviceSession {
            device_id: proof.device_id.clone(),
            user_id: pending.user_id,
            connection_id,
            connection_count: proof.connection_count,
            outbound: pending.outbound,
            last_seq: 0,
            session_close: None,
        })
    }

    pub(crate) async fn send_challenge(
        &self,
        tx: &mpsc::Sender<String>,
        device_id: &str,
        challenge: DeviceAuthChallenge,
    ) -> anyhow::Result<()> {
        Self::sign_and_send(
            self.state.clone(),
            self.authority.clone(),
            tx,
            device_id,
            EnvelopePayload::AuthChallenge(challenge),
        )
        .await
    }

    pub(crate) async fn sign_and_send(
        _state: SharedState,
        authority: Arc<dyn Authority>,
        tx: &mpsc::Sender<String>,
        device_id: &str,
        payload: EnvelopePayload,
    ) -> anyhow::Result<()> {
        let call_id = Uuid::new_v4().to_string();

        let mut env = Envelope {
            v: PROTOCOL_VERSION,
            device_id: device_id.to_string(),
            seq: 0,
            ts_unix_ms: now_ms(),
            call_id,
            sig: None,
            payload,
        };
        let bytes = env.signable_bytes()?;
        let sig = authority.gateway_signing_key().sign(&bytes);
        env.sig = Some(B64.encode(sig.to_bytes()));
        let text = serde_json::to_string(&env)?;
        tx.send(text).await.map_err(|e| anyhow::anyhow!(e))?;
        Ok(())
    }
}
