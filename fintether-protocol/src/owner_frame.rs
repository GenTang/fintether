//! Owner-mode signed context around the shared envelope. Not an agent grant.
use crate::{daemon_version::DaemonBuild, Envelope, Principal};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Device,
    Gateway,
}
#[derive(Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OwnerFrame {
    pub role: Role,
    pub gateway_origin: String,
    pub owner: Principal,
    pub tenant_id: String,
    pub signing_key_id: Option<String>,
    pub daemon: DaemonBuild,
    pub envelope: Envelope,
    pub signature: String,
}
#[derive(Debug, thiserror::Error)]
#[error("invalid owner-mode signed frame")]
pub struct FrameError;
impl OwnerFrame {
    pub fn signing_bytes(&self) -> Result<Vec<u8>, FrameError> {
        let mut value = serde_json::to_value(self).map_err(|_| FrameError)?;
        value.as_object_mut().ok_or(FrameError)?.remove("signature");
        let mut result = b"fintether-owner-frame-v1\0".to_vec();
        result.extend(serde_jcs::to_vec(&value).map_err(|_| FrameError)?);
        if result.len() > 16384 {
            return Err(FrameError);
        }
        Ok(result)
    }
    pub fn sign(&mut self, key: &SigningKey) -> Result<(), FrameError> {
        self.signature = hex::encode(key.sign(&self.signing_bytes()?).to_bytes());
        Ok(())
    }
    #[allow(clippy::too_many_arguments)]
    pub fn verify(
        &self,
        key: &VerifyingKey,
        role: Role,
        origin: &str,
        owner: &Principal,
        device: &str,
        seq: u64,
        now: i64,
    ) -> Result<(), FrameError> {
        let key_id_ok = match (&self.role, &self.signing_key_id) {
            (Role::Device, None) => true,
            (Role::Gateway, Some(id)) => {
                !id.is_empty() && id.len() <= 128 && id.bytes().all(|b| b.is_ascii_graphic())
            }
            _ => false,
        };
        if self.role != role
            || !key_id_ok
            || self.gateway_origin != origin
            || &self.owner != owner
            || self.tenant_id != owner.tenant_id
            || self.envelope.v != 1
            || self.envelope.device_id != device
            || self.envelope.seq != seq
            || self.envelope.sig.is_some()
            || self.envelope.ts_unix_ms.abs_diff(now) > 60000
            || key.is_weak()
        {
            return Err(FrameError);
        }
        let raw = hex::decode(&self.signature).map_err(|_| FrameError)?;
        let sig = Signature::from_slice(&raw).map_err(|_| FrameError)?;
        key.verify_strict(&self.signing_bytes()?, &sig)
            .map_err(|_| FrameError)
    }
}

/// Owner-mode only, carried inside the existing signed Error envelope. A bare
/// WebSocket close code is NEVER authority to change local pairing state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SessionEnd {
    #[error("device_unpaired")]
    Unpaired,
    #[error("device_revoked")]
    Revoked,
    #[error("upgrade_required")]
    UpgradeRequired,
}
impl SessionEnd {
    pub fn code(self) -> &'static str {
        match self {
            Self::Unpaired => "device_unpaired",
            Self::Revoked => "device_revoked",
            Self::UpgradeRequired => "upgrade_required",
        }
    }
    pub fn close_code(self) -> u16 {
        match self {
            Self::Unpaired => crate::session_policy::WS_CLOSE_DEVICE_UNPAIRED,
            Self::Revoked => crate::session_policy::WS_CLOSE_DEVICE_REVOKED,
            Self::UpgradeRequired => crate::session_policy::WS_CLOSE_DAEMON_VERSION_UNSUPPORTED,
        }
    }
    pub fn payload(self) -> crate::envelope::EnvelopePayload {
        crate::envelope::EnvelopePayload::Error {
            code: self.code().into(),
            message: "Owner-mode session ended.".into(),
        }
    }
    pub fn decode(payload: &crate::envelope::EnvelopePayload) -> Option<Self> {
        let crate::envelope::EnvelopePayload::Error { code, .. } = payload else {
            return None;
        };
        match code.as_str() {
            "device_unpaired" => Some(Self::Unpaired),
            "device_revoked" => Some(Self::Revoked),
            "upgrade_required" => Some(Self::UpgradeRequired),
            _ => None,
        }
    }
}
