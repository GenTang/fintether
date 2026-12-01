//! Additive owner-mode environment operations, independent of rooted file reads.
use crate::Principal;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const CAPABILITY: &str = "environment_preparation_v1";
pub const READ_SCOPE: &str = "environment:read";
pub const PREPARE_SCOPE: &str = "environment:prepare";
pub const LEASE_MS: i64 = 15_000;
/// Gateway and device clocks are not the same clock. A renewal this far
/// beyond LEASE_MS is still accepted; anything longer is refused.
pub const LEASE_SKEW_MS: i64 = 2_000;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub owner: Principal,
    pub device_id: String,
    pub client_id: String,
    pub grant_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum Operation {
    Workspace {
        request: crate::workspace::Operation,
    },
    Discover {},
    CreateWorkspace {
        idempotency_key: String,
    },
    Plan {
        workspace_id: String,
        recipe_id: String,
    },
    Prepare {
        plan_id: String,
        plan_digest: String,
        idempotency_key: String,
    },
    Get {
        preparation_id: String,
    },
    Cancel {
        preparation_id: String,
    },
}
impl Operation {
    pub fn scope(&self) -> &'static str {
        match self {
            Self::Workspace { request } => request.scope(),
            Self::Discover {} | Self::Get { .. } => READ_SCOPE,
            _ => PREPARE_SCOPE,
        }
    }
    pub fn valid(&self) -> bool {
        match self {
            Self::Workspace { request } => request.valid(),
            Self::Discover {} => true,
            Self::CreateWorkspace { idempotency_key } => {
                uuid::Uuid::parse_str(idempotency_key).is_ok()
            }
            Self::Plan {
                workspace_id,
                recipe_id,
            } => {
                identifier(workspace_id)
                    && !recipe_id.is_empty()
                    && recipe_id.len() <= 64
                    && recipe_id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
            }
            Self::Prepare {
                plan_id,
                plan_digest,
                idempotency_key,
            } => {
                identifier(plan_id)
                    && identifier(plan_digest)
                    && uuid::Uuid::parse_str(idempotency_key).is_ok()
            }
            Self::Get { preparation_id } | Self::Cancel { preparation_id } => {
                identifier(preparation_id)
            }
        }
    }
}
pub fn identifier(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|v| v.is_ascii_hexdigit() && !v.is_ascii_uppercase())
}
pub fn digest(value: &impl Serialize) -> String {
    hex::encode(Sha256::digest(
        [
            b"fintether-environment-v1\0".as_slice(),
            &serde_jcs::to_vec(value).expect("serializable environment data"),
        ]
        .concat(),
    ))
}

#[derive(Clone, Debug, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Call {
    pub request_id: String,
    pub binding: Binding,
    pub operation: Operation,
    pub expires_at: i64,
}
impl Call {
    /// Gateway deadlines use its own clock. The device permits the same bounded
    /// clock difference as authority leases; a fast peer must not randomly fail
    /// the upper request-lifetime bound during a short local round trip.
    pub fn valid_for_device(&self, now: i64) -> bool {
        self.valid(now.saturating_sub(LEASE_SKEW_MS))
            || self.valid(now.saturating_add(LEASE_SKEW_MS))
    }
    pub fn valid(&self, now: i64) -> bool {
        uuid::Uuid::parse_str(&self.request_id).is_ok()
            && self.operation.valid()
            && self.expires_at > now
            && self.expires_at <= now.saturating_add(10_000)
            && !self.binding.client_id.is_empty()
            && self.binding.client_id.len() <= 2048
            && !self.binding.grant_id.is_empty()
            && self.binding.grant_id.len() <= 128
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    pub request_id: String,
    pub request_digest: String,
    pub value: Option<serde_json::Value>,
    pub error_code: Option<String>,
}
impl Reply {
    pub fn matches(&self, call: &Call) -> bool {
        self.request_id == call.request_id
            && self.request_digest == digest(call)
            && (self.value.is_some() != self.error_code.is_some())
            && serde_json::to_vec(self).is_ok_and(|v| v.len() <= 10_000)
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Lease {
    pub binding: Binding,
    pub preparation_id: String,
    pub plan_digest: String,
    /// Zero revokes. A positive expiry may run LEASE_SKEW_MS past LEASE_MS so a
    /// slightly fast gateway clock can renew without extending authority further.
    pub valid_until: i64,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn device_clock_allowance_is_bounded_and_does_not_change_gateway_deadlines() {
        let now = 100_000;
        let mut call = Call {
            request_id: uuid::Uuid::new_v4().to_string(),
            binding: Binding {
                owner: crate::Principal {
                    tenant_id: "tenant".into(),
                    issuer: "issuer".into(),
                    subject: "owner".into(),
                },
                device_id: "device".into(),
                client_id: "client".into(),
                grant_id: "grant".into(),
            },
            operation: Operation::Discover {},
            expires_at: now + 10_500,
        };
        assert!(!call.valid(now));
        assert!(call.valid_for_device(now));
        call.expires_at = now + 12_001;
        assert!(!call.valid_for_device(now));
        call.expires_at = now - 1_000;
        assert!(call.valid_for_device(now));
        assert!(!call.valid(now));
        call.expires_at = now - 2_000;
        assert!(!call.valid_for_device(now));
    }
    #[test]
    fn operation_schema_rejects_unknown_fields_paths_and_scope_substitution() {
        assert!(serde_json::from_value::<Operation>(
            serde_json::json!({"operation":"discover","command":"sh"})
        )
        .is_err());
        assert!(!Operation::Get {
            preparation_id: "../jobs/other".into()
        }
        .valid());
        assert_eq!(Operation::Discover {}.scope(), READ_SCOPE);
        assert_eq!(
            Operation::Cancel {
                preparation_id: "a".repeat(64)
            }
            .scope(),
            PREPARE_SCOPE
        );
    }
}
