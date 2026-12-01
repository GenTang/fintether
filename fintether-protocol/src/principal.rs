//! Canonical ownership identity, independent of display names and credentials.
//!
//! This value does not authenticate claims. Only a configured, verified identity
//! authority may supply it; an agent-supplied value is never proof of ownership.

use serde::{Deserialize, Serialize};

/// Ownership matches only when all three components are exactly equal.
/// Local-owner identity uses a persisted UUID, not an email or password alias.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Principal {
    pub tenant_id: String,
    pub issuer: String,
    pub subject: String,
}
