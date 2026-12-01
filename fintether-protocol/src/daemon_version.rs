//! Build-declared admission metadata, never remote attestation or tool authority.
use semver::{BuildMetadata, Version};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DaemonBuild {
    pub daemon_security_version: String,
    pub daemon_build_id: String,
    pub capabilities: Vec<String>,
}
impl DaemonBuild {
    /// Unreleased local development label. Do not mistake this for published
    /// reproducible build provenance or advertise unimplemented approval/rotation.
    pub fn pairing_development() -> Self {
        Self {
            daemon_security_version: "0.1.0".into(),
            daemon_build_id: "fintether-local-pairing-development".into(),
            capabilities: vec!["pairing_key_proof_v1".into(), "owner_pin_storage_v1".into()],
        }
    }
}
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("upgrade_required: daemon build or capabilities unsupported")]
pub struct UpgradeRequired;
/// Private, validated policy. Invalid configuration cannot admit a device.
pub struct DaemonPolicy {
    minimum: Version,
    supported: BTreeSet<Version>,
    required: BTreeSet<String>,
}
fn version(text: &str) -> Result<Version, UpgradeRequired> {
    if text.len() > 64 {
        return Err(UpgradeRequired);
    }
    let mut version = Version::parse(text).map_err(|_| UpgradeRequired)?;
    // SemVer build metadata does not affect security-version precedence.
    version.build = BuildMetadata::EMPTY;
    Ok(version)
}
fn caps(values: &[String]) -> Result<BTreeSet<String>, UpgradeRequired> {
    if values.len() > 32
        || values.iter().any(|v| {
            v.is_empty()
                || v.len() > 64
                || !v
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        })
    {
        return Err(UpgradeRequired);
    }
    let result: BTreeSet<_> = values.iter().cloned().collect();
    if result.len() != values.len() {
        return Err(UpgradeRequired);
    }
    Ok(result)
}
impl DaemonPolicy {
    pub fn new(
        minimum: &str,
        supported: Vec<String>,
        required: Vec<String>,
    ) -> Result<Self, UpgradeRequired> {
        let minimum = version(minimum)?;
        if supported.is_empty() || supported.len() > 32 {
            return Err(UpgradeRequired);
        }
        let count = supported.len();
        let supported: BTreeSet<_> = supported
            .iter()
            .map(|v| version(v))
            .collect::<Result<_, _>>()?;
        if supported.len() != count || supported.iter().any(|v| v < &minimum) {
            return Err(UpgradeRequired);
        }
        Ok(Self {
            minimum,
            supported,
            required: caps(&required)?,
        })
    }
    pub fn standard() -> Self {
        Self::new("0.1.0", vec!["0.1.0".into()], vec![]).expect("static Standard admission policy")
    }
    pub fn admit(&self, build: &DaemonBuild) -> Result<(), UpgradeRequired> {
        let version = version(&build.daemon_security_version)?;
        if version < self.minimum
            || !self.supported.contains(&version)
            || build.daemon_build_id.is_empty()
            || build.daemon_build_id.len() > 128
            || !build.daemon_build_id.bytes().all(|b| b.is_ascii_graphic())
            || !self.required.is_subset(&caps(&build.capabilities)?)
        {
            return Err(UpgradeRequired);
        }
        Ok(())
    }
}
