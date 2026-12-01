use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

/// Only this reviewed, compiled-in catalog authorizes a managed download.
/// An adjacent download checksum or caller-supplied URL is not a trust root.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Package {
    pub language: String,
    pub version: String,
    pub os: String,
    pub arch: String,
    pub url: String,
    pub sha256: String,
    pub archive: String,
    pub root: String,
    pub executable: String,
}

impl Package {
    pub fn id(&self) -> String {
        format!(
            "{}-{}-{}-{}-{}",
            self.language,
            self.version,
            self.os,
            self.arch,
            &self.sha256[..12]
        )
    }
}

pub fn catalog() -> Vec<Package> {
    serde_json::from_str(include_str!("catalog.json")).expect("compiled runtime catalog")
}

pub fn package(language: &str, os: &str, arch: &str) -> Result<Package> {
    match catalog().into_iter().find(|p| p.language == language && p.os == os && p.arch == arch) {
        Some(p) => Ok(p),
        None => bail!("unsupported runtime/platform: {language} {os}/{arch}; no shell or system-runtime fallback"),
    }
}

pub fn host_package(language: &str) -> Result<Package> {
    // Linux catalog entries require glibc. Never select these on a musl host.
    if cfg!(all(target_os = "linux", not(target_env = "gnu"))) {
        bail!("managed runtimes currently require glibc on Linux");
    }
    package(language, std::env::consts::OS, std::env::consts::ARCH)
}
