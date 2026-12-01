// Shared by several test binaries; each one uses only part of it.
#![allow(dead_code)]

use std::path::Path;

use rcgen::generate_simple_self_signed;
use rcgen::{CertificateParams, DnType, IsCa, KeyPair};

pub struct TestTlsPki {
    pub ca_cert_pem: String,
    pub server_cert_pem: String,
    pub server_key_pem: String,
    pub wrong_ca_pem: String,
    pub spki_pin_sha256_hex: String,
    server_key: KeyPair,
    ca_cert: rcgen::Certificate,
    ca_key: KeyPair,
}

pub fn mint_localhost_pki() -> anyhow::Result<TestTlsPki> {
    let ca_key = KeyPair::generate()?;
    let mut ca_params = CertificateParams::default();
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "fintether-test-ca");
    ca_params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key)?;
    let ca_cert_pem = ca_cert.pem();

    let server_key = KeyPair::generate()?;
    let (server_cert_pem, spki_pin_sha256_hex) = issue_server_cert(&server_key, &ca_cert, &ca_key)?;
    let server_key_pem = server_key.serialize_pem();

    let wrong = generate_simple_self_signed(vec!["wrong-ca".into()])?;
    let wrong_ca_pem = wrong.cert.pem();

    Ok(TestTlsPki {
        ca_cert_pem,
        server_cert_pem,
        server_key_pem,
        wrong_ca_pem,
        spki_pin_sha256_hex,
        server_key,
        ca_cert,
        ca_key,
    })
}

impl TestTlsPki {
    /// Re-issue server cert with the same key; SPKI pin unchanged.
    pub fn rotate_server_cert_pem(&self) -> anyhow::Result<(String, String)> {
        issue_server_cert(&self.server_key, &self.ca_cert, &self.ca_key)
    }
}

fn issue_server_cert(
    server_key: &KeyPair,
    ca_cert: &rcgen::Certificate,
    ca_key: &KeyPair,
) -> anyhow::Result<(String, String)> {
    let mut server_params = CertificateParams::new(vec!["127.0.0.1".into(), "localhost".into()])?;
    server_params
        .distinguished_name
        .push(DnType::CommonName, "fintether-gateway");
    let server_cert = server_params.signed_by(server_key, ca_cert, ca_key)?;
    let pem = server_cert.pem();
    let spki = fintether_agent::spki::spki_sha256_hex(server_cert.der())?;
    Ok((pem, spki))
}

pub fn write_pem(dir: &Path, name: &str, pem: &str) -> anyhow::Result<std::path::PathBuf> {
    let p = dir.join(name);
    std::fs::write(&p, pem)?;
    Ok(p)
}
