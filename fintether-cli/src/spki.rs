use sha2::{Digest, Sha256};
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer;

pub fn spki_sha256_hex_from_pem_file(path: &std::path::Path) -> anyhow::Result<String> {
    let pem = std::fs::read_to_string(path)?;
    spki_sha256_hex_from_pem(&pem)
}

fn spki_sha256_hex_from_pem(pem: &str) -> anyhow::Result<String> {
    let der = pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<String>();
    let der = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, der.as_bytes())?;
    spki_sha256_hex(&der)
}

fn spki_sha256_hex(cert_der: &[u8]) -> anyhow::Result<String> {
    let (_, cert) = X509Certificate::from_der(cert_der)?;
    let spki = cert.tbs_certificate.subject_pki.raw;
    let mut h = Sha256::new();
    h.update(spki);
    Ok(hex::encode(h.finalize()))
}
