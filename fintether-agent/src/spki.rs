use sha2::{Digest, Sha256};
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer;

/// SHA-256 hex of the certificate's **SubjectPublicKeyInfo** DER (pin survives re-issue with same key).
pub fn spki_sha256_hex(cert_der: &[u8]) -> anyhow::Result<String> {
    let (_, cert) = X509Certificate::from_der(cert_der)?;
    let spki = cert.tbs_certificate.subject_pki.raw;
    let mut h = Sha256::new();
    h.update(spki);
    Ok(hex::encode(h.finalize()))
}

pub fn spki_sha256_hex_from_pem(pem: &str) -> anyhow::Result<String> {
    let der = pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<String>();
    let der = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, der.as_bytes())?;
    spki_sha256_hex(&der)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spki_stable_with_same_keypair() -> anyhow::Result<()> {
        let k = rcgen::KeyPair::generate()?;
        let p1 = rcgen::CertificateParams::new(vec!["127.0.0.1".into()])?;
        let c1 = p1.self_signed(&k)?;
        let p2 = rcgen::CertificateParams::new(vec!["localhost".into()])?;
        let c2 = p2.self_signed(&k)?;
        assert_eq!(spki_sha256_hex(c1.der())?, spki_sha256_hex(c2.der())?);
        Ok(())
    }
}
