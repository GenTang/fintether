use std::io::BufReader;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error, RootCertStore, SignatureScheme};
use rustls_pemfile::certs;
use webpki_roots::TLS_SERVER_ROOTS;

pub const INSECURE_PLAINTEXT_ENV: &str = "FINTETHER_ALLOW_INSECURE_PLAINTEXT";

pub fn plaintext_allowed() -> bool {
    std::env::var(INSECURE_PLAINTEXT_ENV)
        .map(|v| v == "1")
        .unwrap_or(false)
}

pub fn require_tls_url(url: &str) -> anyhow::Result<()> {
    if url.starts_with("wss://") || url.starts_with("https://") {
        return Ok(());
    }
    if plaintext_allowed() && (url.starts_with("ws://") || url.starts_with("http://")) {
        return Ok(());
    }
    anyhow::bail!(
        "refusing cleartext URL {url}; use wss/https or set {INSECURE_PLAINTEXT_ENV}=1 (dev only)"
    );
}

#[derive(Debug, Clone)]
pub struct TlsClientOptions {
    pub extra_ca_pem: Option<Vec<u8>>,
    pub spki_pin_sha256_hex: Option<String>,
}

pub fn build_client_config(opts: &TlsClientOptions) -> anyhow::Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    roots.extend(TLS_SERVER_ROOTS.iter().cloned());
    if let Some(pem) = &opts.extra_ca_pem {
        let mut reader = BufReader::new(pem.as_slice());
        for cert in certs(&mut reader) {
            roots.add(cert?)?;
        }
    }
    let verifier: Arc<dyn ServerCertVerifier> = if let Some(pin) = &opts.spki_pin_sha256_hex {
        Arc::new(PinVerifier {
            inner: rustls::client::WebPkiServerVerifier::builder(roots.into()).build()?,
            pin_hex: pin.to_ascii_lowercase(),
        })
    } else {
        rustls::client::WebPkiServerVerifier::builder(roots.into()).build()?
    };
    Ok(Arc::new(
        ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth(),
    ))
}

#[derive(Debug)]
struct PinVerifier {
    inner: Arc<dyn ServerCertVerifier>,
    pin_hex: String,
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let verified = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        let got = crate::spki::spki_sha256_hex(end_entity.as_ref())
            .map_err(|e| Error::General(format!("spki parse: {e}")))?;
        if got.to_ascii_lowercase() != self.pin_hex {
            return Err(Error::General("SPKI pin mismatch".into()));
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

pub fn load_ca_file(path: &std::path::Path) -> anyhow::Result<Vec<u8>> {
    Ok(std::fs::read(path)?)
}
