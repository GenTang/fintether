use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use parking_lot::RwLock;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;

#[derive(Clone)]
pub struct ReloadableTls {
    pub acceptor: Arc<RwLock<Arc<TlsAcceptor>>>,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
}

impl ReloadableTls {
    pub fn load(cert: &Path, key: &Path) -> anyhow::Result<Self> {
        static INIT: std::sync::Once = std::sync::Once::new();
        INIT.call_once(|| {
            let _ = rustls::crypto::ring::default_provider().install_default();
        });
        let cfg = Arc::new(build_server_config(cert, key)?);
        Ok(Self {
            acceptor: Arc::new(RwLock::new(Arc::new(TlsAcceptor::from(cfg)))),
            cert_path: cert.to_path_buf(),
            key_path: key.to_path_buf(),
        })
    }

    pub fn reload(&self) -> anyhow::Result<()> {
        let cfg = Arc::new(build_server_config(&self.cert_path, &self.key_path)?);
        *self.acceptor.write() = Arc::new(TlsAcceptor::from(cfg));
        Ok(())
    }

    /// Load cert+key and swap acceptor only when the pair is consistent (rejects mismatched partial rotation).
    pub fn try_reload(&self) -> anyhow::Result<()> {
        self.reload()
    }

    pub fn validate_pair(cert: &Path, key: &Path) -> anyhow::Result<()> {
        let _ = build_server_config(cert, key)?;
        Ok(())
    }

    pub fn handshake_timeout() -> std::time::Duration {
        std::env::var("FINTETHER_TLS_HANDSHAKE_TIMEOUT_SECS")
            .ok()
            .and_then(|s| s.parse().ok())
            .filter(|&s| s > 0)
            .map(std::time::Duration::from_secs)
            .unwrap_or(std::time::Duration::from_secs(15))
    }

    pub async fn accept(
        &self,
        stream: TcpStream,
    ) -> anyhow::Result<tokio_rustls::server::TlsStream<TcpStream>> {
        let acc = self.acceptor.read().clone();
        let handshake = acc.accept(stream);
        match tokio::time::timeout(Self::handshake_timeout(), handshake).await {
            Ok(Ok(s)) => Ok(s),
            Ok(Err(e)) => Err(e.into()),
            Err(_) => anyhow::bail!("tls handshake timeout"),
        }
    }
}

pub fn build_server_config(cert_path: &Path, key_path: &Path) -> anyhow::Result<ServerConfig> {
    let certs = load_certs(cert_path)?;
    let key = load_private_key(key_path)?;
    Ok(ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)?)
}

fn load_certs(path: &Path) -> anyhow::Result<Vec<CertificateDer<'static>>> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    Ok(rustls_pemfile::certs(&mut reader).collect::<Result<Vec<_>, _>>()?)
}

fn load_private_key(path: &Path) -> anyhow::Result<PrivateKeyDer<'static>> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    rustls_pemfile::private_key(&mut reader)?
        .ok_or_else(|| anyhow::anyhow!("no private key in {}", path.display()))
}

pub fn insecure_plaintext_allowed() -> bool {
    std::env::var("FINTETHER_ALLOW_INSECURE_PLAINTEXT")
        .map(|v| v == "1")
        .unwrap_or(false)
}

pub fn tls_terminated_proxy_mode() -> bool {
    std::env::var("FINTETHER_TLS_TERMINATED_PROXY")
        .map(|v| v == "1")
        .unwrap_or(false)
}

pub fn listen_requires_tls_or_proxy_flag(tls: Option<&ReloadableTls>) -> anyhow::Result<()> {
    if tls.is_some() || tls_terminated_proxy_mode() || insecure_plaintext_allowed() {
        return Ok(());
    }
    anyhow::bail!(
        "refusing plain TCP listen: set FINTETHER_TLS_CERT/FINTETHER_TLS_KEY, \
         FINTETHER_TLS_TERMINATED_PROXY=1, or FINTETHER_ALLOW_INSECURE_PLAINTEXT=1 (dev only)"
    );
}
