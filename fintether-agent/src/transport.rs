use async_trait::async_trait;
use fintether_protocol::{
    WS_CLOSE_DEVICE_REVOKED, WS_CLOSE_DUPLICATE_SESSION, WS_CLOSE_KEY_COPIED,
};
use futures::{SinkExt, StreamExt};
use tokio_tungstenite::tungstenite::Message;

/// Peer closed the WebSocket (includes protocol close code when present).
#[derive(Debug, Clone)]
pub struct PeerClose {
    pub code: u16,
    pub reason: Option<String>,
}

impl std::fmt::Display for PeerClose {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "websocket closed by peer (code {})", self.code)
    }
}

impl std::error::Error for PeerClose {}

impl PeerClose {
    pub fn is_key_copied(&self) -> bool {
        self.code == WS_CLOSE_KEY_COPIED
    }

    pub fn is_duplicate_session(&self) -> bool {
        self.code == WS_CLOSE_DUPLICATE_SESSION
    }

    pub fn is_device_revoked(&self) -> bool {
        self.code == WS_CLOSE_DEVICE_REVOKED
    }
}

/// Agent must not reconnect after this disconnect.
#[derive(Debug)]
pub struct KeyCopiedDisconnect;

impl std::fmt::Display for KeyCopiedDisconnect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "device key copied or revoked (gateway close code {WS_CLOSE_KEY_COPIED})"
        )
    }
}

impl std::error::Error for KeyCopiedDisconnect {}

/// Agent must not reconnect after permanent revoke / re-enrollment denial.
#[derive(Debug)]
pub struct DeviceRevokedDisconnect;

impl std::fmt::Display for DeviceRevokedDisconnect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "device permanently revoked (gateway close code {WS_CLOSE_DEVICE_REVOKED})"
        )
    }
}

impl std::error::Error for DeviceRevokedDisconnect {}

#[async_trait]
pub trait Transport: Send + Sync {
    async fn connect(&self, url: &str) -> anyhow::Result<TransportSession>;
}

pub struct TransportSession {
    pub sink: Box<dyn TransportSink>,
    pub stream: Box<dyn TransportStream>,
}

#[async_trait]
pub trait TransportSink: Send {
    async fn send_text(&mut self, text: String) -> anyhow::Result<()>;
    async fn close(&mut self) -> anyhow::Result<()>;
}

#[async_trait]
pub trait TransportStream: Send {
    async fn next_text(&mut self) -> anyhow::Result<Option<String>>;
}

#[cfg(feature = "wss")]
pub struct WssTransport {
    pub tls: crate::tls_client::TlsClientOptions,
}

#[cfg(feature = "wss")]
impl WssTransport {
    pub fn from_env() -> anyhow::Result<Self> {
        if let Ok(url) = std::env::var("FINTETHER_GATEWAY_WS") {
            crate::tls_client::require_tls_url(&url)?;
        }
        let extra_ca_pem = std::env::var("FINTETHER_TLS_CA_FILE")
            .ok()
            .map(|p| crate::tls_client::load_ca_file(std::path::Path::new(&p)))
            .transpose()?;
        let spki_pin_sha256_hex = std::env::var("FINTETHER_TLS_SPKI_PIN_SHA256")
            .ok()
            .or_else(|| std::env::var("FINTETHER_TLS_CERT_PIN_SHA256").ok());
        Ok(Self {
            tls: crate::tls_client::TlsClientOptions {
                extra_ca_pem,
                spki_pin_sha256_hex,
            },
        })
    }

    pub fn with_tls(opts: crate::tls_client::TlsClientOptions) -> Self {
        Self { tls: opts }
    }
}

#[cfg(feature = "wss")]
impl Default for WssTransport {
    fn default() -> Self {
        Self {
            tls: crate::tls_client::TlsClientOptions {
                extra_ca_pem: None,
                spki_pin_sha256_hex: None,
            },
        }
    }
}

#[cfg(feature = "wss")]
#[async_trait]
impl Transport for WssTransport {
    async fn connect(&self, url: &str) -> anyhow::Result<TransportSession> {
        static INIT: std::sync::Once = std::sync::Once::new();
        INIT.call_once(|| {
            let _ = rustls::crypto::ring::default_provider().install_default();
        });
        crate::tls_client::require_tls_url(url)?;
        let cfg = crate::tls_client::build_client_config(&self.tls)?;
        let connector = tokio_tungstenite::Connector::Rustls(cfg);
        const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
        let (ws, _) = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            tokio_tungstenite::connect_async_tls_with_config(url, None, false, Some(connector)),
        )
        .await
        .map_err(|_| anyhow::anyhow!("tls/ws handshake timed out"))??;
        let (write, read) = ws.split();
        Ok(TransportSession {
            sink: Box::new(WsSink { write }),
            stream: Box::new(WsStream { read }),
        })
    }
}

#[cfg(feature = "wss")]
struct WsSink {
    write: futures::stream::SplitSink<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        Message,
    >,
}

#[cfg(feature = "wss")]
#[async_trait]
impl TransportSink for WsSink {
    async fn send_text(&mut self, text: String) -> anyhow::Result<()> {
        self.write.send(Message::Text(text)).await?;
        Ok(())
    }

    async fn close(&mut self) -> anyhow::Result<()> {
        self.write.close().await?;
        Ok(())
    }
}

#[cfg(feature = "wss")]
struct WsStream {
    read: futures::stream::SplitStream<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
    >,
}

#[cfg(feature = "wss")]
#[async_trait]
impl TransportStream for WsStream {
    async fn next_text(&mut self) -> anyhow::Result<Option<String>> {
        while let Some(msg) = self.read.next().await {
            match msg? {
                Message::Text(t) => return Ok(Some(t)),
                Message::Close(frame) => {
                    let close = frame.map(|f| PeerClose {
                        code: u16::from(f.code),
                        reason: (!f.reason.is_empty()).then(|| f.reason.into_owned()),
                    });
                    if let Some(pc) = close {
                        return Err(anyhow::Error::new(pc));
                    }
                    return Ok(None);
                }
                Message::Ping(_) | Message::Pong(_) | Message::Binary(_) => continue,
                Message::Frame(_) => continue,
            }
        }
        Ok(None)
    }
}

/// In-process duplex for integration tests (no real network).
pub struct DuplexTransport {
    pub client_to_server: tokio::sync::mpsc::Sender<String>,
}

pub struct DuplexPair {
    pub client_transport: DuplexTransport,
    pub server_in: tokio::sync::mpsc::Receiver<String>,
    pub server_out: tokio::sync::mpsc::Sender<String>,
    pub client_in: tokio::sync::mpsc::Receiver<String>,
}

pub fn duplex_pair() -> DuplexPair {
    let (c2s_tx, server_in) = tokio::sync::mpsc::channel(fintether_protocol::WS_FRAME_CHANNEL_CAP);
    let (s2c_tx, client_in) = tokio::sync::mpsc::channel(fintether_protocol::WS_FRAME_CHANNEL_CAP);
    DuplexPair {
        client_transport: DuplexTransport {
            client_to_server: c2s_tx,
        },
        server_in,
        server_out: s2c_tx,
        client_in,
    }
}

#[allow(dead_code)] // retained for in-process duplex tests; use `open_duplex_session` instead.
pub struct MpscDuplexTransport {
    out_tx: tokio::sync::mpsc::Sender<String>,
    in_rx: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<String>>,
}

impl MpscDuplexTransport {
    pub fn from_pair(
        out_tx: tokio::sync::mpsc::Sender<String>,
        in_rx: tokio::sync::mpsc::Receiver<String>,
    ) -> Self {
        Self {
            out_tx,
            in_rx: tokio::sync::Mutex::new(in_rx),
        }
    }
}

#[async_trait]
impl Transport for MpscDuplexTransport {
    async fn connect(&self, _url: &str) -> anyhow::Result<TransportSession> {
        Err(anyhow::anyhow!("use connect_duplex instead"))
    }
}

pub fn open_duplex_session(
    out_tx: tokio::sync::mpsc::Sender<String>,
    in_rx: tokio::sync::mpsc::Receiver<String>,
) -> TransportSession {
    TransportSession {
        sink: Box::new(MpscSink { tx: out_tx }),
        stream: Box::new(MpscStream {
            rx: tokio::sync::Mutex::new(in_rx),
        }),
    }
}

struct MpscSink {
    tx: tokio::sync::mpsc::Sender<String>,
}

#[async_trait]
impl TransportSink for MpscSink {
    async fn send_text(&mut self, text: String) -> anyhow::Result<()> {
        self.tx.send(text).await?;
        Ok(())
    }

    async fn close(&mut self) -> anyhow::Result<()> {
        Ok(())
    }
}

struct MpscStream {
    rx: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<String>>,
}

#[async_trait]
impl TransportStream for MpscStream {
    async fn next_text(&mut self) -> anyhow::Result<Option<String>> {
        let mut guard = self.rx.lock().await;
        Ok(guard.recv().await)
    }
}
