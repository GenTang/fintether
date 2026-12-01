use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;
use hyper_util::service::TowerToHyperService;
use rmcp::transport::streamable_http_server::{
    session::local::LocalSessionManager, StreamableHttpServerConfig, StreamableHttpService,
};
use tokio_util::sync::CancellationToken;
use tracing::info;

use crate::gateway::Gateway;
use crate::mcp_auth::mcp_bearer_middleware;
use crate::mcp_server::FintetherMcp;

pub async fn run_mcp_http(
    bind: SocketAddr,
    gateway: Arc<Gateway>,
    tls: Option<Arc<crate::tls::ReloadableTls>>,
) -> anyhow::Result<()> {
    let ct = CancellationToken::new();
    let authority = gateway.authority.clone();
    let service: StreamableHttpService<FintetherMcp, LocalSessionManager> =
        StreamableHttpService::new(
            {
                let gw = gateway.clone();
                move || Ok(FintetherMcp::new(gw.clone()))
            },
            LocalSessionManager::default().into(),
            StreamableHttpServerConfig::default()
                .with_legacy_session_mode(false)
                .with_json_response(true)
                .with_cancellation_token(ct.child_token()),
        );

    let app =
        Router::new()
            .nest_service("/mcp", service)
            .layer(axum::middleware::from_fn_with_state(
                authority,
                mcp_bearer_middleware,
            ));

    let listener = tokio::net::TcpListener::bind(bind).await?;
    info!("fintether MCP streamable HTTP on {bind} (path /mcp)");

    if tls.is_none() {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move { ct.cancelled().await })
            .await?;
        return Ok(());
    }

    let tls = tls.expect("checked above");
    loop {
        tokio::select! {
            _ = ct.cancelled() => break,
            accepted = listener.accept() => {
                let Ok((tcp, _)) = accepted else { continue };
                let tls = tls.clone();
                let app = app.clone();
                tokio::spawn(async move {
                    let io = match tls.accept(tcp).await {
                        Ok(s) => TokioIo::new(s),
                        Err(e) => {
                            tracing::warn!("mcp tls accept: {e}");
                            return;
                        }
                    };
                    let hyper_svc = TowerToHyperService::new(app.into_service());
                    if let Err(e) = Builder::new(TokioExecutor::new())
                        .serve_connection(io, hyper_svc)
                        .await
                    {
                        tracing::warn!("mcp connection: {e}");
                    }
                });
            }
        }
    }
    Ok(())
}
