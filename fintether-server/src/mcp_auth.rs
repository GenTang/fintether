use std::sync::Arc;

use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, StatusCode};
use axum::middleware::Next;
use axum::response::Response;

use crate::traits::{Authority, McpCaller};

#[derive(Clone, Debug)]
pub struct McpCallerExt(pub McpCaller);

fn bearer_token(req: &Request<Body>) -> Option<String> {
    req.headers()
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim)
        .map(String::from)
}

pub async fn mcp_bearer_middleware(
    State(authority): State<Arc<dyn Authority>>,
    mut req: Request<Body>,
    next: Next,
) -> Response {
    if std::env::var("FINTETHER_INSECURE_MCP")
        .ok()
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
    {
        let uid = std::env::var("FINTETHER_MCP_USER_ID").unwrap_or_else(|_| "mcp-dev-user".into());
        let rate_key = crate::http_limits::caller_rate_key(Some(&format!("mcp:{uid}")));
        if let Err(msg) = crate::http_limits::check_http_rate_limit(&rate_key) {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                format!(r#"{{"error":"{msg}"}}"#),
            )
                .into_response();
        }
        req.extensions_mut().insert(McpCallerExt(McpCaller {
            user_id: uid,
            token_label: "insecure_dev".into(),
        }));
        return next.run(req).await;
    }

    let Some(token) = bearer_token(&req) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };

    match authority.verify_mcp_access_token(&token).await {
        Ok(caller) => {
            let rate_key =
                crate::http_limits::caller_rate_key(Some(&format!("mcp:{}", caller.user_id)));
            if let Err(msg) = crate::http_limits::check_http_rate_limit(&rate_key) {
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    format!(r#"{{"error":"{msg}"}}"#),
                )
                    .into_response();
            }
            req.extensions_mut().insert(McpCallerExt(caller));
            next.run(req).await
        }
        Err(_) => StatusCode::UNAUTHORIZED.into_response(),
    }
}

use axum::response::IntoResponse;
