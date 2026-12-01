use hyper::header::AUTHORIZATION;
use hyper::Request;

pub fn http_admin_required<B>(req: &Request<B>) -> Result<(), String> {
    if std::env::var("FINTETHER_INSECURE_HTTP")
        .ok()
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
    {
        return Ok(());
    }
    let expected = std::env::var("FINTETHER_ADMIN_TOKEN").unwrap_or_default();
    if expected.is_empty() {
        return Err("server misconfigured: set FINTETHER_ADMIN_TOKEN or FINTETHER_INSECURE_HTTP=1 for local dev".into());
    }
    let provided = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim);
    match provided {
        Some(p) if constant_time_eq(p.as_bytes(), expected.as_bytes()) => Ok(()),
        _ => Err("unauthorized".into()),
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn unauthorized_response(message: &str) -> hyper::Response<String> {
    use hyper::{Response, StatusCode};
    Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header("content-type", "application/json")
        .body(serde_json::json!({ "error": message }).to_string())
        .unwrap_or_else(|_| Response::new(r#"{"error":"unauthorized"}"#.into()))
}
