//! Optional gateway extension hooks (trait contracts only).
//!
//! The Standard gateway installs none of these. A process embedding the
//! owner gateway may install its own implementations through
//! `OwnerApp::install_operator_hooks`. This module is unstable before 1.0.

use async_trait::async_trait;
use fintether_protocol::Principal;
use std::sync::Arc;
use std::time::Duration;

/// Upper bound on one `ApprovalGate::check_approve` or
/// `OwnerRouteHandler::handle` call. A slower call is refused with 503; the
/// call itself still runs to completion in the background.
pub const HOOK_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum number of approval gate and owner route calls running at once,
/// including calls that outlived their request. Further calls are refused
/// with 503 without invoking the hook.
pub const HOOK_TASK_LIMIT: usize = 8;

/// Maximum size in bytes of an `OwnerRouteReply` body.
pub const OWNER_ROUTE_REPLY_LIMIT: usize = 8 * 1024;

/// Hooks consulted by the owner gateway when an embedding process installs them.
///
/// Build with [`OperatorHooks::new`] and the `with_*` methods. Hooks are read
/// once at the start of each request; install them before the gateway starts
/// listening.
#[non_exhaustive]
pub struct OperatorHooks {
    pub gateway_instance_id: String,
    pub connection_router: Arc<dyn ConnectionRouter>,
    pub rate_limiter: Arc<dyn RateLimiter>,
    pub notifications: Arc<dyn OwnerNotificationAdapter>,
    /// Optional check before an owner approve decision is recorded.
    pub approval_gate: Option<Arc<dyn ApprovalGate>>,
    /// Optional owner-only JSON endpoints under an embedder-chosen prefix.
    pub owner_routes: Option<OwnerRouteMount>,
}

impl OperatorHooks {
    /// Hooks with no approval gate and no mounted owner routes.
    pub fn new(
        gateway_instance_id: impl Into<String>,
        connection_router: Arc<dyn ConnectionRouter>,
        rate_limiter: Arc<dyn RateLimiter>,
        notifications: Arc<dyn OwnerNotificationAdapter>,
    ) -> Self {
        Self {
            gateway_instance_id: gateway_instance_id.into(),
            connection_router,
            rate_limiter,
            notifications,
            approval_gate: None,
            owner_routes: None,
        }
    }

    pub fn with_approval_gate(mut self, gate: Arc<dyn ApprovalGate>) -> Self {
        self.approval_gate = Some(gate);
        self
    }

    pub fn with_owner_routes(mut self, mount: OwnerRouteMount) -> Self {
        self.owner_routes = Some(mount);
        self
    }
}

/// Device session admission hook, called when a device connects and disconnects.
#[async_trait]
pub trait ConnectionRouter: Send + Sync {
    /// Returns `true` when this gateway process should accept the device session.
    async fn claim_device_session(
        &self,
        tenant_id: &str,
        device_id: &str,
        gateway_instance_id: &str,
    ) -> anyhow::Result<bool>;

    async fn release_device_session(&self, device_id: &str) -> anyhow::Result<()>;
}

/// Additional rate-limit check for selected owner actions.
#[async_trait]
pub trait RateLimiter: Send + Sync {
    async fn check(&self, tenant_id: &str, bucket: &str, limit: u32) -> anyhow::Result<()>;
}

/// Called when a new owner approval is pending.
#[async_trait]
pub trait OwnerNotificationAdapter: Send + Sync {
    async fn enqueue_approval_notification(
        &self,
        tenant_id: &str,
        owner: &Principal,
        request_id: &str,
        approval_url: &str,
        expires_at_ms: i64,
    ) -> anyhow::Result<()>;
}

// ---------- approval gate ----------

/// How the owner submitted the decision.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalChannel {
    /// The HTML approval form, with an owner session.
    Form,
    /// The JSON decision API, with an owner session and CSRF header.
    Json,
    /// The integrator API: an approve-scoped bearer and a verified assertion.
    SignedAssertion,
}

/// Facts about a pending approve decision. Contains no secrets.
#[non_exhaustive]
#[derive(Debug)]
pub struct ApprovalGateInput<'a> {
    pub owner: &'a Principal,
    /// Opaque, stable per signed-in session; never the session cookie value.
    /// `None` on [`ApprovalChannel::SignedAssertion`].
    pub session_ref: Option<&'a str>,
    pub request_id: &'a str,
    pub args_digest: &'a str,
    pub channel: ApprovalChannel,
    /// True only when the owner re-entered their password in this request
    /// and the gateway verified it.
    pub password_confirmed: bool,
}

/// Optional check run before an owner approve decision is recorded.
///
/// Fail-closed: an error refuses the decision. A panic or a call longer than
/// [`HOOK_TIMEOUT`] also refuses it, and nothing is recorded. Once started,
/// the check runs to completion even if the client disconnects, but a check
/// that finishes after its request has ended never records a decision. Deny
/// decisions are never gated. When `requires_password_confirmation` is true,
/// approvals submitted with a signed assertion are refused by the gateway
/// without calling this check.
///
/// Never put request data, passwords or other secrets in a panic message:
/// the gateway does not log panic payloads, but the process's panic hook may
/// print them.
#[async_trait]
pub trait ApprovalGate: Send + Sync {
    /// When true, the approval form asks for the owner password, and an
    /// approve submitted by form without a correct password is refused
    /// before `check_approve` runs.
    fn requires_password_confirmation(&self) -> bool {
        false
    }

    /// Return an error to refuse this approve decision.
    async fn check_approve(&self, input: &ApprovalGateInput<'_>) -> anyhow::Result<()>;
}

// ---------- owner routes ----------

/// Owner-only JSON endpoints under a prefix chosen by the embedding process,
/// such as `/v1/example/`.
#[derive(Clone)]
pub struct OwnerRouteMount {
    prefix: String,
    handler: Arc<dyn OwnerRouteHandler>,
}

impl OwnerRouteMount {
    /// Fails unless `prefix` matches `^/v1/[a-z][a-z0-9-]{1,31}/$` and its
    /// segment is not used by any built-in gateway route.
    pub fn new(prefix: &str, handler: Arc<dyn OwnerRouteHandler>) -> anyhow::Result<Self> {
        crate::owner_web::routes::validate_mount_prefix(prefix)?;
        Ok(Self {
            prefix: prefix.to_owned(),
            handler,
        })
    }

    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    pub(crate) fn handler(&self) -> Arc<dyn OwnerRouteHandler> {
        self.handler.clone()
    }
}

/// One request to a mounted handler.
#[non_exhaustive]
#[derive(Debug)]
pub struct OwnerRouteRequest<'a> {
    /// Full raw request path, already known to start with the mount prefix.
    pub path: &'a str,
    /// JSON request text, at most 4096 bytes. May contain secrets; the
    /// gateway never logs it.
    pub body: &'a str,
}

/// Status codes a mounted handler may return. The gateway builds the HTTP
/// response itself; handlers cannot set headers.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerRouteStatus {
    Ok,
    BadRequest,
    Unauthorized,
    Forbidden,
    NotFound,
    Conflict,
    TooManyRequests,
    InternalError,
    Unavailable,
}

impl OwnerRouteStatus {
    pub fn as_u16(self) -> u16 {
        match self {
            Self::Ok => 200,
            Self::BadRequest => 400,
            Self::Unauthorized => 401,
            Self::Forbidden => 403,
            Self::NotFound => 404,
            Self::Conflict => 409,
            Self::TooManyRequests => 429,
            Self::InternalError => 500,
            Self::Unavailable => 503,
        }
    }
}

/// JSON reply from a mounted handler. The body must be valid JSON and at most
/// [`OWNER_ROUTE_REPLY_LIMIT`] bytes, otherwise the gateway sends 500.
#[derive(Debug, Clone)]
pub struct OwnerRouteReply {
    pub status: OwnerRouteStatus,
    pub body: String,
}

/// Outcome recorded by [`OwnerRouteContext::record_audit`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditOutcome {
    Ok,
    Denied,
    Error,
}

/// Fixed-schema audit record for mounted handlers. Every field is validated;
/// an invalid value makes `record_audit` return an error and writes nothing.
#[derive(Debug, Clone, Copy)]
pub struct OwnerRouteAudit<'a> {
    /// `^[a-z][a-z0-9_]{0,47}$`
    pub event: &'a str,
    pub outcome: AuditOutcome,
    /// Same format as built-in approval request ids: `^[A-Za-z0-9_-]{1,64}$`.
    pub request_id: Option<&'a str>,
    /// `sha256:` followed by 64 lowercase hex digits, as built-in args digests.
    pub args_digest: Option<&'a str>,
    /// `^[a-z][a-z0-9_]{0,31}$`, for example `expired`.
    pub reason: Option<&'a str>,
}

/// Gateway services available to a mounted handler for one request.
#[async_trait]
pub trait OwnerRouteContext: Send + Sync {
    fn owner(&self) -> &Principal;
    /// Same value the approval gate receives as `session_ref`.
    fn session_ref(&self) -> &str;
    /// Verifies the owner password. Shares the sign-in attempt limits, so
    /// failures here count toward sign-in lockout for the requesting address.
    /// Never logs the value.
    async fn verify_owner_password(&self, password: &str) -> anyhow::Result<bool>;
    /// Appends an owner audit record. No free text, no secrets.
    fn record_audit(&self, record: &OwnerRouteAudit<'_>) -> anyhow::Result<()>;
}

/// Owner-only JSON endpoints. Called only after the gateway has checked the
/// public TLS listener, POST, an exact `application/json` content type, the
/// Origin header, a signed-in owner session and the CSRF header.
///
/// Never put request bodies, passwords or other secrets in a panic message:
/// the gateway does not log panic payloads, but the process's panic hook may
/// print them.
#[async_trait]
pub trait OwnerRouteHandler: Send + Sync {
    /// `Ok(None)` means 404. `Err` means a generic 500 with no detail.
    async fn handle(
        &self,
        ctx: &dyn OwnerRouteContext,
        req: OwnerRouteRequest<'_>,
    ) -> anyhow::Result<Option<OwnerRouteReply>>;
}
