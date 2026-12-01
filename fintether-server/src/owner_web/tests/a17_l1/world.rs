//! One gateway and one paired daemon on a shared clock. The daemon reaches the
//! gateway through an in-process TCP fault proxy that owns the pinned public
//! origin; owner and agent clients go to the gateway directly with that
//! origin's `Host`, so a partition leaves them working.

use super::super::{super::transport, hidden, Clock, OwnerApp, LOGIN_COOKIE, OWNER_COOKIE};
use crate::owner_web::signed_read::PendingRead;
use crate::pairing_cli::a17_support::{self, Checkpoint, SharedClock};
use anyhow::{bail, ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use reqwest::{Client, RequestBuilder, Response, StatusCode};
use rustls::pki_types::CertificateDer;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    future::Future,
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{mpsc, watch},
    task::{AbortHandle, JoinHandle},
    time::timeout,
};

const CLIENT_ID: &str = "https://a17-client.invalid/metadata.json";
const REDIRECT: &str = "http://127.0.0.1:17417/callback";
pub(super) const ALLOW_WRITES: &str =
    r#"{"default":"deny","tiers":{"read":"allow","write":"allow"}}"#;
pub(super) const DENY_WRITES: &str =
    r#"{"default":"deny","tiers":{"read":"allow","write":"deny"}}"#;

impl Clock for SharedClock {
    fn now(&self) -> i64 {
        self.now_ms() / 1000
    }

    fn now_ms(&self) -> i64 {
        SharedClock::now_ms(self)
    }
}

/// Forwards bytes between clients and the current gateway listener. Cutting
/// its links is a real transport loss on both sides while TLS stays end to
/// end, and a restarted gateway can listen elsewhere behind the same origin.
pub(super) struct FaultProxy {
    addr: SocketAddr,
    target: Arc<Mutex<Option<SocketAddr>>>,
    links: Arc<Mutex<Vec<AbortHandle>>>,
    accept: JoinHandle<()>,
}

impl FaultProxy {
    async fn bind() -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let target = Arc::new(Mutex::new(None::<SocketAddr>));
        let links = Arc::new(Mutex::new(Vec::<AbortHandle>::new()));
        let (route, live) = (target.clone(), links.clone());
        let accept = tokio::spawn(async move {
            while let Ok((mut inbound, _)) = listener.accept().await {
                let Some(target) = *route.lock().unwrap() else {
                    continue;
                };
                let link = tokio::spawn(async move {
                    if let Ok(mut outbound) = TcpStream::connect(target).await {
                        let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                    }
                });
                let mut live = live.lock().unwrap();
                live.retain(|link| !link.is_finished());
                live.push(link.abort_handle());
            }
        });
        Ok(Self {
            addr,
            target,
            links,
            accept,
        })
    }

    fn route(&self, target: Option<SocketAddr>) {
        *self.target.lock().unwrap() = target;
    }

    /// Only the daemon's links pass through the proxy after pairing.
    pub(super) fn sever(&self) {
        for link in self.links.lock().unwrap().drain(..) {
            link.abort();
        }
    }
}

impl Drop for FaultProxy {
    fn drop(&mut self) {
        self.accept.abort();
        self.sever();
    }
}

struct Gateway {
    app: Arc<OwnerApp>,
    public: SocketAddr,
    stop: watch::Sender<bool>,
    task: JoinHandle<Result<()>>,
}

impl Gateway {
    async fn start(
        db: &Path,
        origin: &str,
        clock: &SharedClock,
        tls: &Arc<crate::tls::ReloadableTls>,
        proxy: &FaultProxy,
    ) -> Result<Self> {
        let setup = TcpListener::bind("127.0.0.1:0").await?;
        let public = TcpListener::bind("127.0.0.1:0").await?;
        let setup_origin = format!("http://{}", setup.local_addr()?);
        let app = Arc::new(OwnerApp::open_with_clock(
            db,
            origin,
            &setup_origin,
            Arc::new(clock.clone()),
        )?);
        let addr = public.local_addr()?;
        proxy.route(Some(addr));
        let (stop, rx) = watch::channel(false);
        let task = tokio::spawn(transport::serve(
            app.clone(),
            setup,
            public,
            tls.clone(),
            rx,
        ));
        Ok(Self {
            app,
            public: addr,
            stop,
            task,
        })
    }

    async fn stop(self, proxy: &FaultProxy) -> Result<()> {
        proxy.route(None);
        self.stop.send(true)?;
        timeout(Duration::from_secs(5), self.task)
            .await
            .context("gateway did not stop")???;
        proxy.sever();
        Ok(())
    }
}

/// What the agent saw for one write submission.
#[derive(Clone, Debug)]
pub(super) struct Submitted {
    pub(super) request: String,
    pub(super) call: String,
    pub(super) digest: String,
    pub(super) expires_at: i64,
    pub(super) file: PathBuf,
}

pub(super) struct World {
    pub(super) root: tempfile::TempDir,
    pub(super) clock: SharedClock,
    cert: CertificateDer<'static>,
    tls: Arc<crate::tls::ReloadableTls>,
    pub(super) proxy: FaultProxy,
    gateway: Option<Gateway>,
    pub(super) owner: OwnerSession,
    access: String,
    pub(super) device: String,
    pub(super) data: PathBuf,
    pub(super) write_root: PathBuf,
    policy: PathBuf,
    daemon: Option<JoinHandle<Result<()>>>,
    barrier: Option<mpsc::UnboundedSender<Checkpoint>>,
}

impl World {
    /// Pairs a device and authorizes an MCP client for `fs_write` on it. The
    /// daemon is not started yet, so checkpoints can be observed first.
    pub(super) async fn new() -> Result<Self> {
        // Keep the path short enough for the real daemon's Unix proof socket.
        let root = tempfile::Builder::new()
            .prefix("ft-a17-")
            .tempdir_in(fs::canonicalize("/tmp")?)?;
        let proxy = FaultProxy::bind().await?;
        let origin = format!("https://{}", proxy.addr);
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()])?;
        let cert_path = root.path().join("cert.pem");
        let key_path = root.path().join("cert.key");
        fs::write(&cert_path, cert.cert.pem())?;
        fs::write(&key_path, cert.key_pair.serialize_pem())?;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600))?;
        let tls = Arc::new(crate::tls::ReloadableTls::load(&cert_path, &key_path)?);
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .tls_built_in_root_certs(false)
            .add_root_certificate(reqwest::Certificate::from_der(cert.cert.der())?)
            .pool_max_idle_per_host(0)
            .timeout(Duration::from_secs(12))
            .build()?;
        // The real file signer dates a new key at creation using wall time. Start
        // well beyond both its not-before and the signed frame's allowed skew.
        let wall = fintether_protocol::envelope::now_ms();
        let clock = SharedClock::new(wall / 1000 * 1000 + 86_400_123);
        let cert = cert.cert.der().clone();
        let gateway = Gateway::start(
            &root.path().join("gateway/owner.sqlite3"),
            &origin,
            &clock,
            &tls,
            &proxy,
        )
        .await?;
        let mut owner = OwnerSession::provision(&gateway, client).await?;
        owner.login().await?;
        let minted: Value = expect_status(
            owner.post("/v1/enroll/mint").json(&json!({})),
            200,
            "mint pairing code",
        )
        .await?
        .json()
        .await?;
        let data = root.path().join("device");
        let device = a17_support::scope(
            clock.clone(),
            cert.clone(),
            a17_support::pair(
                &data,
                &gateway.app.origin,
                &owner.client,
                field(&minted, "one_time_code")?,
            ),
        )
        .await?;
        let access = owner.authorize_write(&device).await?;
        let write_root = root.path().join("write");
        fs::create_dir(root.path().join("read"))?;
        fs::create_dir(&write_root)?;
        let policy = data.join("policy.json");
        let world = Self {
            root,
            clock,
            cert,
            tls,
            proxy,
            gateway: Some(gateway),
            owner,
            access,
            device,
            data,
            write_root,
            policy,
            daemon: None,
            barrier: None,
        };
        world.set_policy(ALLOW_WRITES)?;
        Ok(world)
    }

    pub(super) fn app(&self) -> &Arc<OwnerApp> {
        &self.gateway.as_ref().expect("gateway running").app
    }

    /// Every later daemon start reports its execution checkpoints here.
    pub(super) fn observe_checkpoints(&mut self) -> mpsc::UnboundedReceiver<Checkpoint> {
        let (barrier, checkpoints) = mpsc::unbounded_channel();
        self.barrier = Some(barrier);
        checkpoints
    }

    /// Reconnect after a hostile frame closed the device WSS without stopping the process.
    pub(super) async fn ensure_daemon_session(&mut self) -> Result<()> {
        if self.daemon.as_ref().is_some_and(JoinHandle::is_finished) {
            return self.restart_daemon().await;
        }
        if self.session().is_none() {
            self.wait_callable(None).await?;
        }
        if self.session().is_none() {
            self.restart_daemon().await?;
        }
        Ok(())
    }

    pub(super) async fn start_daemon(&mut self) -> Result<()> {
        ensure!(self.daemon.is_none(), "daemon already running");
        let args = vec![
            "--data-dir".into(),
            self.data.clone().into(),
            "--read-root".into(),
            self.root.path().join("read").into(),
            "--write-root".into(),
            self.write_root.clone().into(),
            "--policy-file".into(),
            self.policy.clone().into(),
        ];
        let (_, cli) = crate::owner_backend::strip_owner_backend_flags(vec![]).unwrap();
        let selection = crate::owner_backend::resolve_owner_backend(&cli, None).unwrap();
        let connect = crate::pairing_cli::connect(args, selection);
        let (clock, cert) = (self.clock.clone(), self.cert.clone());
        self.daemon = Some(match self.barrier.clone() {
            Some(barrier) => {
                tokio::spawn(a17_support::observed_scope(clock, cert, barrier, connect))
            }
            None => tokio::spawn(a17_support::scope(clock, cert, connect)),
        });
        self.wait_callable(None).await
    }

    /// Like a crash: no shutdown path runs, and only on-disk state survives.
    pub(super) async fn stop_daemon(&mut self) -> Result<()> {
        let daemon = self.daemon.take().context("daemon not running")?;
        daemon.abort();
        match daemon.await {
            Err(e) if e.is_cancelled() => {}
            Err(e) => return Err(e.into()),
            Ok(exit) => exit.context("daemon exited before it was stopped")?,
        }
        let device = self.device.clone();
        self.until("gateway to drop the stopped daemon", |w| {
            !w.app().read_channels.lock().contains_key(&device)
        })
        .await
    }

    /// Waits for a daemon that must fail on its own, such as after a refused
    /// checkpoint, and for the gateway to drop its session.
    pub(super) async fn daemon_failure(&mut self) -> Result<anyhow::Error> {
        let daemon = self.daemon.take().context("daemon not running")?;
        let exit = timeout(Duration::from_secs(20), daemon)
            .await
            .context("daemon kept running")??;
        let error = match exit {
            Ok(()) => bail!("daemon exited cleanly"),
            Err(error) => error,
        };
        self.until("gateway to drop the failed daemon", |w| {
            w.session().is_none()
        })
        .await?;
        Ok(error)
    }

    pub(super) async fn restart_daemon(&mut self) -> Result<()> {
        self.stop_daemon().await?;
        self.start_daemon().await
    }

    /// Severs the signed session; the daemon keeps its paused calls and
    /// reconnects on its own with a fresh proof.
    pub(super) async fn disconnect(&self) -> Result<()> {
        let before = self.session();
        ensure!(before.is_some(), "daemon not connected");
        self.proxy.sever();
        self.wait_callable(before).await
    }

    /// Cuts the daemon off and refuses its reconnects until `heal`. The
    /// daemon gives up after about 20 s of bounded retries.
    pub(super) async fn partition(&self) -> Result<()> {
        self.proxy.route(None);
        self.proxy.sever();
        let device = self.device.clone();
        self.until("gateway to drop the partitioned daemon", |w| {
            !w.app().read_channels.lock().contains_key(&device)
        })
        .await
    }

    pub(super) async fn heal(&self) -> Result<()> {
        let gateway = self.gateway.as_ref().context("gateway not running")?;
        self.proxy.route(Some(gateway.public));
        self.wait_callable(None).await
    }

    pub(super) async fn restart_gateway(&mut self) -> Result<()> {
        let gateway = self.gateway.take().context("gateway not running")?;
        let origin = gateway.app.origin.clone();
        gateway.stop(&self.proxy).await?;
        let gateway = Gateway::start(
            &self.root.path().join("gateway/owner.sqlite3"),
            &origin,
            &self.clock,
            &self.tls,
            &self.proxy,
        )
        .await?;
        // Owner sessions are held in gateway memory only.
        self.owner.base = format!("https://{}", gateway.public);
        self.gateway = Some(gateway);
        self.owner.login().await?;
        if self.daemon.is_some() {
            self.wait_callable(None).await?;
        }
        Ok(())
    }

    /// The daemon re-reads its policy file at every check.
    pub(super) fn set_policy(&self, policy: &str) -> Result<()> {
        let next = self.policy.with_extension("next");
        fs::write(&next, policy)?;
        fs::set_permissions(&next, fs::Permissions::from_mode(0o600))?;
        fs::rename(next, &self.policy)?;
        Ok(())
    }

    /// The gateway's handle on the daemon's current signed session, if any.
    pub(super) fn session(&self) -> Option<mpsc::Sender<PendingRead>> {
        self.app().read_channels.lock().get(&self.device).cloned()
    }

    async fn wait_callable(&self, before: Option<mpsc::Sender<PendingRead>>) -> Result<()> {
        let device = self.device.clone();
        self.until("signed daemon to become callable", move |w| {
            w.app()
                .read_channels
                .lock()
                .get(&device)
                .is_some_and(|now| before.as_ref().is_none_or(|old| !old.same_channel(now)))
        })
        .await
    }

    async fn until(&self, what: &str, ready: impl Fn(&Self) -> bool) -> Result<()> {
        timeout(Duration::from_secs(20), async {
            loop {
                if ready(self) {
                    return Ok(());
                }
                if self.daemon.as_ref().is_some_and(JoinHandle::is_finished) {
                    bail!("daemon exited while waiting for {what}");
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .with_context(|| format!("timed out waiting for {what}"))?
    }

    /// Submits an exact `fs_write` and requires that it pauses for approval
    /// without touching the file.
    pub(super) async fn submit_write(&self, name: &str, content: &str) -> Result<Submitted> {
        let file = self.write_root.join(name);
        let submitted_at = self.clock.now_ms();
        let pending = self
            .tool(
                "call_device_tool",
                json!({
                    "device_id": self.device, "tool": "fs_write", "intent": "write",
                    "args": {"path": name, "content": content}
                }),
            )
            .await?;
        ensure!(
            pending["error_code"] == "needs_approval",
            "write did not pause: {pending}"
        );
        let expires_at = pending["expires_at"]
            .as_i64()
            .context("missing expires_at")?;
        ensure!(
            expires_at == submitted_at + 600_000,
            "unexpected approval TTL"
        );
        ensure!(!file.try_exists()?, "paused write touched the file");
        Ok(Submitted {
            request: field(&pending, "request_id")?.into(),
            call: field(&pending, "call_id")?.into(),
            digest: field(&pending, "args_digest")?.into(),
            expires_at,
            file,
        })
    }

    /// Owner admission is fail-fast and refuses before any store work, so a
    /// 503 decision is sent again; every other status is returned as is.
    pub(super) fn decide(
        &self,
        call: &Submitted,
        decision: &str,
    ) -> impl Future<Output = Result<Response>> + Send + 'static {
        let request = self
            .owner
            .post(&format!("/v1/approvals/{}/decision", call.request))
            .json(&json!({
                "request_id": call.request, "args_digest": call.digest, "decision": decision
            }));
        async move {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
            loop {
                let response = request
                    .try_clone()
                    .context("decision request not replayable")?
                    .send()
                    .await?;
                if response.status() != StatusCode::SERVICE_UNAVAILABLE
                    || tokio::time::Instant::now() >= deadline
                {
                    return Ok(response);
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
    }

    pub(super) async fn task(&self, call: &Submitted) -> Result<Value> {
        self.tool("get_task", json!({"request_id": call.request}))
            .await
    }

    pub(super) async fn detail(&self, call: &Submitted) -> Result<Value> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        loop {
            let response = self
                .owner
                .get(&format!("/v1/approvals/{}", call.request))
                .send()
                .await?;
            if response.status() == StatusCode::SERVICE_UNAVAILABLE {
                ensure!(
                    tokio::time::Instant::now() < deadline,
                    "owner approval detail stayed busy"
                );
                tokio::time::sleep(Duration::from_millis(25)).await;
                continue;
            }
            ensure!(
                response.status() == StatusCode::OK,
                "owner approval detail: {}",
                response.status()
            );
            return Ok(response.json().await?);
        }
    }

    /// Polls until the owner detail leaves `from`.
    pub(super) async fn settled(&self, call: &Submitted, from: &[&str]) -> Result<Value> {
        self.settled_within(call, from, Duration::from_secs(20))
            .await
    }

    pub(super) async fn settled_within(
        &self,
        call: &Submitted,
        from: &[&str],
        within: Duration,
    ) -> Result<Value> {
        let deadline = tokio::time::Instant::now() + within;
        loop {
            // Owner admission is fail-fast too; a 503 only means poll again.
            let response = self
                .owner
                .get(&format!("/v1/approvals/{}", call.request))
                .send()
                .await?;
            if response.status() == StatusCode::SERVICE_UNAVAILABLE {
                ensure!(
                    tokio::time::Instant::now() < deadline,
                    "owner detail stayed busy"
                );
                tokio::time::sleep(Duration::from_millis(25)).await;
                continue;
            }
            ensure!(
                response.status() == StatusCode::OK,
                "owner approval detail: {}",
                response.status()
            );
            let detail: Value = response.json().await?;
            if !from.iter().any(|state| detail["state"] == *state) {
                return Ok(detail);
            }
            ensure!(
                tokio::time::Instant::now() < deadline,
                "approval stayed {}",
                detail["state"]
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    pub(super) async fn tool(&self, name: &str, arguments: Value) -> Result<Value> {
        let result: Value = expect_status(
            self.owner
                .direct(reqwest::Method::POST, "/mcp")
                .bearer_auth(&self.access)
                .json(&json!({
                    "jsonrpc": "2.0", "id": "a17", "method": "tools/call",
                    "params": {"name": name, "arguments": arguments}
                })),
            200,
            "MCP tool call",
        )
        .await?
        .json()
        .await?;
        let text = field(&result["result"]["content"][0], "text")
            .with_context(|| format!("MCP {name} missing result"))?;
        Ok(serde_json::from_str(text)?)
    }

    pub(super) fn gateway_events(&self) -> Result<Vec<Value>> {
        events(&self.root.path().join("gateway/owner-audit.jsonl"))
    }

    pub(super) fn daemon_events(&self) -> Result<Vec<Value>> {
        events(&self.data.join("owner-wss-audit/events.jsonl"))
    }

    pub(super) fn ledger(&self) -> PathBuf {
        self.data.join("execution-ledger/history.jsonl")
    }

    pub(super) async fn shutdown(mut self) -> Result<()> {
        if self.daemon.is_some() {
            self.stop_daemon().await?;
        }
        if let Some(gateway) = self.gateway.take() {
            gateway.stop(&self.proxy).await?;
        }
        Ok(())
    }
}

pub(super) struct OwnerSession {
    pub(super) client: Client,
    origin: String,
    host: String,
    base: String,
    password: String,
    cookie: String,
    csrf: String,
}

impl OwnerSession {
    async fn provision(gateway: &Gateway, client: Client) -> Result<Self> {
        let app = &gateway.app;
        let setup = format!("{}/setup", app.setup_origin);
        let password = hex::encode(rand::random::<[u8; 32]>());
        let page = expect_status(client.get(&setup), 200, "setup form")
            .await?
            .text()
            .await?;
        expect_status(
            client
                .post(&setup)
                .header("origin", &app.setup_origin)
                .form(&[
                    ("challenge", hidden(&page, "challenge").as_str()),
                    ("csrf", hidden(&page, "csrf").as_str()),
                    ("password", &password),
                    ("confirm", &password),
                ]),
            201,
            "provision owner",
        )
        .await?;
        let host = url::Url::parse(&app.origin)?;
        Ok(Self {
            client,
            origin: app.origin.clone(),
            host: format!(
                "{}:{}",
                host.host_str().context("origin host")?,
                host.port().context("origin port")?
            ),
            base: format!("https://{}", gateway.public),
            password,
            cookie: String::new(),
            csrf: String::new(),
        })
    }

    async fn login(&mut self) -> Result<()> {
        let reply = expect_status(
            self.direct(reqwest::Method::GET, "/owner/login"),
            200,
            "login form",
        )
        .await?;
        let pre = session_cookie(&reply, LOGIN_COOKIE)?;
        let page = reply.text().await?;
        let reply = expect_status(
            self.direct(reqwest::Method::POST, "/owner/login")
                .header("origin", &self.origin)
                .header("cookie", pre)
                .form(&[
                    ("csrf", hidden(&page, "csrf").as_str()),
                    ("password", &self.password),
                ]),
            303,
            "owner login",
        )
        .await?;
        self.cookie = session_cookie(&reply, OWNER_COOKIE)?;
        let page = expect_status(self.get("/owner"), 200, "owner account")
            .await?
            .text()
            .await?;
        self.csrf = hidden(&page, "csrf");
        Ok(())
    }

    /// To the current gateway listener, bypassing the fault proxy.
    fn direct(&self, method: reqwest::Method, path: &str) -> RequestBuilder {
        self.client
            .request(method, format!("{}{path}", self.base))
            .header("host", &self.host)
    }

    pub(super) fn post(&self, path: &str) -> RequestBuilder {
        self.direct(reqwest::Method::POST, path)
            .header("origin", &self.origin)
            .header("cookie", &self.cookie)
            .header("x-csrf-token", &self.csrf)
    }

    fn get(&self, path: &str) -> RequestBuilder {
        self.direct(reqwest::Method::GET, path)
            .header("cookie", &self.cookie)
    }

    async fn authorize_write(&self, device: &str) -> Result<String> {
        expect_status(
            self.post("/v1/oauth/clients").json(&json!({
                "client_id": CLIENT_ID, "client_name": "A-17 fixture", "redirect_uris": [REDIRECT]
            })),
            200,
            "register fixture MCP client",
        )
        .await?;
        let resource = format!("{}/mcp", self.origin);
        let verifier = hex::encode(rand::random::<[u8; 32]>());
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let state = hex::encode(rand::random::<[u8; 16]>());
        let page = expect_status(
            self.get("/oauth/authorize").query(&[
                ("response_type", "code"),
                ("client_id", CLIENT_ID),
                ("redirect_uri", REDIRECT),
                ("resource", &resource),
                ("scope", "fintether.device"),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
                ("state", &state),
            ]),
            200,
            "OAuth consent form",
        )
        .await?
        .text()
        .await?;
        let consent = expect_status(
            self.post("/oauth/consent").form(&[
                ("csrf", self.csrf.as_str()),
                ("request_id", hidden(&page, "request_id").as_str()),
                ("device_id", device),
                ("scope", "fs_write"),
                ("decision", "approve"),
            ]),
            303,
            "grant write scope",
        )
        .await?;
        let location = consent
            .headers()
            .get("location")
            .context("missing OAuth redirect")?;
        let mut redirect = url::Url::parse(location.to_str()?)
            .map_err(|_| anyhow::anyhow!("invalid OAuth redirect"))?;
        let fields: std::collections::HashMap<_, _> = redirect.query_pairs().into_owned().collect();
        redirect.set_query(None);
        ensure!(redirect.as_str() == REDIRECT, "wrong OAuth callback");
        ensure!(fields.get("state") == Some(&state), "wrong OAuth state");
        ensure!(
            fields.get("iss") == Some(&self.origin),
            "wrong OAuth issuer"
        );
        let code = fields.get("code").context("missing OAuth code")?;
        let token: Value = expect_status(
            self.direct(reqwest::Method::POST, "/oauth/token").form(&[
                ("grant_type", "authorization_code"),
                ("client_id", CLIENT_ID),
                ("resource", &resource),
                ("code", code),
                ("code_verifier", &verifier),
                ("redirect_uri", REDIRECT),
            ]),
            200,
            "exchange authorization code",
        )
        .await?
        .json()
        .await?;
        Ok(field(&token, "access_token")?.to_owned())
    }
}

pub(super) async fn expect_status(
    request: RequestBuilder,
    status: u16,
    stage: &str,
) -> Result<Response> {
    let response = request
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("{stage}: request failed"))?;
    ensure!(
        response.status() == status,
        "{stage}: expected HTTP {status}, got {}",
        response.status()
    );
    Ok(response)
}

pub(super) fn expect(response: Response, status: u16, stage: &str) -> Result<Response> {
    ensure!(
        response.status() == status,
        "{stage}: expected HTTP {status}, got {}",
        response.status()
    );
    Ok(response)
}

fn session_cookie(response: &Response, name: &str) -> Result<String> {
    response
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|header| header.to_str().ok())
        .filter_map(|value| value.split(';').next())
        .find(|pair| pair.split_once('=').is_some_and(|(key, _)| key == name))
        .map(str::to_owned)
        .with_context(|| format!("missing {name} session cookie"))
}

pub(super) fn field<'a>(value: &'a Value, name: &str) -> Result<&'a str> {
    value[name]
        .as_str()
        .with_context(|| format!("missing {name}"))
}

fn events(path: &Path) -> Result<Vec<Value>> {
    ensure!(
        fintether_audit::verify_chain(path)?.ok,
        "audit chain failed"
    );
    Ok(fs::read_to_string(path)?
        .lines()
        .map(serde_json::from_str)
        .collect::<serde_json::Result<_>>()?)
}
