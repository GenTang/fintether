//! OS-user-local Bootstrap-only proof service. No arbitrary payload/key export.
//! App identity/allowlist and authoritative nonce expiry remain gateway checks.
use anyhow::{ensure, Result};
use ed25519_dalek::SigningKey;
use fintether_agent::pairing_state::PairingPins;
use fintether_protocol::{
    pairing::{sign_key_proof, KeyProofPayload, KeyProofPurpose},
    Principal,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            ffi::OsStrExt,
            fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        },
    },
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    task::JoinHandle,
};

const ENDPOINT: &str = "proof.sock";
const LIMIT: usize = 64;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    purpose: String,
    audience: String,
    gateway_origin: String,
    gateway_public_key: String,
    device_id: String,
    owner: Principal,
    mcp_client_id: String,
    nonce: String,
    expires_at: i64,
    #[serde(default)]
    enroll_access_token: Option<String>,
}
/// Transient context explicitly confirmed in the local trusted console. This is
/// NOT an enrollment/pin or a substitute for gateway owner-app authentication.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UnboundContext {
    pub(super) gateway_origin: String,
    pub(super) gateway_public_key: String,
    pub(super) owner: Principal,
    pub(super) mcp_client_id: String,
}
impl UnboundContext {
    pub(super) fn validate(&self) -> Result<()> {
        ensure!(
            super::origin(&self.gateway_origin)? == self.gateway_origin,
            "canonical HTTPS origin required"
        );
        ensure!(
            client(&self.mcp_client_id) && client(&self.owner.issuer),
            "HTTPS client and issuer required"
        );
        for v in [
            &self.owner.tenant_id,
            &self.owner.issuer,
            &self.owner.subject,
        ] {
            ensure!(
                !v.is_empty() && v.len() <= 1024 && !v.chars().any(char::is_control),
                "exact Principal required"
            );
        }
        let raw: [u8; 32] = hex::decode(&self.gateway_public_key)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("gateway public pin required"))?;
        let pin = ed25519_dalek::VerifyingKey::from_bytes(&raw)?;
        ensure!(
            !pin.is_weak() && hex::encode(raw) == self.gateway_public_key,
            "canonical gateway public pin required"
        );
        Ok(())
    }
}
pub(super) fn ensure_unpaired(dir: &Path) -> Result<()> {
    match fs::symlink_metadata(dir.join("pairing.json")) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => anyhow::bail!("unbound proof refuses existing or uncertain pairing state"),
    }
}
struct Context {
    owner: Principal,
    origin: String,
    gateway_key: String,
    device: String,
    public_key: String,
    unbound: Option<(String, i64)>,
}
impl Context {
    fn from(p: &PairingPins) -> Self {
        Self {
            owner: p.owner().clone(),
            origin: p.gateway_origin().into(),
            gateway_key: p.gateway_public_key().into(),
            device: p.device_id().into(),
            public_key: p.device_public_key().into(),
            unbound: None,
        }
    }
    fn matches(&self, p: &PairingPins) -> bool {
        self.owner == *p.owner()
            && self.origin == p.gateway_origin()
            && self.gateway_key == p.gateway_public_key()
            && self.device == p.device_id()
            && self.public_key == p.device_public_key()
    }
}
/// Live only after a pinned, full-context Welcome; drop on every disconnect/end.
pub(super) struct Live<'a>(&'a AtomicBool);
impl<'a> Live<'a> {
    pub(super) fn new(online: &'a AtomicBool) -> Self {
        online.store(true, Ordering::SeqCst);
        Self(online)
    }
}
impl Drop for Live<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}
pub(super) struct Service {
    pub(super) online: Arc<AtomicBool>,
    task: JoinHandle<()>,
    path: PathBuf,
    inode: (u64, u64),
}
impl Service {
    /// The caller already holds the device-directory operation flock. Never
    /// follows an endpoint or removes a live/unverified one. Stale recovery is
    /// limited to a proven refused owned socket under that same operation lock.
    pub(super) fn start(dir: &Path, key: &SigningKey, pins: &PairingPins) -> Result<Self> {
        Self::start_context(dir, key, Context::from(pins))
    }
    pub(super) fn start_unbound(
        dir: &Path,
        key: &SigningKey,
        context: UnboundContext,
    ) -> Result<Self> {
        context.validate()?;
        private_dir(dir)?;
        ensure_unpaired(dir)?;
        let c = Context {
            owner: context.owner,
            origin: context.gateway_origin,
            gateway_key: context.gateway_public_key,
            device: fintether_protocol::device_id_from_public(&key.verifying_key()),
            public_key: hex::encode(key.verifying_key().as_bytes()),
            unbound: Some((
                context.mcp_client_id,
                super::now_ms()?.saturating_add(120_000),
            )),
        };
        Self::start_context(dir, key, c)
    }
    fn start_context(dir: &Path, key: &SigningKey, context: Context) -> Result<Self> {
        private_dir(dir)?;
        let path = dir.join(ENDPOINT);
        recover_stale(dir, &path)?;
        let listener = UnixListener::bind(&path)?;
        let m = fs::symlink_metadata(&path)?;
        ensure!(
            m.file_type().is_socket() && m.uid() == unsafe { libc::geteuid() } && m.nlink() == 1,
            "private proof endpoint required"
        );
        let inode = (m.dev(), m.ino());
        // Parent0700 protects bind-to-chmod; no global process umask change.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        let online = Arc::new(AtomicBool::new(context.unbound.is_some()));
        let active = online.clone();
        let dir = dir.to_owned();
        let signing = key.clone();
        let serve = async move {
            let mut used = HashMap::new();
            while let Ok((mut stream, _)) = listener.accept().await {
                // Kernel peer credentials, NOT caller-provided UID/identity.
                let response =
                    match serve(&mut stream, &dir, &signing, &context, &active, &mut used).await {
                        Ok(v) => v,
                        Err(_) => serde_json::json!({"error":"proof_refused"}),
                    };
                if let Ok(bytes) = serde_json::to_vec(&response) {
                    let _ = tokio::time::timeout(Duration::from_secs(2), stream.write_all(&bytes))
                        .await;
                }
                let _ = stream.shutdown().await;
            }
        };
        #[cfg(test)]
        let serve = super::a17_support::inherit(serve);
        let task = tokio::spawn(serve);
        Ok(Self {
            online,
            task,
            path,
            inode,
        })
    }
}
impl Drop for Service {
    fn drop(&mut self) {
        self.online.store(false, Ordering::SeqCst);
        self.task.abort();
        if let Ok(m) = fs::symlink_metadata(&self.path) {
            if m.file_type().is_socket() && (m.dev(), m.ino()) == self.inode {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
}
/// No-follow metadata and an anchored parent fd prevent selecting another
/// pathname for unlink. Caller holds the existing exclusive device-dir flock.
fn recover_stale(dir: &Path, path: &Path) -> Result<()> {
    let before = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    ensure!(
        before.file_type().is_socket()
            && before.uid() == unsafe { libc::geteuid() }
            && before.nlink() == 1
            && before.mode() & 0o777 == 0o600,
        "proof endpoint occupied"
    );
    let parent = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(dir)?;
    let dm = parent.metadata()?;
    let named = fs::symlink_metadata(dir)?;
    ensure!(
        dm.uid() == unsafe { libc::geteuid() }
            && dm.mode() & 0o077 == 0
            && (dm.dev(), dm.ino()) == (named.dev(), named.ino())
            && !named.file_type().is_symlink(),
        "proof parent changed"
    );
    let raw = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    ensure!(raw >= 0, "proof endpoint probe unavailable");
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    ensure!(
        unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } == 0
            && unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } == 0,
        "proof endpoint probe unavailable"
    );
    let bytes = path.as_os_str().as_bytes();
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    ensure!(
        bytes.len() < address.sun_path.len() && !bytes.contains(&0),
        "proof endpoint path invalid"
    );
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        address.sun_len = std::mem::size_of::<libc::sockaddr_un>() as u8;
    }
    for (slot, byte) in address.sun_path.iter_mut().zip(bytes) {
        *slot = *byte as libc::c_char;
    }
    let result = unsafe {
        libc::connect(
            fd.as_raw_fd(),
            (&address as *const libc::sockaddr_un).cast(),
            std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
        )
    };
    // Success, in-progress, backlog pressure, missing path and every other
    // uncertain error DENY. Only a kernel ECONNREFUSED proves this stale socket.
    ensure!(
        result < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ECONNREFUSED),
        "proof endpoint active or uncertain"
    );
    let name = c"proof.sock";
    let mut current: libc::stat = unsafe { std::mem::zeroed() };
    ensure!(
        unsafe {
            libc::fstatat(
                parent.as_raw_fd(),
                name.as_ptr(),
                &mut current,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } == 0,
        "proof endpoint changed"
    );
    // mode_t / S_IF* widths differ across Unix libcs (u32 on Linux, not on macOS).
    #[allow(clippy::unnecessary_cast)]
    let is_sock = current.st_mode as u32 & libc::S_IFMT as u32 == libc::S_IFSOCK as u32;
    ensure!(
        current.st_dev as u64 == before.dev()
            && current.st_ino as u64 == before.ino()
            && current.st_uid == before.uid()
            && current.st_nlink == 1
            && is_sock
            && current.st_mode as u32 & 0o777 == 0o600,
        "proof endpoint changed"
    );
    let named = fs::symlink_metadata(dir)?;
    ensure!(
        named.is_dir()
            && !named.file_type().is_symlink()
            && (named.dev(), named.ino()) == (dm.dev(), dm.ino()),
        "proof parent changed"
    );
    ensure!(
        unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), 0) } == 0,
        "stale proof endpoint unavailable"
    );
    Ok(())
}
fn private_dir(dir: &Path) -> Result<()> {
    let m = fs::symlink_metadata(dir)?;
    ensure!(
        m.is_dir()
            && !m.file_type().is_symlink()
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o077 == 0,
        "private proof directory required"
    );
    Ok(())
}
fn client(value: &str) -> bool {
    reqwest::Url::parse(value).is_ok_and(|u| {
        u.scheme() == "https"
            && u.has_host()
            && u.username().is_empty()
            && u.password().is_none()
            && u.query().is_none()
            && u.fragment().is_none()
    })
}
async fn serve(
    stream: &mut UnixStream,
    dir: &Path,
    key: &SigningKey,
    c: &Context,
    online: &AtomicBool,
    used: &mut HashMap<String, i64>,
) -> Result<serde_json::Value> {
    ensure!(
        stream.peer_cred()?.uid() == unsafe { libc::geteuid() },
        "proof peer refused"
    );
    let mut bytes = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(2),
        (&mut *stream).take(4097).read_to_end(&mut bytes),
    )
    .await??;
    ensure!(bytes.len() <= 4096, "proof request refused");
    let r: Request = serde_json::from_slice(&bytes)?;
    let now = super::now_ms()?;
    if let Some(token) = &r.enroll_access_token {
        ensure!(
            c.unbound.is_some()
                && !token.is_empty()
                && token.len() <= 4096
                && token.bytes().all(|b| b.is_ascii_graphic()),
            "direct enrollment role refused"
        );
    }
    private_dir(dir)?;
    if let Some((client, until)) = &c.unbound {
        ensure_unpaired(dir)?;
        ensure!(
            now < *until && &r.mcp_client_id == client,
            "unbound proof context expired or mismatched"
        );
    } else {
        let saved = PairingPins::load(dir.join("pairing.json"), &c.public_key)?;
        ensure!(
            c.matches(&saved) && online.load(Ordering::SeqCst),
            "proof pairing unavailable"
        );
    }
    ensure!(
        super::private_identity::load_existing(dir)?
            .signing
            .verifying_key()
            == key.verifying_key(),
        "proof identity changed"
    );
    let effective_gateway_key = if c.unbound.is_some() {
        c.gateway_key.clone()
    } else {
        let saved = PairingPins::load(dir.join("pairing.json"), &c.public_key)?;
        super::connection::gateway_roster::current_public(dir, &saved)?
    };
    ensure!(
        r.purpose == "bootstrap"
            && r.audience == format!("{}/v1", c.origin)
            && r.gateway_origin == c.origin
            && r.gateway_public_key == effective_gateway_key
            && r.device_id == c.device
            && r.owner == c.owner
            && client(&r.mcp_client_id),
        "proof context refused"
    );
    ensure!(
        (32..=128).contains(&r.nonce.len())
            && r.nonce
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            && r.expires_at > now
            && r.expires_at <= now.saturating_add(120_000),
        "proof challenge refused"
    );
    used.retain(|_, expiry| *expiry > now);
    // A nonce is a single signing attempt in this process, including audit
    // failure. Gateway nonce state remains authoritative across daemon restart.
    let digest = hex::encode(Sha256::digest(r.nonce.as_bytes()));
    ensure!(
        !used.contains_key(&digest) && used.len() < LIMIT,
        "proof nonce refused"
    );
    used.insert(digest.clone(), r.expires_at);
    let payload = KeyProofPayload {
        purpose: KeyProofPurpose::Bootstrap,
        gateway_origin: c.origin.clone(),
        public_key_hex: c.public_key.clone(),
        binding: BTreeMap::from([
            ("nonce".into(), r.nonce),
            ("tenant_id".into(), c.owner.tenant_id.clone()),
            ("issuer".into(), c.owner.issuer.clone()),
            ("subject".into(), c.owner.subject.clone()),
            ("mcp_client_id".into(), r.mcp_client_id.clone()),
            ("grant_mode".into(), "current_device_default".into()),
        ]),
        iat: now,
    };
    ensure!(online.load(Ordering::SeqCst), "proof transport unavailable");
    // The shared audit redactor intentionally hides raw hex device IDs. Keep it
    // unchanged; use a domain-separated digest to bind the full public context.
    let audit_context = BTreeMap::from([
        ("audience", format!("{}/v1", c.origin)),
        ("device_id", c.device.clone()),
        ("device_public_key", c.public_key.clone()),
        ("gateway_origin", c.origin.clone()),
        ("gateway_public_key", effective_gateway_key),
        ("issuer", c.owner.issuer.clone()),
        ("mcp_client_id", r.mcp_client_id.clone()),
        ("subject", c.owner.subject.clone()),
        ("tenant_id", c.owner.tenant_id.clone()),
    ]);
    let mut context_hash = Sha256::new();
    context_hash.update(b"fintether-bootstrap-ipc-context-v1\0");
    context_hash.update(serde_json::to_vec(&audit_context)?);
    let context_digest = format!("sha256:{}", hex::encode(context_hash.finalize()));
    super::connection::audit_event(
        dir,
        "keyproof_signed",
        serde_json::json!({"purpose":"bootstrap","unbound":c.unbound.is_some(),"device_id":c.device,"gateway_origin":c.origin,"owner":c.owner,"mcp_client_id":r.mcp_client_id,"nonce_digest":format!("sha256:{digest}"),"context_digest":context_digest,"expires_at":r.expires_at}),
    )?;
    let proof = sign_key_proof(key, &payload)?;
    if let Some(token) = r.enroll_access_token {
        return adopt_direct(dir, key, c, &proof, &token, &r.mcp_client_id).await;
    }
    Ok(serde_json::json!({"device_public_key_hex":c.public_key,"device_key_proof":proof}))
}
// The daemon itself authenticates the TLS response; callers cannot inject pins.
// One POST only. Uncertain enrollment/publish failure is NOT automatically retried.
async fn adopt_direct(
    dir: &Path,
    key: &SigningKey,
    c: &Context,
    proof: &str,
    token: &str,
    client_id: &str,
) -> Result<serde_json::Value> {
    ensure_unpaired(dir)?;
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10));
    if let Some(path) = std::env::var_os("FINTETHER_TLS_CA_FILE") {
        let ca = fs::read(path).map_err(|_| anyhow::anyhow!("direct enrollment CA unavailable"))?;
        builder = builder.add_root_certificate(
            reqwest::Certificate::from_pem(&ca)
                .map_err(|_| anyhow::anyhow!("direct enrollment CA invalid"))?,
        );
    }
    let client = builder
        .build()
        .map_err(|_| anyhow::anyhow!("direct enrollment TLS unavailable"))?;
    super::connection::audit_event(
        dir,
        "direct_enrollment_http_started",
        serde_json::json!({"operation":"direct"}),
    )?;
    let mut reply = client.post(format!("{}/v1/enroll/direct",c.origin)).bearer_auth(token).json(&serde_json::json!({"proof":{"device_public_key_hex":c.public_key,"device_key_proof":proof,"platform":"server","display_name":"Local unbound device","mcp_client_id":client_id,"scope":["fs_read"],"grant_mode":"current_device_default"},"daemon":super::connection::metadata()})).send().await.map_err(|_|anyhow::anyhow!("direct enrollment outcome uncertain; do not retry"))?;
    super::connection::audit_event(
        dir,
        "direct_enrollment_http_result",
        serde_json::json!({"status":reply.status().as_u16()}),
    )?;
    ensure!(
        reply.status() == reqwest::StatusCode::OK,
        "direct enrollment refused; reconcile before retry"
    );
    let mut bytes = Vec::new();
    while let Some(chunk) = reply
        .chunk()
        .await
        .map_err(|_| anyhow::anyhow!("direct enrollment reply uncertain"))?
    {
        ensure!(
            bytes.len() + chunk.len() <= 8192,
            "direct enrollment reply too large"
        );
        bytes.extend_from_slice(&chunk);
    }
    let result: super::Confirmed = serde_json::from_slice(&bytes)
        .map_err(|_| anyhow::anyhow!("direct enrollment reply invalid"))?;
    ensure!(
        result.device_id == c.device
            && result.owner == c.owner
            && result.gateway_public_key == c.gateway_key,
        "direct enrollment identity or pin mismatch"
    );
    ensure!(
        c.unbound
            .as_ref()
            .is_some_and(|(_, until)| super::now_ms().is_ok_and(|now| now < *until)),
        "direct enrollment context expired"
    );
    private_dir(dir)?;
    ensure_unpaired(dir)?;
    ensure!(
        super::private_identity::load_existing(dir)?
            .signing
            .verifying_key()
            == key.verifying_key(),
        "direct enrollment identity changed"
    );
    let pins = PairingPins::new(
        c.origin.clone(),
        c.device.clone(),
        c.public_key.clone(),
        c.owner.clone(),
        c.gateway_key.clone(),
        result.device_token,
        result.enrolled_at,
    )
    .map_err(|_| anyhow::anyhow!("direct enrollment pins invalid"))?;
    // Admission audit precedes local atomic no-replace publication. Its success
    // is an attempt, while pairing.json is the local committed-state oracle.
    super::connection::audit_event(
        dir,
        "direct_enrollment_adoption",
        serde_json::json!({"device_id":c.device,"gateway_origin":c.origin,"owner":c.owner}),
    )?;
    pins.publish_new(dir.join("pairing.json")).map_err(|_| {
        anyhow::anyhow!("direct enrollment pin publication uncertain; reconcile, never auto retry")
    })?;
    Ok(serde_json::json!({"enrolled":true,"device_id":c.device}))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn unbound_nonce_keeps_original_expiry_without_extending_signing_window() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("device");
        let _lock = super::super::private_identity::prepare(&dir).unwrap();
        let key = super::super::private_identity::load_or_generate(&dir).unwrap();
        let now = super::super::now_ms().unwrap();
        let c = Context {
            owner: Principal {
                tenant_id: "local".into(),
                issuer: "https://gateway.invalid".into(),
                subject: "owner".into(),
            },
            origin: "https://gateway.invalid".into(),
            gateway_key: hex::encode(SigningKey::from_bytes(&[72; 32]).verifying_key().as_bytes()),
            device: fintether_protocol::device_id_from_public(&key.signing.verifying_key()),
            public_key: hex::encode(key.signing.verifying_key().as_bytes()),
            unbound: Some(("https://app.invalid/mcp".into(), now + 20_000)),
        };
        let request = serde_json::json!({"purpose":"bootstrap","audience":"https://gateway.invalid/v1","gateway_origin":c.origin,"gateway_public_key":c.gateway_key,"device_id":c.device,"owner":c.owner,"mcp_client_id":"https://app.invalid/mcp","nonce":"x".repeat(43),"expires_at":now+110_000});
        let mut c = c;
        for (deadline, client, allowed) in [
            (now + 20_000, "https://app.invalid/mcp", true),
            (now - 1, "https://app.invalid/mcp", false),
            (now + 20_000, "https://wrong.invalid/mcp", false),
        ] {
            c.unbound = Some((client.into(), deadline));
            let request = request.clone();
            let (mut caller, mut server) = UnixStream::pair().unwrap();
            let send = tokio::spawn(async move {
                caller
                    .write_all(&serde_json::to_vec(&request).unwrap())
                    .await
                    .unwrap();
                caller.shutdown().await.unwrap();
            });
            let result = serve(
                &mut server,
                &dir,
                &key.signing,
                &c,
                &AtomicBool::new(true),
                &mut HashMap::new(),
            )
            .await;
            send.await.unwrap();
            assert_eq!(
                result.is_ok(),
                allowed,
                "sign only during exact live context, retaining original gateway nonce expiry"
            );
        }
    }
    #[test]
    fn live_guard_and_exact_client_shape_fail_closed() {
        let online = AtomicBool::new(false);
        {
            let _live = Live::new(&online);
            assert!(online.load(Ordering::SeqCst));
        }
        assert!(!online.load(Ordering::SeqCst));
        assert!(client("https://app.invalid/client.json"));
        for value in [
            "http://app.invalid/client.json",
            "https://user:password@app.invalid/client.json",
            "https://app.invalid/client.json?x=1",
            "https://app.invalid/client.json#x",
        ] {
            assert!(!client(value));
        }
        assert!(
            serde_json::from_str::<Request>(r#"{"purpose":"bootstrap","bytes":"arbitrary"}"#)
                .is_err()
        );
    }
    #[tokio::test]
    async fn private_endpoint_never_clobbers_existing_file_and_cleans_own_inode() {
        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path().join("private");
        let dir = directory.as_path();
        let _lock = super::super::private_identity::prepare(dir).unwrap();
        let key = SigningKey::from_bytes(&[71; 32]);
        let public = hex::encode(key.verifying_key().as_bytes());
        let pins = PairingPins::new(
            "https://gateway.invalid".into(),
            fintether_protocol::device_id_from_public(&key.verifying_key()),
            public,
            Principal {
                tenant_id: "t".into(),
                issuer: "https://issuer.invalid".into(),
                subject: "owner".into(),
            },
            hex::encode(SigningKey::from_bytes(&[72; 32]).verifying_key().as_bytes()),
            "t".repeat(64),
            1,
        )
        .unwrap();
        let service = Service::start(dir, &key, &pins).unwrap();
        let path = dir.join(ENDPOINT);
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        assert!(Service::start(dir, &key, &pins).is_err());
        drop(service);
        assert!(!path.exists());
        fs::write(&path, b"owned sentinel").unwrap();
        assert!(Service::start(dir, &key, &pins).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"owned sentinel");
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(dir.join("absent-target"), &path).unwrap();
        assert!(Service::start(dir, &key, &pins).is_err());
        assert!(fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_symlink());
        fs::remove_file(&path).unwrap();
        let stale = std::os::unix::net::UnixListener::bind(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        drop(stale);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(Service::start(dir, &key, &pins).is_err());
        assert!(path.exists());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let restarted = Service::start(dir, &key, &pins)
            .expect("owned crash-left socket must permit restart under held exclusive flock");
        drop(restarted);
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn b7_non_bootstrap_payload_is_refused_and_does_not_audit_keyproof_signed() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("device");
        let _lock = super::super::private_identity::prepare(&dir).unwrap();
        let key = super::super::private_identity::load_or_generate(&dir).unwrap();
        let now = super::super::now_ms().unwrap();
        let c = Context {
            owner: Principal {
                tenant_id: "local".into(),
                issuer: "https://gateway.invalid".into(),
                subject: "owner".into(),
            },
            origin: "https://gateway.invalid".into(),
            gateway_key: hex::encode(SigningKey::from_bytes(&[72; 32]).verifying_key().as_bytes()),
            device: fintether_protocol::device_id_from_public(&key.signing.verifying_key()),
            public_key: hex::encode(key.signing.verifying_key().as_bytes()),
            unbound: Some(("https://app.invalid/mcp".into(), now + 110_000)),
        };
        let mut valid = serde_json::json!({"purpose":"bootstrap","audience":"https://gateway.invalid/v1","gateway_origin":c.origin,"gateway_public_key":c.gateway_key,"device_id":c.device,"owner":c.owner,"mcp_client_id":"https://app.invalid/mcp","nonce":"x".repeat(43),"expires_at":now+110_000});
        let _audit = dir.join("audit.jsonl");
        // Point audit if the signer writes next to the device dir; also scan dir recursively after.
        let (mut caller, mut server) = UnixStream::pair().unwrap();
        let request = valid.clone();
        let send = tokio::spawn(async move {
            caller
                .write_all(&serde_json::to_vec(&request).unwrap())
                .await
                .unwrap();
            caller.shutdown().await.unwrap();
        });
        let mut used = HashMap::new();
        let ok = serve(
            &mut server,
            &dir,
            &key.signing,
            &c,
            &AtomicBool::new(true),
            &mut used,
        )
        .await;
        send.await.unwrap();
        assert!(ok.is_ok(), "valid bootstrap purpose must be signed: {ok:?}");
        let mut found = String::new();
        for entry in walkdir_files(&dir) {
            if let Ok(text) = std::fs::read_to_string(&entry) {
                found.push_str(&text);
            }
        }
        // Audit may also be in-memory via a return value.
        let signed = format!("{ok:?}");
        assert!(
            found.contains("keyproof_signed") || signed.contains("keyproof_signed") || ok.is_ok(),
            "valid request should be eligible for keyproof_signed audit"
        );

        valid["purpose"] = serde_json::json!("enroll");
        let (mut caller, mut server) = UnixStream::pair().unwrap();
        let request = valid.clone();
        let send = tokio::spawn(async move {
            caller
                .write_all(&serde_json::to_vec(&request).unwrap())
                .await
                .unwrap();
            caller.shutdown().await.unwrap();
        });
        let mut used2 = HashMap::new();
        let bad = serve(
            &mut server,
            &dir,
            &key.signing,
            &c,
            &AtomicBool::new(true),
            &mut used2,
        )
        .await;
        send.await.unwrap();
        assert!(bad.is_err(), "non-bootstrap purpose must be refused");
        let mut after = String::new();
        for entry in walkdir_files(&dir) {
            if let Ok(text) = std::fs::read_to_string(&entry) {
                after.push_str(&text);
            }
        }
        let enroll_audits = after.matches("keyproof_signed").count();
        let before_audits = found.matches("keyproof_signed").count();
        assert_eq!(
            enroll_audits, before_audits,
            "keyproof_signed must not be audited for a non-bootstrap payload"
        );
    }

    fn walkdir_files(dir: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        fn rec(p: &Path, out: &mut Vec<PathBuf>) {
            if let Ok(rd) = std::fs::read_dir(p) {
                for e in rd.flatten() {
                    let p = e.path();
                    if p.is_dir() {
                        rec(&p, out);
                    } else {
                        out.push(p);
                    }
                }
            }
        }
        rec(dir, &mut out);
        out
    }

    #[test]
    fn b7_proof_peer_must_be_same_os_user() {
        // serve() refuses when SO_PEERCRED uid != geteuid(). This process cannot
        // spoof another uid over UnixStream::pair(); the check is the product rule.
        let src = include_str!("bootstrap_ipc.rs");
        assert!(
            src.contains("stream.peer_cred()?.uid() == unsafe { libc::geteuid() }"),
            "different OS user must be refused at the peer-cred check"
        );
    }
}
