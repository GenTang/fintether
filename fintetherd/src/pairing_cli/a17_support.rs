//! Test-only daemon fixture. No environment settings or process-wide overrides.

use super::{
    normalize_pairing_code, pairing_code_hash, private_identity, proof, Confirmed, KeyProofPurpose,
    PairConfirmRequest, PairEnrollRequest, PairPlatform, PairingPins, Pending,
};
use anyhow::{ensure, Context, Result};
use rustls::pki_types::CertificateDer;
use serde::de::DeserializeOwned;
use std::{
    cell::Cell,
    collections::BTreeMap,
    future::Future,
    marker::PhantomData,
    path::Path,
    sync::{
        atomic::{AtomicI64, Ordering},
        Arc,
    },
    time::Duration,
};

#[derive(Clone)]
pub(crate) struct SharedClock(Arc<AtomicI64>);

impl SharedClock {
    pub(crate) fn new(epoch_ms: i64) -> Self {
        Self(Arc::new(AtomicI64::new(epoch_ms)))
    }

    pub(crate) fn now_ms(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }

    pub(crate) fn advance(&self, duration: Duration) -> i64 {
        let delta = i64::try_from(duration.as_millis()).expect("bounded clock advance");
        let prior = self.now_ms();
        let next = prior.checked_add(delta).expect("simulated clock overflow");
        self.0
            .compare_exchange(prior, next, Ordering::SeqCst, Ordering::SeqCst)
            .expect("the simulated clock has one driver");
        next
    }
}

#[derive(Clone)]
struct Fixture {
    clock: SharedClock,
    trust_anchor: CertificateDer<'static>,
    barrier: Option<tokio::sync::mpsc::UnboundedSender<Checkpoint>>,
}

tokio::task_local! {
    static FIXTURE: Fixture;
}

pub(crate) async fn scope<F: Future>(
    clock: SharedClock,
    trust_anchor: CertificateDer<'static>,
    future: F,
) -> F::Output {
    FIXTURE
        .scope(
            Fixture {
                clock,
                trust_anchor,
                barrier: None,
            },
            future,
        )
        .await
}

/// Like `scope`, but every execution checkpoint the daemon reaches is
/// reported to `barrier` and waits there until the driver releases it.
pub(crate) async fn observed_scope<F: Future>(
    clock: SharedClock,
    trust_anchor: CertificateDer<'static>,
    barrier: tokio::sync::mpsc::UnboundedSender<Checkpoint>,
    future: F,
) -> F::Output {
    FIXTURE
        .scope(
            Fixture {
                clock,
                trust_anchor,
                barrier: Some(barrier),
            },
            future,
        )
        .await
}

/// One execution checkpoint held by the daemon. The driver can only let it
/// continue, refuse it (which fails the execution as the existing hook does),
/// or leave it held while it stops the daemon. Dropping it refuses.
pub(crate) struct Checkpoint {
    pub(crate) stage: String,
    pub(crate) call_id: String,
    go: tokio::sync::oneshot::Sender<bool>,
}

impl Checkpoint {
    pub(crate) fn release(self) {
        let _ = self.go.send(true);
    }

    pub(crate) fn refuse(self) {
        let _ = self.go.send(false);
    }
}

/// `None` when no observed scope is installed or its driver has gone, in
/// which case the checkpoint is inert.
pub(super) fn checkpoint(
    stage: &str,
    call_id: &str,
) -> Option<tokio::sync::oneshot::Receiver<bool>> {
    let barrier = FIXTURE.try_with(|fixture| fixture.barrier.clone()).ok()??;
    let (go, wait) = tokio::sync::oneshot::channel();
    barrier
        .send(Checkpoint {
            stage: stage.into(),
            call_id: call_id.into(),
            go,
        })
        .ok()?;
    Some(wait)
}

/// A spawned IPC task does not inherit Tokio task-local state automatically.
pub(super) fn inherit<F: Future>(future: F) -> impl Future<Output = F::Output> {
    let fixture = FIXTURE.try_with(Clone::clone).ok();
    async move {
        match fixture {
            Some(fixture) => FIXTURE.scope(fixture, future).await,
            None => future.await,
        }
    }
}

thread_local! {
    static ESCAPES: Cell<Option<usize>> = const { Cell::new(None) };
}

/// Counts daemon clock and trust reads that run outside `scope` on this
/// thread and so fall back to wall time or the environment's trust store.
/// Requires a current-thread runtime, which keeps every spawned task on this
/// thread; work moved to other threads (`spawn_blocking`) is not observed.
pub(crate) struct StrictFixture(PhantomData<*const ()>);

impl StrictFixture {
    pub(crate) fn install() -> Self {
        assert_eq!(
            tokio::runtime::Handle::current().runtime_flavor(),
            tokio::runtime::RuntimeFlavor::CurrentThread,
            "strict fixture needs every task on the test thread"
        );
        ESCAPES.with(|escapes| {
            assert!(escapes.get().is_none(), "strict fixture already installed");
            escapes.set(Some(0));
        });
        Self(PhantomData)
    }

    pub(crate) fn escapes(&self) -> usize {
        ESCAPES.with(|escapes| escapes.get().unwrap_or(0))
    }
}

impl Drop for StrictFixture {
    fn drop(&mut self) {
        ESCAPES.with(|escapes| escapes.set(None));
    }
}

fn escaped() {
    ESCAPES.with(|escapes| {
        if let Some(count) = escapes.get() {
            escapes.set(Some(count + 1));
        }
    });
}

pub(super) fn now_ms() -> Option<i64> {
    let now = FIXTURE.try_with(|fixture| fixture.clock.now_ms()).ok();
    if now.is_none() {
        escaped();
    }
    now
}

pub(super) fn connector() -> Result<Option<tokio_tungstenite::Connector>> {
    let Ok(certificate) = FIXTURE.try_with(|fixture| fixture.trust_anchor.clone()) else {
        escaped();
        return Ok(None);
    };
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate)?;
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(Some(tokio_tungstenite::Connector::Rustls(Arc::new(config))))
}

/// Exercise the non-interactive parts of pairing without simulating a TTY.
/// The gateway issues both enrollment responses and the confirmed owner pin.
pub(crate) async fn pair(
    dir: &Path,
    gateway: &str,
    client: &reqwest::Client,
    code: &str,
) -> Result<String> {
    let _lock = private_identity::prepare(dir)?;
    let key = private_identity::load_or_generate(dir)?.signing;
    let public_key_hex = hex::encode(key.verifying_key().as_bytes());
    let code = normalize_pairing_code(code).map_err(|_| anyhow::anyhow!("fixture pairing code"))?;
    let code_hash =
        pairing_code_hash(&code).map_err(|_| anyhow::anyhow!("fixture pairing code hash"))?;
    let request = PairEnrollRequest {
        daemon: Some(fintether_protocol::daemon_version::DaemonBuild::pairing_development()),
        one_time_code: code,
        public_key_hex: public_key_hex.clone(),
        platform: PairPlatform::Desktop,
        display_name: None,
        device_key_proof: proof(
            &key,
            gateway,
            KeyProofPurpose::Enroll,
            BTreeMap::from([("code_hash".into(), code_hash)]),
        )?,
    };
    let pending: Pending = enrollment_response(
        client.post(format!("{gateway}/v1/enroll")).json(&request),
        "enroll",
    )
    .await?;
    ensure!(
        pending.confirm_by > super::now_ms()?,
        "fixture enrollment expired"
    );
    let confirmation = PairConfirmRequest {
        daemon: request.daemon,
        device_key_proof: proof(
            &key,
            gateway,
            KeyProofPurpose::EnrollConfirm,
            BTreeMap::from([("enrollment_id".into(), pending.enrollment_id.clone())]),
        )?,
        enrollment_id: pending.enrollment_id,
    };
    let confirmed: Confirmed = enrollment_response(
        client
            .post(format!("{gateway}/v1/enroll/confirm"))
            .json(&confirmation),
        "confirm",
    )
    .await?;
    let device = confirmed.device_id.clone();
    PairingPins::new(
        gateway.into(),
        confirmed.device_id,
        public_key_hex,
        confirmed.owner,
        confirmed.gateway_public_key,
        confirmed.device_token,
        confirmed.enrolled_at,
    )
    .map_err(|_| anyhow::anyhow!("fixture pairing pins invalid"))?
    .publish_new(dir.join("pairing.json"))?;
    Ok(device)
}

async fn enrollment_response<T: DeserializeOwned>(
    request: reqwest::RequestBuilder,
    stage: &'static str,
) -> Result<T> {
    let response = request
        .send()
        .await
        .with_context(|| format!("{stage} request"))?;
    ensure!(
        response.status() == 200,
        "{stage}: HTTP {}",
        response.status()
    );
    response
        .json()
        .await
        .with_context(|| format!("{stage} response"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_clock() -> SharedClock {
        SharedClock::new(1_000)
    }

    fn anchor() -> CertificateDer<'static> {
        CertificateDer::from(Vec::new())
    }

    #[tokio::test]
    async fn strict_fixture_counts_only_reads_that_escape_the_scope() {
        let strict = StrictFixture::install();
        let clock = fixture_clock();
        let inside = scope(clock.clone(), anchor(), async {
            let inherited = tokio::spawn(inherit(async { now_ms() })).await.unwrap();
            let detached = tokio::spawn(async { now_ms() }).await.unwrap();
            (now_ms(), inherited, detached)
        })
        .await;
        assert_eq!(inside, (Some(1_000), Some(1_000), None));
        assert_eq!(strict.escapes(), 1);
        assert!(connector().unwrap().is_none());
        assert_eq!(strict.escapes(), 2);
        drop(strict);
        assert!(now_ms().is_none());
        assert!(ESCAPES.with(Cell::get).is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[should_panic(expected = "strict fixture needs every task on the test thread")]
    async fn strict_fixture_refuses_a_multi_thread_runtime() {
        let _strict = StrictFixture::install();
    }
}
