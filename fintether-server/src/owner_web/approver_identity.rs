//! §5.5 / A-7 approver identity: verify an optional OIDC ID-token assertion
//! against one configured HTTPS integrator issuer and JWKS.
//!
//! `ApproverIdentity::verify` returns only `{issuer, subject, auth_time}`.
//! The issuer is never taken from the token. Only RS256, ES256 and EdDSA
//! are accepted; HS* and `none` are refused before any key is used.
use jsonwebtoken::jwk::{AlgorithmParameters, Jwk, JwkSet};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

const ALLOWED: &[Algorithm] = &[Algorithm::RS256, Algorithm::ES256, Algorithm::EdDSA];
const CACHE_TTL_SECS: i64 = 300;
const CACHE_CAP: usize = 32;
const BODY_LIMIT: usize = 65_536;
const AUTH_WINDOW_SECS: i64 = 900;
const FETCH_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct VerifiedApprover {
    pub(super) issuer: String,
    pub(super) subject: String,
    pub(super) auth_time: i64,
}

#[derive(Clone)]
pub(super) struct ApproverIdentity {
    issuer: String,
    jwks_uri: url::Url,
    cache: Arc<Mutex<JwksCache>>,
    fetch: Arc<dyn JwksFetch>,
}

#[derive(Default)]
struct JwksCache {
    fetched_at: Option<i64>,
    keys: BTreeMap<String, Jwk>,
}

#[async_trait::async_trait]
pub(super) trait JwksFetch: Send + Sync {
    async fn fetch(&self, uri: &url::Url) -> Result<String, Status>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Status {
    Unauthenticated,
}

impl From<Status> for hyper::StatusCode {
    fn from(s: Status) -> Self {
        match s {
            Status::Unauthenticated => hyper::StatusCode::UNAUTHORIZED,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IntegratorFile {
    issuer: String,
    jwks_uri: String,
}

#[derive(Deserialize)]
struct AssertionClaims {
    iss: String,
    sub: String,
    aud: Audience,
    azp: Option<String>,
    exp: i64,
    auth_time: Option<i64>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

impl Audience {
    fn equals(&self, client_id: &str) -> bool {
        match self {
            Self::One(s) => s == client_id,
            Self::Many(v) => v.len() == 1 && v[0] == client_id,
        }
    }
}

/// Open optional `integrator-oidc.json`. Missing file is the Standard default
/// (no integrator issuer; any assertion is rejected). A present but invalid
/// file fails startup.
pub(super) fn load(path: &Path) -> anyhow::Result<Option<Arc<ApproverIdentity>>> {
    let raw = match std::fs::read(path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => anyhow::bail!("invalid integrator OIDC configuration storage"),
    };
    anyhow::ensure!(
        raw.len() <= 16_384,
        "integrator OIDC configuration too large"
    );
    let c: IntegratorFile = serde_json::from_slice(&raw)
        .map_err(|_| anyhow::anyhow!("invalid integrator OIDC configuration"))?;
    Ok(Some(Arc::new(ApproverIdentity::from_config(
        &c.issuer,
        &c.jwks_uri,
        Arc::new(ReqwestJwks::new()?),
    )?)))
}

impl ApproverIdentity {
    pub(super) fn from_config(
        issuer: &str,
        jwks_uri: &str,
        fetch: Arc<dyn JwksFetch>,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(
            !issuer.is_empty() && issuer.len() <= 2048 && !issuer.chars().any(char::is_whitespace),
            "integrator issuer must be a non-empty token"
        );
        if let Ok(u) = url::Url::parse(issuer) {
            anyhow::ensure!(
                u.scheme() == "https"
                    && u.host_str().is_some()
                    && u.username().is_empty()
                    && u.password().is_none(),
                "integrator issuer URL must be HTTPS"
            );
        }
        Ok(Self {
            issuer: issuer.to_string(),
            jwks_uri: https_url(jwks_uri)?,
            cache: Arc::new(Mutex::new(JwksCache::default())),
            fetch,
        })
    }

    pub(super) async fn verify(
        &self,
        assertion: &str,
        client_id: &str,
        bearer_sub: &str,
        now: i64,
    ) -> Result<VerifiedApprover, Status> {
        if assertion.is_empty() || assertion.len() > 16_384 {
            return Err(Status::Unauthenticated);
        }
        let header = decode_header(assertion).map_err(|_| Status::Unauthenticated)?;
        if !ALLOWED.contains(&header.alg) || header.jwk.is_some() {
            return Err(Status::Unauthenticated);
        }
        let kid = header
            .kid
            .as_deref()
            .filter(|k| !k.is_empty() && k.len() <= 256)
            .ok_or(Status::Unauthenticated)?;
        let jwk = self.key_for_kid(kid, now).await?;
        if matches!(jwk.algorithm, AlgorithmParameters::OctetKey(_)) {
            return Err(Status::Unauthenticated);
        }
        let key = DecodingKey::from_jwk(&jwk).map_err(|_| Status::Unauthenticated)?;
        let mut validation = Validation::new(header.alg);
        validation.algorithms = vec![header.alg];
        validation.leeway = 0;
        validation.validate_exp = false;
        validation.validate_aud = false;
        validation.set_issuer(&[&self.issuer]);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        let claims = decode::<AssertionClaims>(assertion, &key, &validation)
            .map_err(|_| Status::Unauthenticated)?
            .claims;
        if claims.iss != self.issuer
            || !claims.aud.equals(client_id)
            || claims.azp.as_deref() != Some(client_id)
            || claims.sub != bearer_sub
            || claims.exp <= now
        {
            return Err(Status::Unauthenticated);
        }
        let auth_time = claims.auth_time.ok_or(Status::Unauthenticated)?;
        if auth_time > now || now.saturating_sub(auth_time) > AUTH_WINDOW_SECS {
            return Err(Status::Unauthenticated);
        }
        Ok(VerifiedApprover {
            issuer: claims.iss,
            subject: claims.sub,
            auth_time,
        })
    }

    async fn key_for_kid(&self, kid: &str, now: i64) -> Result<Jwk, Status> {
        let live_miss;
        {
            let cache = self.cache.lock().await;
            if cache_live(&cache, now) {
                if let Some(k) = cache.keys.get(kid) {
                    return Ok(k.clone());
                }
                // Live cache already reflects the last refresh. A still-unknown
                // kid fails closed without another fetch until the TTL expires.
                live_miss = cache.fetched_at.is_some();
            } else {
                live_miss = false;
            }
        }
        if live_miss {
            return Err(Status::Unauthenticated);
        }
        self.refresh(now).await?;
        let cache = self.cache.lock().await;
        cache.keys.get(kid).cloned().ok_or(Status::Unauthenticated)
    }

    async fn refresh(&self, now: i64) -> Result<(), Status> {
        let body = self.fetch.fetch(&self.jwks_uri).await?;
        if body.len() > BODY_LIMIT {
            return Err(Status::Unauthenticated);
        }
        let set: JwkSet = serde_json::from_str(&body).map_err(|_| Status::Unauthenticated)?;
        let mut keys = BTreeMap::new();
        for jwk in set.keys {
            if matches!(jwk.algorithm, AlgorithmParameters::OctetKey(_)) {
                continue;
            }
            let Some(id) = jwk.common.key_id.as_deref() else {
                continue;
            };
            if id.is_empty() || keys.len() >= CACHE_CAP && !keys.contains_key(id) {
                continue;
            }
            keys.insert(id.to_string(), jwk);
        }
        let mut cache = self.cache.lock().await;
        cache.fetched_at = Some(now);
        cache.keys = keys;
        Ok(())
    }
}

fn cache_live(cache: &JwksCache, now: i64) -> bool {
    match cache.fetched_at {
        Some(at) => now >= at && now.saturating_sub(at) < CACHE_TTL_SECS,
        None => false,
    }
}

fn https_url(s: &str) -> anyhow::Result<url::Url> {
    let u = url::Url::parse(s).map_err(|_| anyhow::anyhow!("integrator JWKS URI must be HTTPS"))?;
    anyhow::ensure!(
        u.scheme() == "https"
            && u.host_str().is_some()
            && u.username().is_empty()
            && u.password().is_none()
            && u.fragment().is_none(),
        "integrator JWKS URI must be HTTPS"
    );
    Ok(u)
}

struct ReqwestJwks {
    client: reqwest::Client,
}

impl ReqwestJwks {
    fn new() -> anyhow::Result<Self> {
        let client = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::custom(|attempt| {
                if attempt.url().scheme() != "https" || attempt.previous().len() >= 3 {
                    attempt.error("refusing non-HTTPS or overlong JWKS redirect")
                } else {
                    attempt.follow()
                }
            }))
            .timeout(FETCH_TIMEOUT)
            .build()?;
        Ok(Self { client })
    }
}

#[async_trait::async_trait]
impl JwksFetch for ReqwestJwks {
    async fn fetch(&self, uri: &url::Url) -> Result<String, Status> {
        if uri.scheme() != "https" {
            return Err(Status::Unauthenticated);
        }
        let resp = self
            .client
            .get(uri.as_str())
            .send()
            .await
            .map_err(|_| Status::Unauthenticated)?;
        if resp.url().scheme() != "https" || !resp.status().is_success() {
            return Err(Status::Unauthenticated);
        }
        let body = resp.text().await.map_err(|_| Status::Unauthenticated)?;
        if body.len() > BODY_LIMIT {
            return Err(Status::Unauthenticated);
        }
        Ok(body)
    }
}

#[cfg(test)]
pub(super) use test_support::{identity_for, sign, test_ed25519, TestClaims};

#[cfg(test)]
pub(super) mod test_support {
    use super::*;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use jsonwebtoken::jwk::{
        CommonParameters, EllipticCurve, KeyAlgorithm, OctetKeyPairParameters, OctetKeyPairType,
    };
    use jsonwebtoken::{encode, EncodingKey, Header};
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use serde::Serialize;
    use std::sync::atomic::{AtomicU32, Ordering};

    pub struct TestKey {
        pub kid: String,
        pub encoding: EncodingKey,
        pub jwk: Jwk,
    }

    pub fn test_ed25519(kid: &str) -> TestKey {
        let rng = SystemRandom::new();
        let doc = Ed25519KeyPair::generate_pkcs8(&rng).expect("ed25519 pkcs8");
        let pair = Ed25519KeyPair::from_pkcs8(doc.as_ref()).expect("ed25519 pair");
        let x = URL_SAFE_NO_PAD.encode(pair.public_key().as_ref());
        let jwk = Jwk {
            common: CommonParameters {
                key_id: Some(kid.into()),
                key_algorithm: Some(KeyAlgorithm::EdDSA),
                ..Default::default()
            },
            algorithm: AlgorithmParameters::OctetKeyPair(OctetKeyPairParameters {
                key_type: OctetKeyPairType::OctetKeyPair,
                curve: EllipticCurve::Ed25519,
                x,
            }),
        };
        TestKey {
            kid: kid.into(),
            encoding: EncodingKey::from_ed_der(doc.as_ref()),
            jwk,
        }
    }

    pub fn jwks_body(keys: &[Jwk]) -> String {
        serde_json::to_string(&JwkSet {
            keys: keys.to_vec(),
        })
        .unwrap()
    }

    pub struct StaticJwks {
        body: std::sync::Mutex<String>,
        fetches: AtomicU32,
    }

    impl StaticJwks {
        pub fn new(body: String) -> Arc<Self> {
            Arc::new(Self {
                body: std::sync::Mutex::new(body),
                fetches: AtomicU32::new(0),
            })
        }
        pub fn fetches(&self) -> u32 {
            self.fetches.load(Ordering::SeqCst)
        }
    }

    #[async_trait::async_trait]
    impl JwksFetch for StaticJwks {
        async fn fetch(&self, uri: &url::Url) -> Result<String, Status> {
            if uri.scheme() != "https" {
                return Err(Status::Unauthenticated);
            }
            self.fetches.fetch_add(1, Ordering::SeqCst);
            Ok(self.body.lock().unwrap().clone())
        }
    }

    #[derive(Serialize)]
    pub struct TestClaims<'a> {
        pub iss: &'a str,
        pub sub: &'a str,
        pub aud: &'a str,
        pub azp: &'a str,
        pub exp: i64,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub auth_time: Option<i64>,
    }

    pub fn sign(key: &TestKey, claims: &TestClaims<'_>) -> String {
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some(key.kid.clone());
        encode(&header, claims, &key.encoding).unwrap()
    }

    pub fn identity_for(keys: &[Jwk], issuer: &str) -> (ApproverIdentity, Arc<StaticJwks>) {
        let fetch = StaticJwks::new(jwks_body(keys));
        let id =
            ApproverIdentity::from_config(issuer, "https://idp.example/jwks.json", fetch.clone())
                .unwrap();
        (id, fetch)
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};

    const ISS: &str = "https://owner.example:8844/identity/local";
    const CLIENT: &str = "https://owner-app.invalid/owner.json";
    const SUB: &str = "owner-subject";

    fn claims(now: i64) -> TestClaims<'static> {
        TestClaims {
            iss: ISS,
            sub: SUB,
            aud: CLIENT,
            azp: CLIENT,
            exp: now + 3_600,
            auth_time: Some(now),
        }
    }

    #[tokio::test]
    async fn accepts_fresh_eddsa_assertion() {
        let key = test_ed25519("kid-1");
        let (id, fetch) = identity_for(std::slice::from_ref(&key.jwk), ISS);
        let token = sign(&key, &claims(1_000));
        let v = id.verify(&token, CLIENT, SUB, 1_000).await.unwrap();
        assert_eq!(v.issuer, ISS);
        assert_eq!(v.subject, SUB);
        assert_eq!(v.auth_time, 1_000);
        assert_eq!(fetch.fetches(), 1);
        // live cache: second verify does not refetch
        id.verify(&token, CLIENT, SUB, 1_100).await.unwrap();
        assert_eq!(fetch.fetches(), 1);
    }

    #[tokio::test]
    async fn http_and_file_jwks_uris_are_rejected() {
        let fetch = StaticJwks::new("{}".into());
        for uri in [
            "http://idp.example/jwks.json",
            "file:///etc/passwd",
            "https://user:pass@idp.example/jwks.json",
        ] {
            assert!(ApproverIdentity::from_config(ISS, uri, fetch.clone()).is_err());
        }
    }

    #[test]
    fn reqwest_fetcher_refuses_http_and_file() {
        let fetch = ReqwestJwks::new().unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        for uri in ["http://idp.example/jwks.json", "file:///tmp/jwks.json"] {
            let u = url::Url::parse(uri).unwrap();
            assert!(rt.block_on(fetch.fetch(&u)).is_err(), "{uri}");
        }
    }

    #[tokio::test]
    async fn unknown_kid_refreshes_once_then_fails_closed() {
        let key = test_ed25519("kid-1");
        let other = test_ed25519("kid-2");
        let (id, fetch) = identity_for(std::slice::from_ref(&key.jwk), ISS);
        let token = sign(&other, &claims(1_000));
        assert!(id.verify(&token, CLIENT, SUB, 1_000).await.is_err());
        assert_eq!(fetch.fetches(), 1);
        // live cache still missing kid-2: fail closed, no second fetch
        assert!(id.verify(&token, CLIENT, SUB, 1_010).await.is_err());
        assert_eq!(fetch.fetches(), 1);
        // after TTL, one more refresh is allowed and still fails closed
        assert!(id.verify(&token, CLIENT, SUB, 1_000 + 300).await.is_err());
        assert_eq!(fetch.fetches(), 2);
    }

    #[tokio::test]
    async fn hmac_and_none_are_rejected() {
        let key = test_ed25519("kid-1");
        let (id, _) = identity_for(std::slice::from_ref(&key.jwk), ISS);
        let mut hs = Header::new(Algorithm::HS256);
        hs.kid = Some("kid-1".into());
        let token = encode(
            &hs,
            &claims(1_000),
            &EncodingKey::from_secret(b"not-a-real-secret-at-all!!"),
        )
        .unwrap();
        assert!(id.verify(&token, CLIENT, SUB, 1_000).await.is_err());
    }

    #[tokio::test]
    async fn claim_negatives() {
        let key = test_ed25519("kid-1");
        let (id, _) = identity_for(std::slice::from_ref(&key.jwk), ISS);
        let now = 1_000i64;
        let mut cases = [
            claims(now),
            claims(now),
            claims(now),
            claims(now),
            claims(now),
            claims(now),
            claims(now),
        ];
        cases[0].aud = "https://other.invalid/owner.json";
        cases[1].azp = "https://other.invalid/owner.json";
        cases[2].sub = "someone-else";
        cases[3].auth_time = None;
        cases[4].auth_time = Some(now - 901);
        cases[5].iss = "https://evil.example/identity";
        cases[6].exp = now;
        for (i, c) in cases.iter().enumerate() {
            let token = sign(&key, c);
            assert!(
                id.verify(&token, CLIENT, SUB, now).await.is_err(),
                "case {i} should fail"
            );
        }
        // stale auth_time at the 16-minute mark
        let mut stale = claims(now);
        stale.auth_time = Some(now);
        let token = sign(&key, &stale);
        assert!(id.verify(&token, CLIENT, SUB, now + 901).await.is_err());
        // still accepted at exactly 15 minutes
        assert!(id.verify(&token, CLIENT, SUB, now + 900).await.is_ok());
    }

    #[tokio::test]
    async fn bad_signature_is_rejected() {
        let key = test_ed25519("kid-1");
        let other = test_ed25519("kid-1"); // same kid, different key
        let (id, _) = identity_for(std::slice::from_ref(&key.jwk), ISS);
        let token = sign(&other, &claims(1_000));
        assert!(id.verify(&token, CLIENT, SUB, 1_000).await.is_err());
    }
}
