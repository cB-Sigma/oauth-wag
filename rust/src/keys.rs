//! Key sources: inline JWK Sets, jwks_uri, and OIDC / RFC 8414 discovery (docs/design.md section 8).

use crate::config::{check_issuer_url, KeySourceConfig, Registration};
use crate::errors::{Reason, WagError};
use crate::jose::{parse_jwks, PublicKey};
use serde_json::Value;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

/// Maximum size of a fetched document.
pub const MAX_DOCUMENT_BYTES: usize = 1 << 20;

/// A boxed future, used by the pluggable async traits.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The result of an HTTP GET.
#[derive(Clone, Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Fetches documents over HTTPS. Implementations must not follow redirects, must enforce an
/// overall timeout (5 s recommended) and should cap the body at 1 MiB. An `Err` is a transport failure.
pub trait Fetcher: Send + Sync {
    fn get<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<HttpResponse, String>>;
}

/// A fetcher that always fails: the default when the `reqwest` feature is off.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoFetcher;

impl Fetcher for NoFetcher {
    fn get<'a>(&'a self, _url: &'a str) -> BoxFuture<'a, Result<HttpResponse, String>> {
        Box::pin(async {
            Err("no HTTP fetcher configured (enable the `reqwest` feature or pass one)".to_string())
        })
    }
}

#[cfg(feature = "reqwest")]
pub use reqwest_fetcher::ReqwestFetcher;

#[cfg(feature = "reqwest")]
mod reqwest_fetcher {
    use super::*;
    use std::time::Duration;

    /// HTTPS fetcher on reqwest (rustls): no redirects, 5 s total timeout, 1 MiB limit.
    #[derive(Clone, Debug)]
    pub struct ReqwestFetcher {
        client: reqwest::Client,
        /// Plain client for http loopback URLs (development only, see [`ReqwestFetcher::loopback`]).
        loopback: Option<reqwest::Client>,
    }

    fn client(https_only: bool) -> Result<reqwest::Client, String> {
        let b = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .https_only(https_only)
            .user_agent("oauth-wag");
        // loopback requests never go through a proxy
        let b = if https_only { b } else { b.no_proxy() };
        b.build().map_err(|e| e.to_string())
    }

    impl ReqwestFetcher {
        /// The https-only fetcher.
        pub fn new() -> Result<Self, String> {
            Ok(ReqwestFetcher {
                client: client(true)?,
                loopback: None,
            })
        }

        /// **Development only** (ID-JAG `allow_loopback`, D-I7): also GETs
        /// `http://localhost`, `http://127.0.0.1` and `http://[::1]` URLs (without a proxy).
        /// Every other non-https URL is refused before any network access.
        pub fn loopback() -> Result<Self, String> {
            Ok(ReqwestFetcher {
                client: client(true)?,
                loopback: Some(client(false)?),
            })
        }
    }

    impl Fetcher for ReqwestFetcher {
        fn get<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<HttpResponse, String>> {
            Box::pin(async move {
                let client = if url.starts_with("https://") {
                    &self.client
                } else {
                    match &self.loopback {
                        Some(c) if check_issuer_url(url, true, false).is_ok() => c,
                        Some(_) => {
                            return Err("only https URLs and http loopback URLs are fetched".into())
                        }
                        None => return Err("only https URLs are fetched".into()),
                    }
                };
                let mut resp = client
                    .get(url)
                    .header("accept", "application/json")
                    .send()
                    .await
                    .map_err(|e| format!("fetch failed: {}", e.without_url()))?;
                let status = resp.status().as_u16();
                let mut body = Vec::new();
                while let Some(chunk) = resp
                    .chunk()
                    .await
                    .map_err(|e| format!("fetch failed: {}", e.without_url()))?
                {
                    body.extend_from_slice(&chunk);
                    if body.len() > MAX_DOCUMENT_BYTES {
                        return Err("document too large".into());
                    }
                }
                Ok(HttpResponse { status, body })
            })
        }
    }
}

/// OIDC: append to the issuer; RFC 8414: insert before the path. One terminating `/` is removed.
pub fn discovery_url(issuer: &str, oauth: bool) -> String {
    if !oauth {
        let base = issuer.strip_suffix('/').unwrap_or(issuer);
        return format!("{base}/.well-known/openid-configuration");
    }
    let (scheme, rest) = issuer.split_once("://").unwrap_or(("https", issuer));
    let (host, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let path = path.strip_suffix('/').unwrap_or(path);
    format!("{scheme}://{host}/.well-known/oauth-authorization-server{path}")
}

#[derive(Default)]
struct State {
    keys: Option<Arc<Vec<PublicKey>>>,
    fetched_at: Option<f64>,
    attempted_at: Option<f64>,
}

pub(crate) struct KeySource {
    issuer: String,
    static_keys: Option<Arc<Vec<PublicKey>>>,
    disc: Option<String>,
    jwks_uri: Option<String>,
    cache_ttl: f64,
    refetch_interval: f64,
    /// ID-JAG development option: a discovery document may name an http loopback jwks_uri.
    allow_loopback: bool,
    state: Mutex<State>,
    refresh: async_lock::Mutex<()>,
}

fn unavailable(issuer: &str, why: &str) -> WagError {
    WagError::new(
        Reason::KeysUnavailable,
        format!("cannot load keys for {issuer}: {why}"),
    )
}

fn json(resp: Result<HttpResponse, String>, what: &str) -> Result<Value, String> {
    let resp = resp?;
    if resp.status != 200 {
        return Err(format!("{what} returned HTTP {}", resp.status));
    }
    if resp.body.len() > MAX_DOCUMENT_BYTES {
        return Err(format!("{what} is too large"));
    }
    serde_json::from_slice(&resp.body).map_err(|_| format!("{what} is not JSON"))
}

impl KeySource {
    pub(crate) fn new(reg: &Registration, cache_ttl: f64, refetch_interval: f64) -> Self {
        Self::from_parts(&reg.issuer, reg.keys.as_ref(), cache_ttl, refetch_interval)
    }

    pub(crate) fn from_parts(
        issuer: &str,
        keys: Option<&KeySourceConfig>,
        cache_ttl: f64,
        refetch_interval: f64,
    ) -> Self {
        let (static_keys, disc, jwks_uri) = match keys {
            Some(KeySourceConfig::Jwks(j)) => (
                Some(Arc::new(parse_jwks(j).unwrap_or_default())),
                None,
                None,
            ),
            Some(KeySourceConfig::JwksUri(u)) => (None, None, Some(u.clone())),
            Some(KeySourceConfig::DiscoveryOpenid) => {
                (None, Some(discovery_url(issuer, false)), None)
            }
            Some(KeySourceConfig::DiscoveryOauth) => {
                (None, Some(discovery_url(issuer, true)), None)
            }
            None => (Some(Arc::new(Vec::new())), None, None),
        };
        KeySource {
            issuer: issuer.to_string(),
            static_keys,
            disc,
            jwks_uri,
            cache_ttl,
            refetch_interval,
            allow_loopback: false,
            state: Mutex::new(State::default()),
            refresh: async_lock::Mutex::new(()),
        }
    }

    /// Admit an http loopback `jwks_uri` from discovery (ID-JAG `allow_loopback`).
    pub(crate) fn allowing_loopback(mut self, allow: bool) -> Self {
        self.allow_loopback = allow;
        self
    }

    pub(crate) fn select(
        keys: &[PublicKey],
        kid: Option<&str>,
        alg: &str,
    ) -> Option<Vec<PublicKey>> {
        match kid {
            None => {
                let fit: Vec<_> = keys.iter().filter(|k| k.fits(alg)).cloned().collect();
                Some(if fit.len() == 1 { fit } else { Vec::new() })
            }
            Some(kid) => {
                let named: Vec<_> = keys
                    .iter()
                    .filter(|k| k.kid.as_deref() == Some(kid))
                    .collect();
                if named.is_empty() {
                    None
                } else {
                    Some(named.into_iter().filter(|k| k.fits(alg)).cloned().collect())
                }
            }
        }
    }

    fn found(cands: Option<Vec<PublicKey>>, kid: Option<&str>) -> Result<Vec<PublicKey>, WagError> {
        match cands {
            Some(c) if !c.is_empty() => Ok(c),
            _ => {
                let what = match kid {
                    Some(k) => format!("kid {:?}", k.chars().take(64).collect::<String>()),
                    None => "exactly one key for this alg (no kid)".into(),
                };
                Err(WagError::new(
                    Reason::KeyNotFound,
                    format!("the registration has no usable key matching {what}"),
                ))
            }
        }
    }

    fn snapshot(&self) -> (Option<Arc<Vec<PublicKey>>>, Option<f64>, Option<f64>) {
        let s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        (s.keys.clone(), s.fetched_at, s.attempted_at)
    }

    /// Runs under `refresh`. The attempt is recorded only when the fetch completes, so a
    /// fetch cancelled mid-flight (the caller's future dropped) does not hold off refetching
    /// for the refetch interval; a panicking fetcher still counts.
    async fn try_refresh(&self, fetch: &dyn Fetcher, now: f64) -> Option<WagError> {
        let _on_panic = crate::cimd::PanicAttempt(|| {
            self.state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .attempted_at = Some(now);
        });
        let result: Result<Vec<PublicKey>, String> = async {
            let uri = match &self.disc {
                Some(d) => {
                    let doc = json(fetch.get(d).await, "discovery document")?;
                    let o = doc
                        .as_object()
                        .ok_or("discovery document is not a JSON object")?;
                    if o.get("issuer").and_then(Value::as_str) != Some(self.issuer.as_str()) {
                        return Err(
                            "discovery document issuer does not match the registration".to_string()
                        );
                    }
                    let u = o.get("jwks_uri").and_then(Value::as_str).unwrap_or("");
                    check_issuer_url(u, self.allow_loopback, true)
                        .map_err(|_| "discovery document has no https jwks_uri".to_string())?;
                    u.to_string()
                }
                None => self.jwks_uri.clone().unwrap_or_default(),
            };
            let set = json(fetch.get(&uri).await, "JWK Set")?;
            parse_jwks(&set).map_err(|_| "key endpoint did not return a JWK Set".to_string())
        }
        .await;
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.attempted_at = Some(now);
        match result {
            Ok(keys) => {
                s.keys = Some(Arc::new(keys));
                s.fetched_at = Some(now);
                None
            }
            Err(why) => Some(unavailable(&self.issuer, &why)),
        }
    }

    pub(crate) async fn keys_for(
        &self,
        kid: Option<&str>,
        alg: &str,
        now: f64,
        fetch: &dyn Fetcher,
    ) -> Result<Vec<PublicKey>, WagError> {
        if let Some(keys) = &self.static_keys {
            return Self::found(Self::select(keys, kid, alg), kid);
        }
        let stale = |fetched: Option<f64>| fetched.is_none_or(|t| now - t >= self.cache_ttl);
        let may =
            |attempted: Option<f64>| attempted.is_none_or(|t| now - t >= self.refetch_interval);
        // Fast path: fresh keys that know this kid never wait for a refresh in progress.
        let (keys, fetched, _) = self.snapshot();
        if let Some(keys) = &keys {
            if !stale(fetched) {
                if let Some(c) = Self::select(keys, kid, alg) {
                    return Self::found(Some(c), kid);
                }
            }
        }
        let _guard = self.refresh.lock().await;
        let (_, fetched, attempted) = self.snapshot();
        let mut err = None;
        if stale(fetched) && may(attempted) {
            err = self.try_refresh(fetch, now).await;
        }
        let (keys, _, attempted) = self.snapshot();
        let Some(keys) = keys else {
            return Err(err.unwrap_or_else(|| {
                unavailable(&self.issuer, "no successful fetch yet (retry later)")
            }));
        };
        let mut cands = Self::select(&keys, kid, alg);
        if cands.is_none() && may(attempted) {
            if let Some(e) = self.try_refresh(fetch, now).await {
                return Err(e);
            }
            let (keys, _, _) = self.snapshot();
            cands = Self::select(keys.as_deref().map(Vec::as_slice).unwrap_or(&[]), kid, alg);
        }
        Self::found(cands, kid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// The first fetch never completes; later ones fail at once.
    struct Stalls(AtomicUsize);

    impl Fetcher for Stalls {
        fn get<'a>(&'a self, _url: &'a str) -> BoxFuture<'a, Result<HttpResponse, String>> {
            if self.0.fetch_add(1, Ordering::SeqCst) == 0 {
                Box::pin(std::future::pending())
            } else {
                Box::pin(async { Err("down".to_string()) })
            }
        }
    }

    #[test]
    fn a_cancelled_fetch_is_not_an_attempt() {
        let src = KeySource::from_parts(
            "https://issuer.example.com",
            Some(&KeySourceConfig::JwksUri(
                "https://issuer.example.com/jwks".into(),
            )),
            300.0,
            30.0,
        );
        let fetch = Stalls(AtomicUsize::new(0));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        {
            let mut f = Box::pin(src.keys_for(Some("k"), "ES256", 1000.0, &fetch));
            assert!(f.as_mut().poll(&mut cx).is_pending());
        } // dropped mid-fetch
        assert_eq!(src.snapshot().2, None);
        // one second later the fetch is retried (not held off for the refetch interval)
        let mut f = Box::pin(src.keys_for(Some("k"), "ES256", 1001.0, &fetch));
        let e = match f.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(r) => r.unwrap_err(),
            std::task::Poll::Pending => panic!("pending"),
        };
        assert_eq!(e.reason, Reason::KeysUnavailable);
        assert_eq!(fetch.0.load(Ordering::SeqCst), 2);
        // a completed (failed) fetch does count
        assert_eq!(src.snapshot().2, Some(1001.0));
    }
}
