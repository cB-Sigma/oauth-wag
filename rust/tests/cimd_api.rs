//! CIMD behaviour the vectors cannot express: Resolver caching, rate limiting, single flight,
//! and the SSRF-guarded fetcher. Never touches the network: lookups are injected, and the only
//! servers listen on 127.0.0.1 (reachable because `allow_loopback` is set).

use oauth_wag::cimd::*;
use oauth_wag::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const CLIENT: &str = "https://app.example.com/oauth/client.json";

fn settings() -> CimdSettings {
    let mut s = CimdSettings::new("https://as.example.com");
    s.token_endpoint = Some("https://as.example.com/token".into());
    s
}

fn doc(client_id: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "client_id": client_id, "token_endpoint_auth_method": "none", "client_name": "App"
    }))
    .unwrap()
}

fn ok(cache: Option<&str>) -> Result<MetadataResponse, FetchError> {
    Ok(MetadataResponse {
        status: 200,
        headers: cache
            .map(|c| vec![("cache-control".to_string(), c.to_string())])
            .unwrap_or_default(),
        body: doc(CLIENT),
    })
}

fn status(code: u16) -> Result<MetadataResponse, FetchError> {
    Ok(MetadataResponse {
        status: code,
        ..Default::default()
    })
}

fn down() -> Result<MetadataResponse, FetchError> {
    Err(FetchError::Transient("connection refused".into()))
}

/// Returns queued outcomes (the last repeats), counting calls.
struct Script {
    outcomes: Vec<Result<MetadataResponse, FetchError>>,
    calls: AtomicUsize,
}

impl Script {
    fn new(outcomes: Vec<Result<MetadataResponse, FetchError>>) -> Arc<Self> {
        Arc::new(Script {
            outcomes,
            calls: AtomicUsize::new(0),
        })
    }
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl MetadataFetcher for Script {
    fn fetch<'a>(&'a self, _url: &'a str) -> BoxFuture<'a, Result<MetadataResponse, FetchError>> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        let out = self.outcomes[n.min(self.outcomes.len()) - 1].clone();
        Box::pin(async move { out })
    }
}

fn resolver(f: &Arc<Script>) -> Resolver {
    Resolver::new(settings(), f.clone()).unwrap()
}

#[tokio::test]
async fn caches_valid_documents_for_cache_ttl() {
    let f = Script::new(vec![ok(Some("max-age=600"))]);
    let r = resolver(&f);
    let m = r.resolve(CLIENT, Some(1000.0)).await.unwrap();
    assert_eq!(m.client_name.as_deref(), Some("App"));
    r.resolve(CLIENT, Some(1599.0)).await.unwrap();
    assert_eq!(f.calls(), 1);
    r.resolve(CLIENT, Some(1600.0)).await.unwrap();
    assert_eq!(f.calls(), 2);
}

#[tokio::test]
async fn never_caches_errors_but_rate_limits_refetches() {
    let other = Ok(MetadataResponse {
        status: 200,
        headers: vec![],
        body: doc("https://other.example/c"),
    });
    let f = Script::new(vec![status(404), other, ok(None)]);
    let r = resolver(&f);
    let e = r.resolve(CLIENT, Some(0.0)).await.unwrap_err();
    assert_eq!(e.reason, Reason::ClientMetadataInvalid);
    // within min_fetch_interval (10 s): same failure, no fetch
    let e = r.resolve(CLIENT, Some(5.0)).await.unwrap_err();
    assert_eq!(e.reason, Reason::ClientMetadataInvalid);
    assert_eq!(f.calls(), 1);
    let e = r.resolve(CLIENT, Some(10.0)).await.unwrap_err();
    assert_eq!(e.reason, Reason::ClientIdMismatch);
    assert_eq!(f.calls(), 2);
    assert_eq!(
        r.resolve(CLIENT, Some(20.0)).await.unwrap().client_id,
        CLIENT
    );
    assert_eq!(f.calls(), 3);
}

#[tokio::test]
async fn transient_failure_without_cache_is_503() {
    for outcome in [down(), status(502)] {
        let r = resolver(&Script::new(vec![outcome]));
        let e = r.resolve(CLIENT, Some(0.0)).await.unwrap_err();
        assert_eq!(e.reason, Reason::ClientMetadataUnavailable);
        assert_eq!(e.error(), "invalid_client");
        assert_eq!(e.status_code(), 503);
        assert!(e.retryable());
    }
}

#[tokio::test]
async fn serves_stale_on_transient_failure_until_max_cache_ttl() {
    let f = Script::new(vec![ok(None), down()]);
    let r = resolver(&f);
    r.resolve(CLIENT, Some(0.0)).await.unwrap();
    assert_eq!(
        r.resolve(CLIENT, Some(300.0)).await.unwrap().client_id,
        CLIENT
    );
    assert_eq!(f.calls(), 2);
    // rate limited: stale document served without fetching
    r.resolve(CLIENT, Some(305.0)).await.unwrap();
    assert_eq!(f.calls(), 2);
    r.resolve(CLIENT, Some(86399.0)).await.unwrap();
    assert_eq!(f.calls(), 3);
    let e = r.resolve(CLIENT, Some(86400.0)).await.unwrap_err();
    assert_eq!(e.reason, Reason::ClientMetadataUnavailable);
}

#[tokio::test]
async fn terminal_failure_drops_the_cached_document() {
    let f = Script::new(vec![ok(None), status(404), down()]);
    let r = resolver(&f);
    r.resolve(CLIENT, Some(0.0)).await.unwrap();
    assert!(r.resolve(CLIENT, Some(300.0)).await.is_err());
    let e = r.resolve(CLIENT, Some(320.0)).await.unwrap_err();
    assert_eq!(e.reason, Reason::ClientMetadataUnavailable); // nothing stale left
}

#[tokio::test]
async fn redirects_and_refusals_are_terminal() {
    let redirect = Ok(MetadataResponse {
        status: 302,
        headers: vec![("location".into(), "https://evil.example/c".into())],
        body: vec![],
    });
    for outcome in [redirect, Err(FetchError::Refused("special-use".into()))] {
        let e = resolver(&Script::new(vec![outcome]))
            .resolve(CLIENT, Some(0.0))
            .await
            .unwrap_err();
        assert_eq!(e.reason, Reason::ClientMetadataInvalid);
        assert_eq!(e.status_code(), 400);
    }
}

#[tokio::test]
async fn checks_client_id_before_fetching() {
    let f = Script::new(vec![ok(None)]);
    let e = resolver(&f)
        .resolve("https://169.254.169.254/latest", Some(0.0))
        .await
        .unwrap_err();
    assert_eq!(e.reason, Reason::ClientIdInvalid);
    assert_eq!(f.calls(), 0);
}

/// A fetcher that blocks until released, to observe concurrent resolutions.
struct Gate {
    calls: AtomicUsize,
    release: async_lock_free::Gate,
}

mod async_lock_free {
    use std::sync::{Arc, Mutex};
    use std::task::Waker;

    /// A tiny manual-release barrier for tests.
    #[derive(Clone, Default)]
    pub struct Gate(Arc<Mutex<(bool, Vec<Waker>)>>);

    impl Gate {
        pub fn open(&self) {
            let mut g = self.0.lock().unwrap();
            g.0 = true;
            for w in g.1.drain(..) {
                w.wake();
            }
        }
        pub async fn wait(&self) {
            std::future::poll_fn(|cx| {
                let mut g = self.0.lock().unwrap();
                if g.0 {
                    std::task::Poll::Ready(())
                } else {
                    g.1.push(cx.waker().clone());
                    std::task::Poll::Pending
                }
            })
            .await
        }
    }
}

impl MetadataFetcher for Gate {
    fn fetch<'a>(&'a self, _url: &'a str) -> BoxFuture<'a, Result<MetadataResponse, FetchError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            self.release.wait().await;
            ok(None)
        })
    }
}

#[tokio::test]
async fn concurrent_resolutions_share_one_fetch() {
    let gate = Arc::new(Gate {
        calls: AtomicUsize::new(0),
        release: Default::default(),
    });
    let r = Arc::new(Resolver::new(settings(), gate.clone()).unwrap());
    let tasks: Vec<_> = (0..8)
        .map(|_| {
            let r = r.clone();
            tokio::spawn(async move { r.resolve(CLIENT, Some(0.0)).await })
        })
        .collect();
    tokio::task::yield_now().await;
    gate.release.open();
    for t in tasks {
        assert_eq!(t.await.unwrap().unwrap().client_id, CLIENT);
    }
    assert_eq!(gate.calls.load(Ordering::SeqCst), 1);
}

#[test]
fn settings_are_validated() {
    let bad = |f: &dyn Fn(&mut CimdSettings)| {
        let mut s = settings();
        f(&mut s);
        s.validate().unwrap_err().code
    };
    assert_eq!(
        bad(&|s| s.issuer = "http://as.example.com".into()),
        ConfigErrorCode::IssuerInvalid
    );
    assert_eq!(
        bad(&|s| s.auth_methods = vec!["client_secret_basic".into()]),
        ConfigErrorCode::VerifierInvalid
    );
    assert_eq!(
        bad(&|s| s.min_cache_ttl = 90000),
        ConfigErrorCode::VerifierInvalid
    );
    assert_eq!(
        bad(&|s| s.fetch_timeout = 0.0),
        ConfigErrorCode::VerifierInvalid
    );
    assert_eq!(
        bad(&|s| s.min_fetch_interval = -1.0),
        ConfigErrorCode::VerifierInvalid
    );
    assert_eq!(
        bad(&|s| s.allowed_hosts = Some(vec!["a b".into()])),
        ConfigErrorCode::VerifierInvalid
    );
    let e = CimdSettings::from_json(
        &serde_json::json!({"issuer": "https://as.example.com", "extra": 1}),
    )
    .unwrap_err();
    assert_eq!(e.code, ConfigErrorCode::VerifierInvalid);
    settings().validate().unwrap();
}

#[tokio::test]
async fn public_client_and_mismatched_client_id() {
    let s = settings();
    let m = validate_document(CLIENT, &doc(CLIENT), &s).unwrap();
    assert_eq!(m.auth_method, ClientAuthMethod::None);
    let store = MemoryReplayStore::default();
    let form = ClientAuthForm {
        client_id: Some(CLIENT),
        ..Default::default()
    };
    let r = authenticate_client(&form, &m, &s, &NoFetcher, &store, None)
        .await
        .unwrap();
    // A public client is not authenticated: it must not reach an ID-JAG verifier.
    assert_eq!(r.client_id, CLIENT);
    assert!(!r.authenticated);
    assert_eq!(r.idjag_client_id(), None);
}

// --------------------------------------------------------------------------- SafeFetcher

#[cfg(feature = "reqwest")]
mod safe {
    use super::*;
    use reqwest::dns::Resolve;
    use std::collections::HashMap;
    use std::io::{Read, Write};
    use std::net::{IpAddr, TcpListener};
    use std::time::{Duration, Instant};

    fn lookup(map: &[(&str, &[&str])], calls: Arc<Mutex<Vec<String>>>) -> DnsLookup {
        let map: HashMap<String, Vec<IpAddr>> = map
            .iter()
            .map(|(h, a)| {
                (
                    h.to_string(),
                    a.iter().map(|x| x.parse().unwrap()).collect(),
                )
            })
            .collect();
        Arc::new(move |host: &str| {
            calls.lock().unwrap().push(host.to_string());
            map.get(host)
                .cloned()
                .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no such host"))
        })
    }

    fn fetcher(
        map: &[(&str, &[&str])],
        allow_loopback: bool,
    ) -> (SafeFetcher, Arc<Mutex<Vec<String>>>) {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let f = SafeFetcher::with_resolver(
            5120,
            Duration::from_secs(2),
            allow_loopback,
            SafeResolver::with_lookup(allow_loopback, lookup(map, calls.clone())),
        )
        .unwrap();
        (f, calls)
    }

    #[tokio::test]
    async fn resolver_refuses_if_any_address_is_special_use() {
        for addrs in [
            &["10.0.0.5"][..],
            &["93.184.215.14", "127.0.0.1"],
            &["2606:4700::1", "fd00::1"],
            &["::ffff:169.254.169.254"],
            &["::a00:1"],
            &["fec0::1"],
        ] {
            let calls = Arc::new(Mutex::new(Vec::new()));
            let r = SafeResolver::with_lookup(false, lookup(&[("app.example.com", addrs)], calls));
            assert!(
                r.resolve("app.example.com".parse().unwrap()).await.is_err(),
                "{addrs:?}"
            );
        }
        let calls = Arc::new(Mutex::new(Vec::new()));
        let r = SafeResolver::with_lookup(
            false,
            lookup(
                &[("app.example.com", &["93.184.215.14", "2606:4700::1"])],
                calls,
            ),
        );
        let got: Vec<_> = r
            .resolve("app.example.com".parse().unwrap())
            .await
            .unwrap()
            .map(|a| a.ip())
            .collect();
        assert_eq!(
            got,
            vec![
                "93.184.215.14".parse::<IpAddr>().unwrap(),
                "2606:4700::1".parse().unwrap()
            ]
        );
    }

    #[tokio::test]
    async fn localhost_must_resolve_only_to_loopback() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let r = SafeResolver::with_lookup(
            true,
            lookup(&[("localhost", &["127.0.0.1", "10.0.0.1"])], calls),
        );
        assert!(r.resolve("localhost".parse().unwrap()).await.is_err());
        let calls = Arc::new(Mutex::new(Vec::new()));
        let r =
            SafeResolver::with_lookup(true, lookup(&[("localhost", &["127.0.0.1", "::1"])], calls));
        assert!(r.resolve("localhost".parse().unwrap()).await.is_ok());
    }

    #[tokio::test]
    async fn fetcher_refuses_without_resolving() {
        for url in [
            "http://app.example.com/c",
            "https://localhost/c",
            "https://api.localhost/c",
            "https://127.0.0.1/c",
            "https://[::1]/c",
            "https://10.1.2.3/c",
            "https://0x7f.1/c",
            "https://user@app.example.com/c",
            "ftp://app.example.com/c",
        ] {
            let (f, calls) = fetcher(&[], false);
            match f.get_document(url).await {
                Err(FetchError::Refused(_)) => {}
                other => panic!("{url}: {other:?}"),
            }
            assert!(calls.lock().unwrap().is_empty(), "{url}");
        }
    }

    #[tokio::test]
    async fn fetcher_refuses_special_use_resolution_before_connecting() {
        let (f, calls) = fetcher(
            &[("app.example.com", &["93.184.215.14", "192.168.1.10"])],
            false,
        );
        match f.get_document(CLIENT).await {
            Err(FetchError::Refused(m)) => assert!(m.contains("special-use"), "{m}"),
            other => panic!("{other:?}"),
        }
        assert_eq!(*calls.lock().unwrap(), vec!["app.example.com".to_string()]);
        // through the Resolver: client_metadata_invalid
        let e = Resolver::new(settings(), Arc::new(f))
            .unwrap()
            .resolve(CLIENT, Some(0.0))
            .await
            .unwrap_err();
        assert_eq!(e.reason, Reason::ClientMetadataInvalid);
    }

    #[tokio::test]
    async fn fetcher_dns_failure_is_transient() {
        let (f, _) = fetcher(&[], false);
        match f.get_document(CLIENT).await {
            Err(FetchError::Transient(_)) => {}
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn http_to_non_loopback_refused_even_with_allow_loopback() {
        let (f, _) = fetcher(&[("app.example.com", &["127.0.0.1"])], true);
        assert!(matches!(
            f.get_document("http://app.example.com/c").await,
            Err(FetchError::Refused(_))
        ));
    }

    /// A one-request HTTP server on 127.0.0.1 answering with `reply` (after `delay`).
    fn serve(reply: Vec<u8>, delay: Duration) -> (u16, Arc<Mutex<String>>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(String::new()));
        let s = seen.clone();
        std::thread::spawn(move || {
            while let Ok((mut c, _)) = l.accept() {
                let mut buf = [0u8; 4096];
                let n = c.read(&mut buf).unwrap_or(0);
                s.lock()
                    .unwrap()
                    .push_str(&String::from_utf8_lossy(&buf[..n]));
                std::thread::sleep(delay);
                let _ = c.write_all(&reply);
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        (port, seen)
    }

    fn response(status: &str, headers: &str, body: &[u8]) -> Vec<u8> {
        let mut r = format!(
            "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        r.extend_from_slice(body);
        r
    }

    fn loopback() -> SafeFetcher {
        fetcher(&[("localhost", &["127.0.0.1"])], true).0
    }

    #[tokio::test]
    async fn get_with_accept_and_cache_headers() {
        let (port, seen) = serve(
            response("200 OK", "Cache-Control: max-age=600\r\n", b"{\"a\":1}"),
            Duration::ZERO,
        );
        let r = loopback()
            .get_document(&format!("http://localhost:{port}/c.json"))
            .await
            .unwrap();
        assert_eq!((r.status, r.body.as_slice()), (200, &b"{\"a\":1}"[..]));
        assert!(r
            .headers
            .contains(&("cache-control".into(), "max-age=600".into())));
        let req = seen.lock().unwrap().to_ascii_lowercase();
        assert!(req.starts_with("get /c.json "), "{req}");
        assert!(req.contains("accept: application/json"), "{req}");
        assert!(
            !req.contains("cookie") && !req.contains("authorization"),
            "{req}"
        );
    }

    #[tokio::test]
    async fn does_not_follow_redirects() {
        let (port, _) = serve(
            response("302 Found", "Location: http://localhost:1/other\r\n", b""),
            Duration::ZERO,
        );
        let r = loopback()
            .get_document(&format!("http://localhost:{port}/c.json"))
            .await
            .unwrap();
        assert_eq!(r.status, 302);
    }

    #[tokio::test]
    async fn size_cap() {
        let (port, _) = serve(response("200 OK", "", &[b'x'; 5121]), Duration::ZERO);
        assert!(matches!(
            loopback()
                .get_document(&format!("http://localhost:{port}/big"))
                .await,
            Err(FetchError::Refused(_))
        ));
        let (port, _) = serve(response("200 OK", "", &[b'x'; 5120]), Duration::ZERO);
        let r = loopback()
            .get_document(&format!("http://localhost:{port}/fits"))
            .await
            .unwrap();
        assert_eq!(r.body.len(), 5120);
    }

    #[tokio::test]
    async fn hard_deadline() {
        let (port, _) = serve(response("200 OK", "", b"{}"), Duration::from_secs(5));
        let calls = Arc::new(Mutex::new(Vec::new()));
        let f = SafeFetcher::with_resolver(
            5120,
            Duration::from_millis(300),
            true,
            SafeResolver::with_lookup(true, lookup(&[("localhost", &["127.0.0.1"])], calls)),
        )
        .unwrap();
        let start = Instant::now();
        let r = f
            .get_document(&format!("http://localhost:{port}/slow"))
            .await;
        assert!(matches!(r, Err(FetchError::Transient(_))), "{r:?}");
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[tokio::test]
    async fn malformed_http_is_terminal() {
        let (port, _) = serve(b"NOT HTTP AT ALL\r\n\r\n".to_vec(), Duration::ZERO);
        let r = loopback()
            .get_document(&format!("http://localhost:{port}/c"))
            .await;
        assert!(matches!(r, Err(FetchError::Refused(_))), "{r:?}");
    }
}
