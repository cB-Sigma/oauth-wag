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
    // min_fetch_interval counts from when the failure completed (just after 0.0)
    let e = r.resolve(CLIENT, Some(10.5)).await.unwrap_err();
    assert_eq!(e.reason, Reason::ClientIdMismatch);
    assert_eq!(f.calls(), 2);
    assert_eq!(
        r.resolve(CLIENT, Some(21.0)).await.unwrap().client_id,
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
    async fn fetcher_dns_failures_temporary_or_terminal() {
        // NXDOMAIN-like: terminal
        let (f, _) = fetcher(&[], false);
        match f.get_document(CLIENT).await {
            Err(FetchError::Refused(_)) => {}
            other => panic!("{other:?}"),
        }
        // a temporary failure: transient
        for err in [
            std::io::Error::new(std::io::ErrorKind::TimedOut, "timed out"),
            std::io::Error::other(
                "failed to lookup address information: Temporary failure in name resolution",
            ),
        ] {
            let msg = err.to_string();
            let kind = err.kind();
            let lookup: DnsLookup =
                Arc::new(move |_: &str| Err(std::io::Error::new(kind, msg.clone())));
            let f = SafeFetcher::with_resolver(
                5120,
                Duration::from_secs(2),
                false,
                SafeResolver::with_lookup(false, lookup),
            )
            .unwrap();
            match f.get_document(CLIENT).await {
                Err(FetchError::Transient(_)) => {}
                other => panic!("{other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn connection_refused_is_transient() {
        // a port nothing listens on
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let r = loopback()
            .get_document(&format!("http://localhost:{port}/c"))
            .await;
        assert!(matches!(r, Err(FetchError::Transient(_))), "{r:?}");
    }

    #[tokio::test]
    async fn tls_failure_is_terminal() {
        // A plain-HTTP server spoken to over https: the TLS handshake fails.
        let (port, _) = serve(response("200 OK", "", b"{}"), Duration::ZERO);
        let r = loopback()
            .get_document(&format!("https://localhost:{port}/c"))
            .await;
        assert!(matches!(r, Err(FetchError::Refused(_))), "{r:?}");
    }

    #[tokio::test]
    async fn identity_encoding_only() {
        // gzip is never requested nor decoded: the cap counts bytes on the wire.
        let (port, seen) = serve(
            response("200 OK", "Content-Encoding: gzip\r\n", &[0u8; 6000]),
            Duration::ZERO,
        );
        let r = loopback()
            .get_document(&format!("http://localhost:{port}/c"))
            .await;
        assert!(matches!(r, Err(FetchError::Refused(_))), "{r:?}");
        let req = seen.lock().unwrap().to_ascii_lowercase();
        assert!(req.contains("accept-encoding: identity"), "{req}");
        let (port, _) = serve(
            response("200 OK", "Content-Encoding: gzip\r\n", &[0x1f, 0x8b, 8, 0]),
            Duration::ZERO,
        );
        let r = loopback()
            .get_document(&format!("http://localhost:{port}/c"))
            .await
            .unwrap();
        assert_eq!(r.body, vec![0x1f, 0x8b, 8, 0]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn slow_dns_lookups_are_bounded() {
        fn threads() -> Option<usize> {
            let s = std::fs::read_to_string("/proc/self/status").ok()?;
            s.lines()
                .find(|l| l.starts_with("Threads:"))?
                .split_whitespace()
                .nth(1)?
                .parse()
                .ok()
        }
        let lookup: DnsLookup = Arc::new(|_: &str| {
            std::thread::sleep(Duration::from_millis(1500));
            Ok(vec!["93.184.215.14".parse().unwrap()])
        });
        let f = Arc::new(
            SafeFetcher::with_resolver(
                5120,
                Duration::from_millis(200),
                false,
                SafeResolver::with_lookup(false, lookup),
            )
            .unwrap(),
        );
        let before = threads();
        let start = Instant::now();
        let tasks: Vec<_> = (0..200)
            .map(|i| {
                let f = f.clone();
                tokio::spawn(
                    async move { f.get_document(&format!("https://h{i}.example.com/c")).await },
                )
            })
            .collect();
        for t in tasks {
            let r = t.await.unwrap();
            assert!(matches!(r, Err(FetchError::Transient(_))), "{r:?}");
        }
        // every fetch kept its deadline
        assert!(start.elapsed() < Duration::from_secs(3));
        if let (Some(b), Some(a)) = (before, threads()) {
            assert!(a <= b + 40, "threads {b} -> {a}");
        }
    }

    fn http_200() -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for c in l.incoming() {
                let Ok(mut c) = c else { continue };
                std::thread::spawn(move || {
                    let mut b = [0u8; 4096];
                    let _ = c.read(&mut b);
                    let _ = c.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                    );
                });
            }
        });
        port
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn slow_lookups_under_one_domain_do_not_starve_others() {
        // Lookups outlive their fetches (getaddrinfo cannot be cancelled); names under one
        // slow domain may hold at most 8 lookups, so other domains still resolve.
        let port = http_200();
        let (now, max) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (n, m) = (now.clone(), max.clone());
        let lookup: DnsLookup = Arc::new(move |h: &str| {
            if h.ends_with(".evil.localhost") {
                let c = n.fetch_add(1, Ordering::SeqCst) + 1;
                m.fetch_max(c, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(1500));
                n.fetch_sub(1, Ordering::SeqCst);
            }
            Ok(vec!["127.0.0.1".parse().unwrap()])
        });
        let f = Arc::new(
            SafeFetcher::with_resolver(
                5120,
                Duration::from_millis(300),
                true,
                SafeResolver::with_lookup(true, lookup),
            )
            .unwrap(),
        );
        let tasks: Vec<_> = (0..300)
            .map(|i| {
                let f = f.clone();
                tokio::spawn(async move {
                    f.get_document(&format!("http://a{i}.evil.localhost:{port}/c"))
                        .await
                })
            })
            .collect();
        for t in tasks {
            let r = t.await.unwrap();
            assert!(matches!(r, Err(FetchError::Transient(_))), "{r:?}");
        }
        // the attacker's lookups are still running; another domain is unaffected
        assert_eq!(now.load(Ordering::SeqCst), 8);
        let r = f
            .get_document(&format!("http://app.localhost:{port}/c"))
            .await
            .unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(max.load(Ordering::SeqCst), 8);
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

// --------------------------------------------------------------------------- robustness (Q6)

#[test]
fn hostile_cache_control_never_panics() {
    let s = settings();
    let long = "\"".repeat(200_000);
    let many = "max-age=\",".repeat(20_000);
    for v in [
        "max-age=\"",
        "max-age=\"\"",
        "max-age=\"1",
        "\"",
        "=",
        "max-age=",
        long.as_str(),
        many.as_str(),
    ] {
        let start = std::time::Instant::now();
        assert_eq!(
            cache_ttl([("Cache-Control", v)], &s),
            s.min_cache_ttl,
            "{v:.20}"
        );
        assert!(start.elapsed() < std::time::Duration::from_secs(1));
    }
    assert_eq!(cache_ttl([("Cache-Control", "max-age=\"600\"")], &s), 600);
}

#[tokio::test]
async fn resolver_with_hostile_cache_control() {
    let f = Script::new(vec![ok(Some("max-age=\""))]);
    let r = resolver(&f);
    r.resolve(CLIENT, Some(1000.0)).await.unwrap();
    r.resolve(CLIENT, Some(1001.0)).await.unwrap();
    assert_eq!(f.calls(), 1);
}

/// Panics, either while making the future or while it runs.
struct Panics {
    calls: AtomicUsize,
    in_future: bool,
}

impl MetadataFetcher for Panics {
    fn fetch<'a>(&'a self, _url: &'a str) -> BoxFuture<'a, Result<MetadataResponse, FetchError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if !self.in_future {
            panic!("fetcher bug");
        }
        Box::pin(async { panic!("fetcher bug") })
    }
}

#[tokio::test]
async fn a_panicking_fetch_is_a_rate_limited_failure() {
    for in_future in [false, true] {
        let f = Arc::new(Panics {
            calls: AtomicUsize::new(0),
            in_future,
        });
        let r = Arc::new(Resolver::new(settings(), f.clone()).unwrap());
        for t in [0.0, 1.0, 5.0] {
            let r = r.clone();
            let out = tokio::spawn(async move { r.resolve(CLIENT, Some(t)).await })
                .await
                .expect("resolve must not panic");
            assert_eq!(out.unwrap_err().reason, Reason::ClientMetadataInvalid);
        }
        assert_eq!(f.calls.load(Ordering::SeqCst), 1);
        let _ = r.resolve(CLIENT, Some(11.0)).await;
        assert_eq!(f.calls.load(Ordering::SeqCst), 2);
    }
}

/// Fails every fetch (terminal), counting per client_id.
struct AlwaysGone(Mutex<Vec<String>>);

impl MetadataFetcher for AlwaysGone {
    fn fetch<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<MetadataResponse, FetchError>> {
        self.0.lock().unwrap().push(url.to_string());
        Box::pin(async { status(404) })
    }
}

#[tokio::test]
async fn failures_are_bounded_and_evicted_oldest_first() {
    let mut s = settings();
    s.max_entries = 3;
    let f = Arc::new(AlwaysGone(Mutex::new(Vec::new())));
    let r = Resolver::new(s, f.clone()).unwrap();
    let id = |i: usize| format!("https://app{i}.example.com/c");
    for i in 0..4 {
        r.resolve(&id(i), Some(0.0)).await.unwrap_err();
    }
    assert_eq!(f.0.lock().unwrap().len(), 4);
    // 1..3 are still rate limited (no fetch); 0, the oldest, was evicted
    for i in 1..4 {
        r.resolve(&id(i), Some(1.0)).await.unwrap_err();
    }
    assert_eq!(f.0.lock().unwrap().len(), 4);
    r.resolve(&id(0), Some(1.0)).await.unwrap_err();
    assert_eq!(f.0.lock().unwrap().len(), 5);
}

/// Serves a valid document for any client_id, counting fetches.
struct AnyDoc(AtomicUsize);

impl MetadataFetcher for AnyDoc {
    fn fetch<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<MetadataResponse, FetchError>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            Ok(MetadataResponse {
                status: 200,
                headers: vec![],
                body: doc(url),
            })
        })
    }
}

#[tokio::test]
async fn documents_are_bounded_and_evicted_oldest_first() {
    let mut s = settings();
    s.max_entries = 2;
    let f = Arc::new(AnyDoc(AtomicUsize::new(0)));
    let r = Resolver::new(s, f.clone()).unwrap();
    let id = |i: usize| format!("https://app{i}.example.com/c");
    for i in 0..3 {
        r.resolve(&id(i), Some(0.0)).await.unwrap();
    }
    r.resolve(&id(1), Some(1.0)).await.unwrap();
    r.resolve(&id(2), Some(1.0)).await.unwrap();
    assert_eq!(f.0.load(Ordering::SeqCst), 3);
    r.resolve(&id(0), Some(1.0)).await.unwrap();
    assert_eq!(f.0.load(Ordering::SeqCst), 4);
}

/// Takes real time to fail.
struct SlowFail;

impl MetadataFetcher for SlowFail {
    fn fetch<'a>(&'a self, _url: &'a str) -> BoxFuture<'a, Result<MetadataResponse, FetchError>> {
        Box::pin(async {
            std::thread::sleep(std::time::Duration::from_millis(400));
            status(404)
        })
    }
}

#[tokio::test]
async fn min_fetch_interval_counts_from_completion() {
    let r = Resolver::new(settings(), Arc::new(SlowFail)).unwrap();
    r.resolve(CLIENT, Some(0.0)).await.unwrap_err();
    // the failure completed at ~0.4: at 10.2 it is still rate limited
    let start = std::time::Instant::now();
    r.resolve(CLIENT, Some(10.2)).await.unwrap_err();
    assert!(start.elapsed() < std::time::Duration::from_millis(200));
    let start = std::time::Instant::now();
    r.resolve(CLIENT, Some(10.5)).await.unwrap_err();
    assert!(start.elapsed() >= std::time::Duration::from_millis(400));
}

// --------------------------------------------------------------------------- client keys (R7)

mod client_keys {
    use super::*;
    use serde_json::Value;

    fn spec_case(id: &str) -> Value {
        let p = format!("{}/../spec/vectors/cimd.json", env!("CARGO_MANIFEST_DIR"));
        let v: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
        v["client_assertion"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == id)
            .unwrap()
            .clone()
    }

    /// Accepts every jti, so one vector assertion can be presented repeatedly.
    struct Fresh;
    impl ReplayStore for Fresh {
        fn insert_if_absent<'a>(
            &'a self,
            _k: &'a str,
            _t: u64,
        ) -> BoxFuture<'a, Result<bool, String>> {
            Box::pin(async { Ok(true) })
        }
    }

    struct Keys {
        outcomes: Vec<Result<MetadataResponse, FetchError>>,
        calls: AtomicUsize,
    }

    impl MetadataFetcher for Keys {
        fn fetch<'a>(
            &'a self,
            _url: &'a str,
        ) -> BoxFuture<'a, Result<MetadataResponse, FetchError>> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            let out = self.outcomes[n.min(self.outcomes.len()) - 1].clone();
            Box::pin(async move { out })
        }
    }

    fn json(v: &Value, cache: &str) -> Result<MetadataResponse, FetchError> {
        Ok(MetadataResponse {
            status: 200,
            headers: vec![("cache-control".into(), cache.into())],
            body: serde_json::to_vec(v).unwrap(),
        })
    }

    /// Runs the ca-jwks-uri assertion at `t0 + offset` for each offset; key set TTL 20 s,
    /// max_cache_ttl 60 s, refetch interval 30 s.
    async fn run(
        then: Result<MetadataResponse, FetchError>,
        offsets: &[f64],
    ) -> (Vec<Result<ClientAuthResult, WagError>>, usize) {
        let case = spec_case("ca-jwks-uri");
        let set = case["http"]["https://app.example.com/oauth/jwks.json"][0]["json"].clone();
        let mut s = CimdSettings::from_json(&case["settings"]).unwrap();
        s.min_cache_ttl = 1;
        s.max_cache_ttl = 60;
        let keys = Arc::new(Keys {
            outcomes: vec![json(&set, "max-age=20"), then],
            calls: AtomicUsize::new(0),
        });
        let auth = ClientAuthenticator::new(s, keys.clone(), Arc::new(Fresh)).unwrap();
        let metadata = ClientMetadata::from_json(&case["metadata"]).unwrap();
        let step = &case["steps"][0];
        let f = &step["form"];
        let form = ClientAuthForm {
            client_id: f["client_id"].as_str(),
            client_assertion_type: f["client_assertion_type"].as_str(),
            client_assertion: f["client_assertion"].as_str(),
            ..Default::default()
        };
        let t0 = step["now"].as_f64().unwrap();
        let mut out = Vec::new();
        for o in offsets {
            out.push(auth.authenticate(&form, &metadata, Some(t0 + o)).await);
        }
        (out, keys.calls.load(Ordering::SeqCst))
    }

    #[tokio::test]
    async fn follows_cache_ttl() {
        let (out, calls) = run(status(404), &[0.0, 10.0, 19.0]).await;
        for r in out {
            assert!(r.unwrap().authenticated);
        }
        assert_eq!(calls, 1);
    }

    #[tokio::test]
    async fn terminal_failure_drops_keys_at_once() {
        let dup = serde_json::json!({"keys": [
            {"kty": "oct", "kid": "a", "k": "AAAA"}, {"kty": "oct", "kid": "a", "k": "AAAA"}
        ]});
        for then in [
            status(404),
            json(&serde_json::json!({"keys": []}), "max-age=20"),
            json(&dup, "max-age=20"),
            Ok(MetadataResponse {
                status: 200,
                headers: vec![],
                body: vec![b' '; 16385],
            }),
            Err(FetchError::Refused("certificate".into())),
        ] {
            let (out, calls) = run(then, &[0.0, 31.0, 32.0]).await;
            assert!(out[0].as_ref().unwrap().authenticated);
            for r in &out[1..] {
                let e = r.as_ref().unwrap_err();
                assert_eq!(e.reason, Reason::ClientAssertionInvalid, "{e}");
                assert_eq!(e.error(), "invalid_client");
            }
            assert_eq!(calls, 2);
        }
    }

    fn form(case: &Value) -> ClientAuthForm<'_> {
        let f = &case["steps"][0]["form"];
        ClientAuthForm {
            client_id: f["client_id"].as_str(),
            client_assertion_type: f["client_assertion_type"].as_str(),
            client_assertion: f["client_assertion"].as_str(),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn revoked_keys_are_refetched_after_the_rate_limit() {
        let case = spec_case("ca-jwks-uri");
        let unknown = spec_case("ca-unknown-kid"); // same claims, kid "nope"
        let set = case["http"]["https://app.example.com/oauth/jwks.json"][0]["json"].clone();
        let keys = Arc::new(Keys {
            outcomes: vec![
                json(&set, "max-age=86400"),
                status(404),
                json(&set, "max-age=86400"),
            ],
            calls: AtomicUsize::new(0),
        });
        let s = CimdSettings::from_json(&case["settings"]).unwrap();
        let auth = ClientAuthenticator::new(s, keys.clone(), Arc::new(Fresh)).unwrap();
        let metadata = ClientMetadata::from_json(&case["metadata"]).unwrap();
        let t0 = case["steps"][0]["now"].as_f64().unwrap();
        let known = form(&case);
        auth.authenticate(&known, &metadata, Some(t0))
            .await
            .unwrap();
        // an unknown kid triggers a refetch, which fails terminally: keys dropped
        let e = auth
            .authenticate(&form(&unknown), &metadata, Some(t0 + 31.0))
            .await
            .unwrap_err();
        assert_eq!(e.reason, Reason::ClientAssertionInvalid);
        let e = auth
            .authenticate(&known, &metadata, Some(t0 + 40.0))
            .await
            .unwrap_err();
        assert_eq!(e.reason, Reason::ClientAssertionInvalid);
        assert_eq!(keys.calls.load(Ordering::SeqCst), 2);
        // once the rate limit passes the set is fetched again (not after max-age)
        assert!(
            auth.authenticate(&known, &metadata, Some(t0 + 61.0))
                .await
                .unwrap()
                .authenticated
        );
        assert_eq!(keys.calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn key_limits_apply_to_the_keys_member() {
        // {"keys": [17 keys], "KEYS": []}: the member the parser reads is the one counted
        let case = spec_case("ca-jwks-too-many");
        let mut jwks = case["metadata"]["jwks"].clone();
        assert!(jwks["keys"].as_array().unwrap().len() > 16);
        jwks["KEYS"] = serde_json::json!([]);
        let mut md = case["metadata"].clone();
        md["jwks"] = jwks.clone();
        let metadata = ClientMetadata::from_json(&md).unwrap();
        let s = CimdSettings::from_json(&case["settings"]).unwrap();
        let e = authenticate_client(
            &form(&case),
            &metadata,
            &s,
            &NoFetcher,
            &Fresh,
            case["steps"][0]["now"].as_f64(),
        )
        .await
        .unwrap_err();
        assert_eq!(e.reason, Reason::ClientAssertionInvalid);
        // the same set from a jwks_uri
        let mut md = case["metadata"].clone();
        md.as_object_mut().unwrap().remove("jwks");
        md["jwks_uri"] = "https://app.example.com/oauth/jwks.json".into();
        let metadata = ClientMetadata::from_json(&md).unwrap();
        let keys = Keys {
            outcomes: vec![json(&jwks, "max-age=600")],
            calls: AtomicUsize::new(0),
        };
        let e = authenticate_client(
            &form(&case),
            &metadata,
            &s,
            &keys,
            &Fresh,
            case["steps"][0]["now"].as_f64(),
        )
        .await
        .unwrap_err();
        assert_eq!(e.reason, Reason::ClientAssertionInvalid);
    }

    #[tokio::test]
    async fn transient_failure_keeps_keys_until_max_cache_ttl() {
        for then in [
            status(503),
            Err(FetchError::Transient("connection refused".into())),
        ] {
            let (out, calls) = run(then, &[0.0, 31.0, 59.0, 61.0]).await;
            assert!(out[1].as_ref().unwrap().authenticated);
            assert!(out[2].as_ref().unwrap().authenticated);
            let e = out[3].as_ref().unwrap_err();
            assert_eq!(e.reason, Reason::KeysUnavailable, "{e}");
            assert_eq!(e.status_code(), 503);
            assert_eq!(calls, 3);
        }
    }
    /// The first fetch never completes; later ones serve the vector's key set.
    struct StallsOnce {
        set: Value,
        calls: AtomicUsize,
    }

    impl MetadataFetcher for StallsOnce {
        fn fetch<'a>(
            &'a self,
            _url: &'a str,
        ) -> BoxFuture<'a, Result<MetadataResponse, FetchError>> {
            if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                Box::pin(std::future::pending())
            } else {
                let out = json(&self.set, "max-age=600");
                Box::pin(async move { out })
            }
        }
    }

    #[tokio::test]
    async fn a_cancelled_key_fetch_is_not_an_attempt() {
        // An unauthenticated request (here a garbage signature) dropped after one poll, mid
        // jwks_uri fetch, must not hold off the fetch for the refetch interval.
        let case = spec_case("ca-jwks-uri");
        let set = case["http"]["https://app.example.com/oauth/jwks.json"][0]["json"].clone();
        let keys = Arc::new(StallsOnce {
            set,
            calls: AtomicUsize::new(0),
        });
        let s = CimdSettings::from_json(&case["settings"]).unwrap();
        let auth = ClientAuthenticator::new(s, keys.clone(), Arc::new(Fresh)).unwrap();
        let metadata = ClientMetadata::from_json(&case["metadata"]).unwrap();
        let t0 = case["steps"][0]["now"].as_f64().unwrap();
        let good = form(&case);
        let assertion = good.client_assertion.unwrap();
        let (input, _) = assertion.rsplit_once('.').unwrap();
        let bad_assertion = format!("{input}.{}", "A".repeat(86));
        let bad = ClientAuthForm {
            client_assertion: Some(&bad_assertion),
            ..good.clone()
        };
        {
            let mut f = Box::pin(auth.authenticate(&bad, &metadata, Some(t0)));
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(std::future::Future::poll(f.as_mut(), &mut cx).is_pending());
        }
        assert_eq!(keys.calls.load(Ordering::SeqCst), 1);
        let r = auth.authenticate(&good, &metadata, Some(t0 + 1.0)).await;
        assert!(r.unwrap().authenticated);
        assert_eq!(keys.calls.load(Ordering::SeqCst), 2);
    }
}
