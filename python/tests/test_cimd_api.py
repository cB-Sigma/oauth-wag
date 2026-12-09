"""CIMD behaviour the vectors cannot express: caching, the SSRF-guarded fetcher, settings.

The fetcher tests never touch the network: resolvers are injected, and the only
servers are on 127.0.0.1 (reachable because ``allow_loopback`` is set).
"""

from __future__ import annotations

import asyncio
import datetime
import ipaddress
import json
import socket
import ssl
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, ClassVar

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from oauth_wag import ConfigError, HttpResponse, WagError, error_response
from oauth_wag.cimd import CimdSettings, ClientMetadata, FetchRefused, Resolver, SafeFetcher

CLIENT = "https://app.example.com/oauth/client.json"
SETTINGS = CimdSettings(issuer="https://as.example.com", token_endpoint="https://as.example.com/token")


def doc(**over: Any) -> bytes:
    d: dict[str, Any] = {"client_id": CLIENT, "token_endpoint_auth_method": "none", "client_name": "App"}
    d.update(over)
    return json.dumps(d).encode()


class Script:
    """A fetcher returning queued outcomes (HttpResponse or an exception), counting calls."""

    def __init__(self, *outcomes: Any) -> None:
        self.outcomes = list(outcomes)
        self.calls = 0

    def __call__(self, url: str) -> HttpResponse:
        self.calls += 1
        out = self.outcomes[min(self.calls, len(self.outcomes)) - 1]
        if isinstance(out, BaseException):
            raise out
        return out  # type: ignore[no-any-return]


def ok(body: bytes | None = None, cache: str | None = None) -> HttpResponse:
    return HttpResponse(200, doc() if body is None else body, {"cache-control": cache} if cache else {})


# --------------------------------------------------------------------------- Resolver


def test_resolver_caches_valid_documents_for_cache_ttl() -> None:
    f = Script(ok(cache="max-age=600"))
    r = Resolver(SETTINGS, fetcher=f)
    assert r.resolve(CLIENT, now=1000).client_name == "App"
    assert r.resolve(CLIENT, now=1599).client_name == "App"
    assert f.calls == 1
    r.resolve(CLIENT, now=1600)
    assert f.calls == 2


def test_resolver_never_caches_errors() -> None:
    f = Script(HttpResponse(404, b""), ok(doc(client_id="https://other.example/c")), ok())
    r = Resolver(SETTINGS, fetcher=f)
    with pytest.raises(WagError) as e1:
        r.resolve(CLIENT, now=0)
    assert e1.value.reason == "client_metadata_invalid"
    with pytest.raises(WagError) as e2:  # min_fetch_interval (10 s) later
        r.resolve(CLIENT, now=10)
    assert e2.value.reason == "client_id_mismatch"
    assert r.resolve(CLIENT, now=20).client_id == CLIENT
    assert f.calls == 3


def test_resolver_transient_failure_without_cache_is_503() -> None:
    for outcome in (ConnectionError("down"), TimeoutError(), HttpResponse(502, b"")):
        r = Resolver(SETTINGS, fetcher=Script(outcome))
        with pytest.raises(WagError) as info:
            r.resolve(CLIENT, now=0)
        assert info.value.reason == "client_metadata_unavailable"
        assert info.value.error == "invalid_client"
        assert info.value.status_code == 503
        status, headers, body = error_response(info.value)
        assert status == 503 and "Retry-After" in headers and body["error"] == "invalid_client"


def test_resolver_serves_stale_on_transient_failure_until_max_cache_ttl() -> None:
    f = Script(ok(), ConnectionError("down"))
    r = Resolver(SETTINGS, fetcher=f)
    r.resolve(CLIENT, now=0)
    assert r.resolve(CLIENT, now=300).client_id == CLIENT  # stale (min ttl 300), refresh failed
    assert r.resolve(CLIENT, now=86399).client_id == CLIENT
    assert f.calls == 3
    with pytest.raises(WagError) as info:
        r.resolve(CLIENT, now=86400)
    assert info.value.reason == "client_metadata_unavailable"


def test_resolver_terminal_failure_drops_the_cached_document() -> None:
    f = Script(ok(), HttpResponse(404, b""), ConnectionError("down"))
    r = Resolver(SETTINGS, fetcher=f)
    r.resolve(CLIENT, now=0)
    with pytest.raises(WagError):
        r.resolve(CLIENT, now=300)
    with pytest.raises(WagError) as info:  # nothing stale left to serve
        r.resolve(CLIENT, now=310)
    assert info.value.reason == "client_metadata_unavailable"


def test_resolver_refuses_redirects_and_refused_fetches() -> None:
    redirect = HttpResponse(302, b"", {"location": "https://evil.example/c"})
    with pytest.raises(WagError) as info:
        Resolver(SETTINGS, fetcher=Script(redirect)).resolve(CLIENT, now=0)
    assert info.value.reason == "client_metadata_invalid"
    with pytest.raises(WagError) as info:
        Resolver(SETTINGS, fetcher=Script(FetchRefused("special-use"))).resolve(CLIENT, now=0)
    assert info.value.reason == "client_metadata_invalid"


def test_resolver_checks_client_id_before_fetching() -> None:
    f = Script(ok())
    with pytest.raises(WagError) as info:
        Resolver(SETTINGS, fetcher=f).resolve("https://169.254.169.254/latest", now=0)
    assert info.value.reason == "client_id_invalid"
    assert f.calls == 0


def test_resolver_async() -> None:
    f = Script(ok(), ConnectionError("down"))
    r = Resolver(SETTINGS, fetcher=f)  # a sync fetcher also serves aresolve (in a thread)
    assert asyncio.run(r.aresolve(CLIENT, now=0)).client_id == CLIENT
    assert asyncio.run(r.aresolve(CLIENT, now=400)).client_id == CLIENT
    assert f.calls == 2


class Clock:
    def __init__(self, t: float = 0.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


class Counting:
    """A fetcher that counts calls and holds each fetch open for ``hold`` seconds."""

    def __init__(self, outcome: Any, hold: float = 0.2) -> None:
        self.outcome, self.hold, self.calls = outcome, hold, 0
        self._lock = threading.Lock()

    def __call__(self, url: str) -> HttpResponse:
        with self._lock:
            self.calls += 1
        time.sleep(self.hold)
        if isinstance(self.outcome, BaseException):
            raise self.outcome
        return self.outcome  # type: ignore[no-any-return]

    async def fetch_async(self, url: str) -> HttpResponse:
        with self._lock:
            self.calls += 1
        await asyncio.sleep(self.hold)
        if isinstance(self.outcome, BaseException):
            raise self.outcome
        return self.outcome  # type: ignore[no-any-return]


def _resolve_concurrently(r: Resolver, n: int) -> list[Any]:
    barrier = threading.Barrier(n)
    results: list[Any] = [None] * n

    def run(i: int) -> None:
        barrier.wait()
        try:
            results[i] = r.resolve(CLIENT)
        except WagError as exc:
            results[i] = exc

    threads = [threading.Thread(target=run, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    return results


@pytest.mark.parametrize("outcome", [ok(), ConnectionError("down"), HttpResponse(404, b"")])
def test_resolver_single_flight_sync(outcome: Any) -> None:
    f = Counting(outcome)
    r = Resolver(SETTINGS, fetcher=f, clock=Clock(1000))
    results = _resolve_concurrently(r, 50)
    assert f.calls == 1
    if isinstance(outcome, HttpResponse) and outcome.status == 200:
        assert all(m.client_id == CLIENT for m in results)
    else:
        assert len({(e.reason, e.detail) for e in results}) == 1


@pytest.mark.parametrize("outcome", [ok(), ConnectionError("down")])
def test_resolver_single_flight_async(outcome: Any) -> None:
    f = Counting(outcome, hold=0.05)
    r = Resolver(SETTINGS, fetcher=f, async_fetcher=f.fetch_async, clock=Clock(1000))

    async def run() -> list[Any]:
        return await asyncio.gather(*(r.aresolve(CLIENT) for _ in range(50)), return_exceptions=True)

    results = asyncio.run(run())
    assert f.calls == 1
    if isinstance(outcome, HttpResponse):
        assert all(isinstance(m, ClientMetadata) for m in results)
    else:
        assert all(isinstance(e, WagError) and e.reason == "client_metadata_unavailable" for e in results)


def test_resolver_single_flight_across_sync_and_async() -> None:
    f = Counting(ok(), hold=0.3)
    r = Resolver(SETTINGS, fetcher=f, clock=Clock(1000))  # aresolve runs the sync fetcher in a thread
    box: list[Any] = []
    t = threading.Thread(target=lambda: box.append(r.resolve(CLIENT)))
    t.start()
    time.sleep(0.1)

    async def run() -> list[Any]:
        return await asyncio.gather(*(r.aresolve(CLIENT) for _ in range(10)))

    assert all(m.client_id == CLIENT for m in asyncio.run(run()))
    t.join(5)
    assert box[0].client_id == CLIENT and f.calls == 1


@pytest.mark.parametrize(
    "outcome, reason",
    [
        (ConnectionError("down"), "client_metadata_unavailable"),
        (HttpResponse(503, b""), "client_metadata_unavailable"),
        (HttpResponse(404, b""), "client_metadata_invalid"),
        (ok(doc(client_id="https://other.example/c")), "client_id_mismatch"),
    ],
)
def test_resolver_rate_limits_fetches_after_a_failure(outcome: Any, reason: str) -> None:
    clock = Clock(1000)
    f = Counting(outcome, hold=0)
    r = Resolver(SETTINGS, fetcher=f, clock=clock)
    with pytest.raises(WagError) as first:
        r.resolve(CLIENT)
    assert (first.value.reason, f.calls) == (reason, 1)
    for t in (1000, 1001, 1005, 1009.9):
        clock.t = t
        with pytest.raises(WagError) as again:
            r.resolve(CLIENT)
        assert (again.value.reason, again.value.detail) == (first.value.reason, first.value.detail)
        assert again.value.status_code == first.value.status_code
        assert f.calls == 1  # no new fetch inside min_fetch_interval
    clock.t = 1010
    with pytest.raises(WagError):
        r.resolve(CLIENT)
    assert f.calls == 2
    f.outcome = ok()
    clock.t = 1019
    with pytest.raises(WagError):
        asyncio.run(r.aresolve(CLIENT))
    assert f.calls == 2
    clock.t = 1020
    assert r.resolve(CLIENT).client_id == CLIENT
    assert f.calls == 3


def test_resolver_rate_limit_keeps_serving_stale_after_transient_failure() -> None:
    clock = Clock(0)
    f = Counting(ok(), hold=0)
    r = Resolver(SETTINGS, fetcher=f, clock=clock)
    r.resolve(CLIENT)
    f.outcome = ConnectionError("down")
    clock.t = 300
    assert r.resolve(CLIENT).client_id == CLIENT  # stale, refresh failed
    clock.t = 305
    assert r.resolve(CLIENT).client_id == CLIENT
    assert f.calls == 2
    clock.t = 310
    assert r.resolve(CLIENT).client_id == CLIENT
    assert f.calls == 3


def test_resolver_min_fetch_interval_zero_disables_rate_limiting() -> None:
    s = CimdSettings(issuer="https://as.example.com", min_fetch_interval=0)
    f = Counting(ConnectionError("down"), hold=0)
    r = Resolver(s, fetcher=f, clock=Clock(0))
    for _ in range(3):
        with pytest.raises(WagError):
            r.resolve(CLIENT)
    assert f.calls == 3


# --------------------------------------------------------------------------- SafeFetcher: refusals


def resolver_for(mapping: dict[str, list[str]], calls: list[str] | None = None) -> Any:
    def resolve(host: str, port: int) -> list[str]:
        if calls is not None:
            calls.append(host)
        return mapping[host]

    return resolve


@pytest.mark.parametrize(
    "addresses",
    [["10.0.0.5"], ["93.184.215.14", "127.0.0.1"], ["2606:4700::1", "fd00::1"], ["::ffff:169.254.169.254"]],
)
def test_fetcher_refuses_if_any_address_is_special_use(addresses: list[str]) -> None:
    f = SafeFetcher(resolve=resolver_for({"app.example.com": addresses}))
    with pytest.raises(FetchRefused):
        f(CLIENT)


@pytest.mark.parametrize(
    "url",
    [
        "http://app.example.com/c",  # http without allow_loopback
        "https://localhost/c",
        "https://api.localhost/c",
        "https://127.0.0.1/c",
        "https://[::1]/c",
        "https://10.1.2.3/c",
        "https://user@app.example.com/c",
        "ftp://app.example.com/c",
    ],
)
def test_fetcher_refuses_without_resolving(url: str) -> None:
    calls: list[str] = []
    with pytest.raises(FetchRefused):
        SafeFetcher(resolve=resolver_for({}, calls))(url)
    assert calls == []


def test_fetcher_refuses_http_to_non_loopback_even_with_allow_loopback() -> None:
    with pytest.raises(FetchRefused):
        SafeFetcher(allow_loopback=True, resolve=resolver_for({"app.example.com": ["127.0.0.1"]}))(
            "http://app.example.com/c"
        )


@pytest.mark.parametrize(
    "host, addresses",
    [
        ("localhost", ["127.0.0.1", "93.184.215.14"]),
        ("localhost", ["2606:4700::1"]),
        ("app.localhost", ["93.184.215.14"]),
    ],
)
def test_fetcher_localhost_must_resolve_only_to_loopback(host: str, addresses: list[str]) -> None:
    calls: list[str] = []
    f = SafeFetcher(allow_loopback=True, resolve=resolver_for({host: addresses}, calls))
    with pytest.raises(FetchRefused):
        f(f"http://{host}/c")
    assert calls == [host]


def test_resolver_maps_ssrf_refusal_to_metadata_invalid() -> None:
    fetcher = SafeFetcher(resolve=resolver_for({"app.example.com": ["192.168.1.10"]}))
    with pytest.raises(WagError) as info:
        Resolver(SETTINGS, fetcher=fetcher).resolve(CLIENT, now=0)
    assert info.value.reason == "client_metadata_invalid"


@pytest.mark.parametrize(
    "error, reason",
    [
        (socket.gaierror(socket.EAI_AGAIN, "temporary failure"), "client_metadata_unavailable"),
        (socket.gaierror(socket.EAI_NONAME, "no such host"), "client_metadata_invalid"),
        (socket.gaierror("unclassified"), "client_metadata_invalid"),
    ],
    ids=["eai-again", "eai-noname", "unclassified"],
)
def test_fetcher_only_temporary_dns_failure_is_transient(error: Exception, reason: str) -> None:
    def resolve(host: str, port: int) -> list[str]:
        raise error

    with pytest.raises(WagError) as info:
        Resolver(SETTINGS, fetcher=SafeFetcher(resolve=resolve)).resolve(CLIENT, now=0)
    assert info.value.reason == reason


def test_fetcher_overall_timeout_includes_dns() -> None:
    def slow(host: str, port: int) -> list[str]:
        time.sleep(1)
        return ["93.184.215.14"]

    start = time.monotonic()
    with pytest.raises(TimeoutError):
        SafeFetcher(timeout=0.2, resolve=slow)(CLIENT)
    assert time.monotonic() - start < 0.9


# --------------------------------------------------------------------------- SafeFetcher: loopback servers


class Handler(BaseHTTPRequestHandler):
    routes: ClassVar[dict[str, tuple[int, dict[str, str], bytes]]] = {}
    seen: ClassVar[list[dict[str, Any]]] = []

    def do_GET(self) -> None:
        Handler.seen.append({"path": self.path, "headers": dict(self.headers)})
        if self.path == "/slow":
            time.sleep(1)
        status, headers, body = Handler.routes.get(self.path, (404, {}, b""))
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        if "Transfer-Encoding" not in headers:
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if headers.get("Transfer-Encoding") == "chunked":
            for i in range(0, len(body), 1000):
                part = body[i : i + 1000]
                self.wfile.write(b"%x\r\n%s\r\n" % (len(part), part))
            self.wfile.write(b"0\r\n\r\n")
        else:
            self.wfile.write(body)

    def log_message(self, *args: Any) -> None:
        pass


@pytest.fixture()
def server() -> Iterator[ThreadingHTTPServer]:
    Handler.routes, Handler.seen = {}, []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield srv
    srv.shutdown()
    srv.server_close()


def loopback_fetcher(**kw: Any) -> SafeFetcher:
    return SafeFetcher(allow_loopback=True, resolve=resolver_for({"localhost": ["127.0.0.1"]}), **kw)


def test_fetcher_get_with_accept_and_no_credentials(server: ThreadingHTTPServer) -> None:
    port = server.server_address[1]
    Handler.routes["/c.json"] = (200, {"Cache-Control": "max-age=600"}, b'{"a":1}')
    resp = loopback_fetcher()(f"http://localhost:{port}/c.json")
    assert (resp.status, resp.body, resp.headers["cache-control"]) == (200, b'{"a":1}', "max-age=600")
    headers = {k.lower(): v for k, v in Handler.seen[0]["headers"].items()}
    assert headers["accept"] == "application/json"
    assert "cookie" not in headers and "authorization" not in headers
    assert headers["host"] == f"localhost:{port}"


def test_fetcher_does_not_follow_redirects(server: ThreadingHTTPServer) -> None:
    port = server.server_address[1]
    Handler.routes["/c.json"] = (302, {"Location": f"http://localhost:{port}/other"}, b"")
    Handler.routes["/other"] = (200, {}, b"{}")
    resp = loopback_fetcher()(f"http://localhost:{port}/c.json")
    assert resp.status == 302
    assert [s["path"] for s in Handler.seen] == ["/c.json"]


@pytest.mark.parametrize("chunked", [False, True])
def test_fetcher_size_cap(server: ThreadingHTTPServer, chunked: bool) -> None:
    port = server.server_address[1]
    extra = {"Transfer-Encoding": "chunked"} if chunked else {}
    Handler.routes["/big"] = (200, extra, b"x" * 5121)
    Handler.routes["/fits"] = (200, extra, b"x" * 5120)
    f = loopback_fetcher(max_bytes=5120)
    with pytest.raises(FetchRefused):
        f(f"http://localhost:{port}/big")
    assert len(f(f"http://localhost:{port}/fits").body) == 5120


def test_fetcher_overall_timeout(server: ThreadingHTTPServer) -> None:
    port = server.server_address[1]
    Handler.routes["/slow"] = (200, {}, b"{}")
    with pytest.raises(TimeoutError):
        loopback_fetcher(timeout=0.3)(f"http://localhost:{port}/slow")


def test_fetcher_connects_only_to_the_checked_address(server: ThreadingHTTPServer) -> None:
    port = server.server_address[1]
    Handler.routes["/c"] = (200, {}, b"{}")
    calls: list[str] = []
    f = SafeFetcher(allow_loopback=True, resolve=resolver_for({"app.localhost": ["127.0.0.1"]}, calls))
    assert f(f"http://app.localhost:{port}/c").status == 200
    assert calls == ["app.localhost"]  # resolved once; http.client never resolved again


def test_resolver_end_to_end_over_loopback(server: ThreadingHTTPServer) -> None:
    port = server.server_address[1]
    client_id = f"http://localhost:{port}/client.json"
    Handler.routes["/client.json"] = (200, {}, doc(client_id=client_id))
    s = CimdSettings(issuer="https://as.example.com", allow_loopback=True)
    r = Resolver(s, fetcher=loopback_fetcher(max_bytes=s.max_document_bytes))
    assert r.resolve(client_id, now=0).client_id == client_id
    assert asyncio.run(r.aresolve(client_id, now=1)).client_id == client_id
    assert len(Handler.seen) == 1


def _tls_files(tmp: Path, name: str) -> tuple[str, str]:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = tmp / f"{name}.pem", tmp / f"{name}.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    return str(cert_path), str(key_path)


@pytest.mark.parametrize("cert_name, ok_", [("app.example.com", True), ("other.example.com", False)])
def test_fetcher_tls_pins_address_and_verifies_the_hostname(
    server: ThreadingHTTPServer, tmp_path: Path, cert_name: str, ok_: bool
) -> None:
    cert, key = _tls_files(tmp_path, cert_name)
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    server_ctx.load_cert_chain(cert, key)
    server.socket = server_ctx.wrap_socket(server.socket, server_side=True)
    port = server.server_address[1]
    Handler.routes["/oauth/client.json"] = (200, {}, b"{}")
    client_ctx = ssl.create_default_context(cafile=cert)
    sni: list[str | None] = []
    server_ctx.sni_callback = lambda sock, name, ctx: sni.append(name)  # type: ignore[assignment,misc,return-value]
    # app.example.com "resolves" to loopback, permitted only because allow_loopback is set.
    f = SafeFetcher(
        allow_loopback=True, resolve=resolver_for({"app.example.com": ["127.0.0.1"]}), ssl_context=client_ctx
    )
    url = f"https://app.example.com:{port}/oauth/client.json"
    if ok_:
        assert f(url).status == 200
        assert sni == ["app.example.com"]
    else:
        with pytest.raises(ssl.SSLCertVerificationError):
            f(url)


# --------------------------------------------------------------------------- SafeFetcher: hard deadline


class DripServer:
    """A raw 127.0.0.1 server that answers slowly: one byte every ``every`` seconds, forever.

    ``closed`` is set when the client side of the connection is gone (EOF or reset).
    """

    def __init__(self, prefix: bytes, drip: bytes = b"a", every: float = 0.4) -> None:
        self.prefix, self.drip, self.every = prefix, drip, every
        self.closed = threading.Event()
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        conn, _ = self.listener.accept()
        with conn:
            conn.settimeout(self.every)
            request = b""
            while b"\r\n\r\n" not in request:
                request += conn.recv(4096)
            conn.sendall(self.prefix)
            for _ in range(200):
                try:
                    if conn.recv(1) == b"":  # FIN: the client closed the socket
                        break
                except TimeoutError:
                    try:
                        conn.sendall(self.drip)
                    except OSError:
                        break
                    continue
                except OSError:
                    break
            self.closed.set()

    def close(self) -> None:
        self.listener.close()


def _fetch_threads() -> set[threading.Thread]:
    return {t for t in threading.enumerate() if t.name == "oauth-wag-fetch"}


@pytest.mark.parametrize(
    "prefix",
    [
        b"HTTP/1.1 200 OK\r\nX-Drip: ",  # headers dripped
        b"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n",  # body dripped
        b"HTTP/1.1 2",  # status line dripped
    ],
    ids=["headers", "body", "status"],
)
def test_fetcher_deadline_is_hard_against_a_drip_server(prefix: bytes) -> None:
    srv = DripServer(prefix)
    before = _fetch_threads()
    try:
        f = loopback_fetcher(timeout=1.0)
        start = time.monotonic()
        with pytest.raises(TimeoutError):
            f(f"http://localhost:{srv.port}/c")
        took = time.monotonic() - start
        assert took < 1.5
        # the worker thread and its socket are gone shortly after the deadline
        assert srv.closed.wait(1.0), "the fetch socket is still open after the deadline"
        stop = time.monotonic() + 1.0
        while _fetch_threads() - before and time.monotonic() < stop:
            time.sleep(0.02)
        assert not (_fetch_threads() - before), "the fetch worker thread outlived the deadline"
    finally:
        srv.close()


def test_resolver_deadline_is_transient() -> None:
    srv = DripServer(b"HTTP/1.1 200 OK\r\nX-Drip: ")
    try:
        client_id = f"http://localhost:{srv.port}/client.json"
        s = CimdSettings(issuer="https://as.example.com", allow_loopback=True, fetch_timeout=0.5)
        r = Resolver(s, fetcher=loopback_fetcher(timeout=s.fetch_timeout))
        with pytest.raises(WagError) as info:
            r.resolve(client_id, now=0)
        assert info.value.reason == "client_metadata_unavailable"
        assert srv.closed.wait(1.0)
    finally:
        srv.close()


class OneShotServer:
    """A raw 127.0.0.1 server that sends ``response`` (or nothing) to one request, then closes."""

    def __init__(self, response: bytes) -> None:
        self.response = response
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        conn, _ = self.listener.accept()
        with conn:
            conn.settimeout(2)
            request = b""
            while b"\r\n\r\n" not in request:
                request += conn.recv(4096)
            conn.sendall(self.response)

    def close(self) -> None:
        self.listener.close()


@pytest.mark.parametrize(
    "response, reason",
    [
        (b"garbage\r\n\r\n", "client_metadata_invalid"),  # BadStatusLine
        (b"HTTP/1.1 200 OK\r\nX: " + b"a" * 70000 + b"\r\n\r\n", "client_metadata_invalid"),  # LineTooLong
        (b"HTTP/1.1 200 OK\r\n" + b"X: a\r\n" * 120 + b"\r\n", "client_metadata_invalid"),  # too many headers
        (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n", "client_metadata_invalid"),
        (b"", "client_metadata_unavailable"),  # closed without a response: a connection error
    ],
    ids=["bad-status", "line-too-long", "too-many-headers", "bad-chunk", "no-response"],
)
def test_malformed_http_is_terminal(response: bytes, reason: str) -> None:
    srv = OneShotServer(response)
    try:
        client_id = f"http://localhost:{srv.port}/client.json"
        s = CimdSettings(issuer="https://as.example.com", allow_loopback=True)
        r = Resolver(s, fetcher=loopback_fetcher(timeout=2.0))
        with pytest.raises(WagError) as info:
            r.resolve(client_id, now=0)
        assert info.value.reason == reason
    finally:
        srv.close()


def test_is_special_use_rejects_non_addresses() -> None:
    from oauth_wag.cimd import is_special_use

    with pytest.raises(ValueError):
        is_special_use("app.example.com")
    assert ipaddress.ip_address("fe80::1%eth0")  # scoped addresses parse
    assert is_special_use("fe80::1%eth0")


# --------------------------------------------------------------------------- settings


@pytest.mark.parametrize(
    "over, code",
    [
        ({"surprise": 1}, "verifier_invalid"),
        ({"clock_skew": None}, "verifier_invalid"),
        ({"auth_methods": ["client_secret_basic"]}, "verifier_invalid"),
        ({"auth_methods": []}, "verifier_invalid"),
        ({"allow_query": "yes"}, "verifier_invalid"),
        ({"min_cache_ttl": 100000}, "verifier_invalid"),
        ({"min_fetch_interval": -1}, "verifier_invalid"),
        ({"min_fetch_interval": "10"}, "verifier_invalid"),
        ({"allowed_hosts": ["exa mple.com"]}, "verifier_invalid"),
        ({"max_document_bytes": (1 << 20) + 1}, "verifier_invalid"),
        ({"max_jwks_bytes": (1 << 20) + 1}, "verifier_invalid"),
        ({"max_jwks_bytes": 0}, "verifier_invalid"),
        ({"max_entries": 0}, "verifier_invalid"),
        ({"max_entries": True}, "verifier_invalid"),
        ({"issuer": "http://as.example.com"}, "issuer_invalid"),
    ],
)
def test_settings_are_strict(over: dict[str, Any], code: str) -> None:
    d: dict[str, Any] = {"issuer": "https://as.example.com", **over}
    with pytest.raises(ConfigError) as info:
        CimdSettings.from_dict(d)
    assert info.value.code == code


def test_settings_are_frozen_and_accept_integral_floats() -> None:
    s = CimdSettings.from_dict({"issuer": "https://as.example.com", "clock_skew": 30.0, "token_endpoint": None})
    assert s.clock_skew == 30 and isinstance(s.clock_skew, int)
    with pytest.raises(AttributeError):
        s.allow_loopback = True  # type: ignore[misc]


def test_settings_accept_the_upper_bounds() -> None:
    s = CimdSettings(issuer="https://as.example.com", max_document_bytes=1 << 20, max_jwks_bytes=1 << 20)
    assert (s.max_document_bytes, s.max_jwks_bytes, s.max_entries) == (1 << 20, 1 << 20, 10000)


# --------------------------------------------------------------------------- round 3/4: classification


@pytest.mark.parametrize(
    "error, reason",
    [
        (ConnectionRefusedError(), "client_metadata_unavailable"),
        (ConnectionResetError(), "client_metadata_unavailable"),
        (TimeoutError(), "client_metadata_unavailable"),
        (ssl.SSLCertVerificationError("certificate verify failed"), "client_metadata_invalid"),
        (ssl.SSLError("handshake failure"), "client_metadata_invalid"),
        (OSError(113, "No route to host"), "client_metadata_invalid"),
        (ValueError("odd"), "client_metadata_invalid"),
        (RuntimeError("odd"), "client_metadata_invalid"),
    ],
    ids=lambda v: type(v).__name__ if isinstance(v, BaseException) else v,
)
def test_resolver_error_classification(error: Exception, reason: str) -> None:
    with pytest.raises(WagError) as info:
        Resolver(SETTINGS, fetcher=Script(error)).resolve(CLIENT, now=0)
    assert info.value.reason == reason


def test_resolver_tls_certificate_failure_is_terminal(server: ThreadingHTTPServer, tmp_path: Path) -> None:
    cert, key = _tls_files(tmp_path, "other.example.com")
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    server_ctx.load_cert_chain(cert, key)
    server.socket = server_ctx.wrap_socket(server.socket, server_side=True)
    port = server.server_address[1]
    s = CimdSettings(issuer="https://as.example.com", allow_loopback=True)
    f = SafeFetcher(
        allow_loopback=True,
        resolve=resolver_for({"app.example.com": ["127.0.0.1"]}),
        ssl_context=ssl.create_default_context(cafile=cert),
    )
    with pytest.raises(WagError) as info:
        Resolver(s, fetcher=f).resolve(f"https://app.example.com:{port}/oauth/client.json", now=0)
    assert info.value.reason == "client_metadata_invalid"


# --------------------------------------------------------------------------- round 3: compression


def test_fetcher_sends_accept_encoding_identity(server: ThreadingHTTPServer) -> None:
    port = server.server_address[1]
    Handler.routes["/c.json"] = (200, {}, b"{}")
    loopback_fetcher()(f"http://localhost:{port}/c.json")
    headers = {k.lower(): v for k, v in Handler.seen[0]["headers"].items()}
    assert headers["accept-encoding"] == "identity"


@pytest.mark.parametrize("chunked", [False, True])
def test_fetcher_never_decodes_compressed_bodies(server: ThreadingHTTPServer, chunked: bool) -> None:
    import gzip

    port = server.server_address[1]
    extra = {"Transfer-Encoding": "chunked"} if chunked else {}
    small = gzip.compress(b'{"a":1}')
    Handler.routes["/small"] = (200, {"Content-Encoding": "gzip", **extra}, small)
    # many empty gzip members: tiny once decoded, but more than max_bytes on the wire
    Handler.routes["/members"] = (200, {"Content-Encoding": "gzip", **extra}, gzip.compress(b"") * 400)
    f = loopback_fetcher(max_bytes=5120)
    assert f(f"http://localhost:{port}/small").body == small  # raw bytes, not decoded
    with pytest.raises(FetchRefused):
        f(f"http://localhost:{port}/members")


def test_resolver_refuses_a_compressed_document(server: ThreadingHTTPServer) -> None:
    import gzip

    port = server.server_address[1]
    client_id = f"http://localhost:{port}/client.json"
    Handler.routes["/client.json"] = (200, {"Content-Encoding": "gzip"}, gzip.compress(doc(client_id=client_id)))
    s = CimdSettings(issuer="https://as.example.com", allow_loopback=True)
    with pytest.raises(WagError) as info:
        Resolver(s, fetcher=loopback_fetcher(max_bytes=s.max_document_bytes)).resolve(client_id, now=0)
    assert info.value.reason == "client_metadata_invalid"


# --------------------------------------------------------------------------- round 3: bounded state


def _client(i: int) -> str:
    return f"https://app{i}.example.com/oauth/client.json"


def test_resolver_bounds_cached_documents_by_max_entries() -> None:
    s = CimdSettings(issuer="https://as.example.com", max_entries=3)
    calls: list[str] = []

    def fetch(url: str) -> HttpResponse:
        calls.append(url)
        return HttpResponse(200, doc(client_id=url))

    r = Resolver(s, fetcher=fetch)
    assert r.max_entries == 3
    for i in range(5):
        r.resolve(_client(i), now=0)
    assert list(r._cache) == [_client(2), _client(3), _client(4)]  # oldest evicted first
    r.resolve(_client(4), now=1)
    assert len(calls) == 5  # still cached
    r.resolve(_client(0), now=1)
    assert len(calls) == 6 and _client(2) not in r._cache


def test_resolver_bounds_failure_records_by_max_entries_oldest_first() -> None:
    s = CimdSettings(issuer="https://as.example.com", max_entries=3)
    f = Counting(HttpResponse(404, b""), hold=0)
    r = Resolver(s, fetcher=f)
    for i in range(5):
        with pytest.raises(WagError):
            r.resolve(_client(i), now=0)
    assert list(r._failures) == [_client(2), _client(3), _client(4)]  # never cleared all at once
    with pytest.raises(WagError):
        r.resolve(_client(4), now=1)  # still rate limited: no new fetch
    assert f.calls == 5
    assert Resolver(s, max_entries=7).max_entries == 7


# --------------------------------------------------------------------------- round 4: robustness


def test_min_fetch_interval_runs_from_when_the_failure_completed() -> None:
    clock = Clock(1000)

    def slow_failure(url: str) -> HttpResponse:
        clock.t += 8  # the fetch takes 8 s, then fails
        return HttpResponse(404, b"")

    r = Resolver(SETTINGS, fetcher=Script(HttpResponse(404, b"")), clock=clock)
    r.fetcher = slow_failure
    with pytest.raises(WagError):
        r.resolve(CLIENT)
    assert r._failures[CLIENT].at == 1008
    clock.t = 1017  # 17 s after the start, 9 s after the failure: still rate limited
    calls = []
    r.fetcher = lambda url: calls.append(url) or HttpResponse(200, doc())  # type: ignore[func-returns-value]
    with pytest.raises(WagError):
        r.resolve(CLIENT)
    assert calls == []
    clock.t = 1018
    assert r.resolve(CLIENT).client_id == CLIENT


@pytest.mark.parametrize(
    "value",
    [
        'max-age="',
        'max-age="600',
        "max-age=" + "9" * 400,
        "max-age=-1",
        "=,=,=",
        " " * 50000 + "x" + " " * 50000 + "=",
        "max-age = 600",
        "max-age=٦٠٠",
    ],
)
def test_cache_ttl_never_throws_on_hostile_values(value: str) -> None:
    from oauth_wag.cimd import cache_ttl

    start = time.monotonic()
    ttl = cache_ttl({"cache-control": value}, SETTINGS)
    assert time.monotonic() - start < 0.5
    assert SETTINGS.min_cache_ttl <= ttl <= SETTINGS.max_cache_ttl


@pytest.mark.parametrize("bad", [None, "not a response", HttpResponse(200, None)])  # type: ignore[arg-type]
def test_unexpected_fetch_results_are_recorded_failures(bad: Any) -> None:
    clock = Clock(0)
    f = Counting(bad, hold=0)
    r = Resolver(SETTINGS, fetcher=f, clock=clock)
    with pytest.raises(WagError) as info:
        r.resolve(CLIENT)
    assert info.value.reason == "client_metadata_invalid"
    assert r._flights == {}
    with pytest.raises(WagError):
        r.resolve(CLIENT)
    assert f.calls == 1  # min_fetch_interval applies


def test_cancelled_aresolve_does_not_leak_its_flight() -> None:
    r = Resolver(SETTINGS, fetcher=Script(ok()), async_fetcher=Counting(ok(), hold=5).fetch_async)

    async def run() -> None:
        task = asyncio.ensure_future(r.aresolve(CLIENT, now=0))
        await asyncio.sleep(0.05)
        assert CLIENT in r._flights
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(run())
    assert r._flights == {}


# --------------------------------------------------------------------------- round 3/4: jwks_uri keys


JWKS_URI = "https://app.example.com/oauth/jwks.json"


def _assertion(key: Any, now: int, jti: str) -> str:
    from oauth_wag._jose import encode_compact

    header = {"typ": "client-authentication+jwt", "alg": "ES256", "kid": key.kid}
    payload = {"iss": CLIENT, "sub": CLIENT, "aud": SETTINGS.issuer, "jti": jti, "iat": now, "exp": now + 60}
    return encode_compact(header, payload, key)


def _form(key: Any, now: int, jti: str) -> dict[str, Any]:
    from oauth_wag.cimd import CLIENT_ASSERTION_TYPE

    return {"client_assertion_type": CLIENT_ASSERTION_TYPE, "client_assertion": _assertion(key, now, jti)}


def _jwks(*keys: Any) -> HttpResponse:
    return HttpResponse(200, json.dumps({"keys": [k.public_jwk() for k in keys]}).encode())


KEYED = ClientMetadata(client_id=CLIENT, auth_method="private_key_jwt", jwks_uri=JWKS_URI)


@pytest.mark.parametrize("mode", ["sync", "async"])
@pytest.mark.parametrize(
    "gone",
    [HttpResponse(404, b""), HttpResponse(200, b'{"keys":[]}'), HttpResponse(200, b"not json"), FetchRefused("x")],
    ids=["404", "empty-set", "invalid-set", "refused"],
)
def test_terminal_jwks_uri_failure_drops_the_cached_key(gone: Any, mode: str) -> None:
    from oauth_wag import SigningKey
    from oauth_wag.cimd import ClientAuthenticator

    key = SigningKey.generate("ES256", kid="k1")
    f = Script(_jwks(key), gone)
    auth = ClientAuthenticator(SETTINGS, fetcher=f, async_fetcher=None)

    def run(now: int, jti: str) -> Any:
        if mode == "sync":
            return auth.authenticate(_form(key, now, jti), KEYED, now=now)
        return asyncio.run(auth.aauthenticate(_form(key, now, jti), KEYED, now=now))

    result = run(1000, "a")
    assert (result.client_id, result.authenticated) == (CLIENT, True)
    assert run(1299, "b").authenticated  # cached for min_cache_ttl (no Cache-Control)
    assert f.calls == 1
    with pytest.raises(WagError) as info:  # after the cache TTL the jwks_uri is gone: old key refused
        run(1300, "c")
    assert (info.value.reason, info.value.error) == ("client_assertion_invalid", "invalid_client")
    assert f.calls == 2
    with pytest.raises(WagError) as info:  # rate limited, still refused (not keys_unavailable)
        run(1310, "d")
    assert info.value.reason == "client_assertion_invalid"


def test_transient_jwks_uri_failure_keeps_old_keys_until_max_cache_ttl() -> None:
    from oauth_wag import SigningKey
    from oauth_wag.cimd import ClientAuthenticator

    key = SigningKey.generate("ES256", kid="k1")
    f = Script(_jwks(key), HttpResponse(503, b""))
    auth = ClientAuthenticator(SETTINGS, fetcher=f)
    assert auth.authenticate(_form(key, 1000, "a"), KEYED, now=1000).authenticated
    assert auth.authenticate(_form(key, 5000, "b"), KEYED, now=5000).authenticated  # 503: old key kept
    assert auth.authenticate(_form(key, 87399, "c"), KEYED, now=87399).authenticated
    with pytest.raises(WagError) as info:  # max_cache_ttl after the last success
        auth.authenticate(_form(key, 87400, "d"), KEYED, now=87400)
    assert info.value.reason == "keys_unavailable"


def test_jwks_uri_cache_follows_cache_control_and_refetches_unknown_kid() -> None:
    from oauth_wag import SigningKey
    from oauth_wag.cimd import ClientAuthenticator

    k1, k2 = SigningKey.generate("ES256", kid="k1"), SigningKey.generate("ES256", kid="k2")
    first = HttpResponse(200, _jwks(k1).body, {"cache-control": "max-age=3600"})
    f = Script(first, _jwks(k1, k2))
    auth = ClientAuthenticator(SETTINGS, fetcher=f)
    auth.authenticate(_form(k1, 1000, "a"), KEYED, now=1000)
    auth.authenticate(_form(k1, 4599, "b"), KEYED, now=4599)
    assert f.calls == 1  # max-age=3600 honoured
    assert auth.authenticate(_form(k2, 4599, "c"), KEYED, now=4599).authenticated  # unknown kid: refetch
    assert f.calls == 2


def test_jwks_uri_read_limit_is_max_jwks_bytes() -> None:
    from oauth_wag import SigningKey
    from oauth_wag.cimd import ClientAuthenticator

    key = SigningKey.generate("ES256", kid="k1")
    s = CimdSettings(issuer=SETTINGS.issuer, max_jwks_bytes=100)
    auth = ClientAuthenticator(s, fetcher=Script(_jwks(key)))
    with pytest.raises(WagError) as info:
        auth.authenticate(_form(key, 1000, "a"), KEYED, now=1000)
    assert info.value.reason == "client_assertion_invalid"
    default = ClientAuthenticator(SETTINGS)
    assert isinstance(default.fetcher, SafeFetcher) and default.fetcher.max_bytes == 16384


def test_public_client_is_not_authenticated() -> None:
    from oauth_wag.cimd import ClientAuthenticator

    public = ClientMetadata(client_id=CLIENT, auth_method="none")
    result = ClientAuthenticator(SETTINGS).authenticate({"client_id": CLIENT}, public)
    assert (result.client_id, result.authenticated) == (CLIENT, False)
