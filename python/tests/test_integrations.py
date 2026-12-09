"""Starlette token endpoint, MCP SDK and FastMCP helpers."""

from __future__ import annotations

from typing import Any

import pytest

from oauth_wag import Policy, Registration, SigningKey, Verifier, sign
from oauth_wag.access_tokens import AccessTokenIssuer

starlette = pytest.importorskip("starlette")
from starlette.applications import Starlette  # noqa: E402
from starlette.testclient import TestClient  # noqa: E402

from oauth_wag.mcp import WagTokenVerifier, wag_auth_routes  # noqa: E402

AS = "https://mcp.example.com"
RESOURCE = "https://mcp.example.com/mcp"
WIP = "https://wip.example.com"
GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer"


@pytest.fixture
def setup() -> tuple[SigningKey, Verifier, AccessTokenIssuer]:
    wip_key = SigningKey.generate("ES256", kid="wip")
    reg = Registration(
        id="acme",
        issuer=WIP,
        jwks={"keys": [wip_key.public_jwk()]},
        policy=Policy(subject_prefix="agent/", scopes=["tickets:read"], resources=[RESOURCE]),
    )
    v = Verifier(issuer=AS, registrations=[reg], require_resource=True)
    return wip_key, v, AccessTokenIssuer(AS, SigningKey.generate("ES256", kid="at"))


def test_token_endpoint_and_metadata(setup: Any) -> None:
    wip_key, v, tokens = setup
    app = Starlette(routes=wag_auth_routes(v, tokens, RESOURCE, scopes_supported=["tickets:read"]))
    c = TestClient(app, base_url=AS)
    md = c.get("/.well-known/oauth-authorization-server").json()
    assert md["token_endpoint"] == AS + "/token"
    assert "urn:ietf:params:oauth:grant-profile:wag" in md["authorization_grant_profiles_supported"]
    prm = c.get("/.well-known/oauth-protected-resource/mcp").json()
    assert prm["resource"] == RESOURCE and prm["authorization_servers"] == [AS]
    assert c.get("/jwks.json").json()["keys"][0]["kid"] == "at"

    grant = sign(wip_key, issuer=WIP, subject="agent/7", audience=AS, scope="tickets:read")
    r = c.post("/token", data={"grant_type": GRANT, "assertion": grant, "resource": RESOURCE})
    assert r.status_code == 200, r.text
    assert r.headers["cache-control"] == "no-store"
    body = r.json()
    assert body["token_type"] == "Bearer" and body["scope"] == "tickets:read" and body["expires_in"] == 300
    info = tokens.verify(body["access_token"], resource=RESOURCE)
    assert info is not None and info.subject == "agent/7" and info.claims["wag"]["iss"] == WIP
    assert tokens.verify(body["access_token"], resource="https://other.example/mcp") is None

    again = c.post("/token", data={"grant_type": GRANT, "assertion": grant, "resource": RESOURCE})
    assert again.status_code == 400 and again.json()["error"] == "invalid_grant"
    no_res = c.post(
        "/token", data={"grant_type": GRANT, "assertion": sign(wip_key, issuer=WIP, subject="agent/7", audience=AS)}
    )
    assert no_res.json()["error"] == "invalid_target"
    assert c.post("/token", data={"grant_type": "password"}).json()["error"] == "unsupported_grant_type"
    assert c.post("/token", json={"grant_type": GRANT}).status_code == 400

    mcp_verifier = WagTokenVerifier(tokens, RESOURCE)
    import asyncio

    at = asyncio.run(mcp_verifier.verify_token(body["access_token"]))
    assert at is not None and at.scopes == ["tickets:read"] and at.subject == "agent/7"
    assert asyncio.run(mcp_verifier.verify_token("nope")) is None


def test_fastmcp_provider(setup: Any) -> None:
    fastmcp = pytest.importorskip("fastmcp")
    from oauth_wag.fastmcp import WagAuthProvider

    wip_key, v, tokens = setup
    auth = WagAuthProvider(verifier=v, tokens=tokens, base_url=AS)
    server = fastmcp.FastMCP("tickets", auth=auth)

    @server.tool
    def ping() -> str:
        return "pong"

    app = server.http_app(path="/mcp")
    with TestClient(app, base_url=AS) as c:
        assert c.get("/.well-known/oauth-protected-resource/mcp").json()["resource"] == RESOURCE
        grant = sign(wip_key, issuer=WIP, subject="agent/7", audience=AS)
        tok = c.post("/token", data={"grant_type": GRANT, "assertion": grant, "resource": RESOURCE}).json()
        assert "access_token" in tok, tok
        init = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "t", "version": "1"},
            },
        }
        hdrs = {"accept": "application/json, text/event-stream"}
        assert c.post("/mcp", json=init, headers=hdrs).status_code == 401
        ok = c.post("/mcp", json=init, headers={**hdrs, "authorization": "Bearer " + tok["access_token"]})
        assert ok.status_code == 200, ok.text


def test_helpers_bind_tokens_to_the_mcp_resource(setup: Any) -> None:
    wip_key, v, tokens = setup
    c = TestClient(Starlette(routes=wag_auth_routes(v, tokens, RESOURCE)), base_url=AS)
    grant = sign(wip_key, issuer=WIP, subject="agent/7", audience=AS)
    r = c.post("/token", data={"grant_type": GRANT, "assertion": grant, "resource": "https://payroll.example/api"})
    assert r.status_code == 400 and r.json()["error"] == "invalid_target"
    lax = Verifier(issuer=AS, registrations=list(v._regs), require_resource=False)
    with pytest.raises(ValueError, match="require_resource"):
        wag_auth_routes(lax, tokens, RESOURCE)


def test_issuer_with_path_routes_match_metadata() -> None:
    iss = "https://example.com/as"
    wip_key = SigningKey.generate("ES256", kid="wip")
    reg = Registration(id="r", issuer=WIP, jwks={"keys": [wip_key.public_jwk()]}, policy=Policy(subject_prefix="a"))
    v = Verifier(issuer=iss, registrations=[reg], require_resource=True)
    tokens = AccessTokenIssuer(iss, SigningKey.generate())
    c = TestClient(
        Starlette(routes=wag_auth_routes(v, tokens, "https://example.com/mcp")), base_url="https://example.com"
    )
    md = c.get("/.well-known/oauth-authorization-server/as").json()
    assert md["token_endpoint"] == "https://example.com/as/token"
    assert c.get("/as/jwks.json").status_code == 200
    grant = sign(wip_key, issuer=WIP, subject="a1", audience=iss)
    r = c.post("/as/token", data={"grant_type": GRANT, "assertion": grant, "resource": "https://example.com/mcp"})
    assert r.status_code == 200, r.text


def test_callback_failures_become_server_error() -> None:
    from oauth_wag.starlette import jwks_route, token_route, well_known_path

    wip_key = SigningKey.generate("ES256", kid="wip")

    def boom(grant: Any) -> bool:
        raise ValueError("db down")

    reg = Registration(
        id="r", issuer=WIP, jwks={"keys": [wip_key.public_jwk()]}, policy=Policy(subject_prefix="a", check=boom)
    )
    v = Verifier(issuer=AS, registrations=[reg])
    c = TestClient(Starlette(routes=[token_route(v, lambda g: {"access_token": "x"})]), base_url=AS)
    r = c.post("/token", data={"grant_type": GRANT, "assertion": sign(wip_key, issuer=WIP, subject="a1", audience=AS)})
    assert r.status_code == 500 and r.json()["error"] == "server_error"
    assert (
        well_known_path("oauth-protected-resource", "https://a.example/mcp/")
        == "/.well-known/oauth-protected-resource/mcp/"
    )
    assert well_known_path("oauth-protected-resource", "https://a.example/") == "/.well-known/oauth-protected-resource"
    priv = {"keys": [{"kty": "EC", "d": "secret", "x": "1", "y": "2", "crv": "P-256"}]}
    c2 = TestClient(Starlette(routes=[jwks_route(priv)]))
    assert "d" not in c2.get("/jwks.json").json()["keys"][0]
