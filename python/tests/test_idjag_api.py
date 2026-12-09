"""ID-JAG behaviour beyond the vectors: check/consume, construction from objects, signer round trip."""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any

import pytest

from oauth_wag import (
    ConfigError,
    HttpResponse,
    MemoryReplayStore,
    SignError,
    SigningKey,
    WagError,
    default_fetcher,
    sign,
)
from oauth_wag._verify import _split
from oauth_wag.idjag import IdJagPolicy, IdJagRegistration, IdJagVerifier, dispatch, sign_idjag

AS = "https://as.example.com"
IDP = "https://idp.example.com"
MCP = "https://mcp.example.com/mcp"
CLIENT = "https://client.example.com/client.json"
KEY = SigningKey.generate("ES256", kid="k1")


def verifier(**kw: Any) -> IdJagVerifier:
    reg = IdJagRegistration(id="corp", issuer=IDP, jwks={"keys": [KEY.public_jwk()]}, policy=IdJagPolicy(), **kw)
    return IdJagVerifier(issuer=AS, resources=[MCP], registrations=[reg], clock=lambda: 1000.0)


def grant(**kw: Any) -> str:
    args: dict[str, Any] = {"issuer": IDP, "subject": "u1", "audience": AS, "client_id": CLIENT, "now": 1000}
    args.update(kw)
    return sign_idjag(KEY, **args)


def test_round_trip_and_check_does_not_spend_the_jti() -> None:
    v = verifier(trust_email=True)
    token = grant(resource=MCP, scope="a b", email="p@corp.example", claims={"email_verified": True})
    g = v.check(token, client_id=CLIENT)
    assert (g.user.subject, g.resources, g.scopes, g.email, g.email_verified) == (
        "u1",
        (MCP,),
        ["a", "b"],
        "p@corp.example",
        True,
    )
    assert v.check(token, client_id=CLIENT) == g  # not consumed yet
    v.consume(g)
    with pytest.raises(WagError) as info:
        v.consume(g)
    assert (info.value.reason, info.value.error, info.value.actor) == ("replay", "invalid_grant", "platform")
    with pytest.raises(WagError):
        v.verify(token, client_id=CLIENT)


def test_async_check_consume() -> None:
    v = verifier()
    token = grant()

    async def run() -> None:
        g = await v.acheck(token, client_id=CLIENT)
        await v.aconsume(g)
        with pytest.raises(WagError):
            await v.averify(token, client_id=CLIENT)

    asyncio.run(run())


def test_async_only_store_needs_averify() -> None:
    class AsyncOnly:
        async def ainsert_if_absent(self, key: str, ttl: int) -> bool:
            return True

    reg = IdJagRegistration(id="corp", issuer=IDP, jwks={"keys": [KEY.public_jwk()]}, policy=IdJagPolicy())
    v = IdJagVerifier(issuer=AS, resources=[MCP], registrations=[reg], replay_store=AsyncOnly())
    with pytest.raises(TypeError):
        v.verify(grant(), client_id=CLIENT, now=1000)
    g = v.check(grant(), client_id=CLIENT, now=1000)
    with pytest.raises(TypeError):  # a programming error, never replay_unavailable
        v.consume(g, now=1000)
    assert asyncio.run(v.averify(grant(), client_id=CLIENT, now=1000)).client_id == CLIENT


def test_errors_carry_the_idjag_mapping() -> None:
    v = verifier()
    with pytest.raises(WagError) as info:
        v.verify(grant(), client_id=None)
    e = info.value
    assert (e.reason, e.error, e.actor, e.status_code) == ("client_auth_required", "invalid_client", "client", 400)
    assert e.to_oauth()["error"] == "invalid_client"


def test_shared_replay_store_with_wag() -> None:
    store = MemoryReplayStore()
    reg = IdJagRegistration(id="corp", issuer=IDP, jwks={"keys": [KEY.public_jwk()]}, policy=IdJagPolicy())
    v = IdJagVerifier(issuer=AS, resources=[MCP], registrations=[reg], replay_store=store)
    v.verify(grant(jti="j1"), client_id=CLIENT, now=1000)
    assert len(store) == 1


def test_config_checks_verifier_before_registrations() -> None:
    with pytest.raises(ConfigError) as info:
        IdJagVerifier.from_config({"issuer": AS, "resources": []}, [{"id": "x"}])
    assert info.value.code == "verifier_invalid"


@pytest.mark.parametrize(
    "reg, code",
    [
        ({"tenant": "t1"}, "policy_invalid"),  # a tenant pin without multi_tenant would be ignored
        ({"multi_tenant": "yes", "tenant": "t1"}, "policy_invalid"),
        ({"policy": {"clients": []}}, "policy_invalid"),
        ({"policy": {"unknown": 1}}, "policy_invalid"),
        ({"max_lifetime": 0}, "policy_invalid"),
        ({"discovery": "saml"}, "keys_missing"),
        ({"policy": {"claims": {"email": ["p@corp.example"]}}}, "policy_invalid"),
        ({"policy": {"claims": {"email_verified": ["true"]}}}, "policy_invalid"),
        ({"policy": {"claims": {"email_verified": ["true"]}}, "trust_email": True}, "policy_invalid"),
        ({"policy": {"scopes": []}}, "policy_invalid"),
        ({"policy": {"claims": {"groups": []}}}, "policy_invalid"),
        ({"policy": {"claims": {"aud_sub": ["x"]}}, "trust_email": True}, "policy_invalid"),
        ({"algorithms": ["none"]}, "alg_forbidden"),
    ],
)
def test_registration_config_errors(reg: dict[str, Any], code: str) -> None:
    base: dict[str, Any] = {"id": "corp", "issuer": IDP, "jwks": {"keys": [KEY.public_jwk()]}, "policy": {}}
    base.update(reg)
    with pytest.raises(ConfigError) as info:
        IdJagVerifier.from_config({"issuer": AS, "resources": [MCP]}, [base])
    assert info.value.code == code


def test_policy_claims_on_trusted_claims_need_the_trust_flag() -> None:
    base: dict[str, Any] = {"id": "corp", "issuer": IDP, "jwks": {"keys": [KEY.public_jwk()]}}
    pol = {"claims": {"email": ["p@corp.example"], "aud_sub": ["x"]}}
    IdJagVerifier.from_config(
        {"issuer": AS, "resources": [MCP]}, [{**base, "policy": pol, "trust_email": True, "trust_aud_sub": True}]
    )


@pytest.mark.parametrize("mode", ["sync", "async"])
def test_consume_rechecks_expiry(mode: str) -> None:
    v = verifier()
    store = v.replay_store
    g = v.check(grant(ttl=60), client_id=CLIENT, now=1000)  # exp 1060, skew 30
    with pytest.raises(WagError) as info:
        if mode == "sync":
            v.consume(g, now=1090)
        else:
            asyncio.run(v.aconsume(g, now=1090))
    assert (info.value.reason, info.value.error) == ("expired", "invalid_grant")
    assert isinstance(store, MemoryReplayStore) and len(store) == 0  # the jti was not spent
    if mode == "sync":
        v.consume(g, now=1089)
    else:
        asyncio.run(v.aconsume(g, now=1089))


def test_single_tenant_registration_refuses_a_tenant_claim() -> None:
    v = verifier()
    with pytest.raises(WagError) as info:
        v.check(grant(tenant="t1"), client_id=CLIENT)
    assert info.value.reason == "tenant_unknown"


@pytest.mark.parametrize("scope", ["", " ", "   "])
def test_blank_scope_claim_counts_as_absent(scope: str) -> None:
    reg = IdJagRegistration(
        id="corp", issuer=IDP, jwks={"keys": [KEY.public_jwk()]}, policy=IdJagPolicy(default_scope="read")
    )
    v = IdJagVerifier(issuer=AS, resources=[MCP], registrations=[reg], clock=lambda: 1000.0)
    assert v.check(grant(scope=scope), client_id=CLIENT).scope == "read"


def test_huge_scope_parameter_is_linear() -> None:
    v = verifier()
    tokens = " ".join(f"s{i}" for i in range(60000))  # ~400 KB of distinct tokens
    assert len(tokens) > 400_000
    start = time.monotonic()
    assert len(_split(tokens + " " + tokens)) == 60000
    with pytest.raises(WagError) as info:
        v.check(grant(scope="s1 s2"), client_id=CLIENT, scope=tokens)
    assert info.value.reason == "scope_not_allowed"
    assert time.monotonic() - start < 2.0


def test_verifier_is_frozen() -> None:
    v = verifier()
    with pytest.raises(AttributeError):
        v.single_use = False  # type: ignore[misc]


def test_dispatch_and_signer_details() -> None:
    assert dispatch(grant()) == "idjag"
    assert dispatch(sign(KEY, issuer=IDP, subject="a", audience=AS)) == "wag"
    with pytest.raises(SignError):
        grant(resource=[MCP, MCP])
    with pytest.raises(SignError):
        grant(claims={"aud_tenant": "x"})
    with pytest.raises(SignError):
        grant(audience=[AS, MCP])


@pytest.mark.parametrize("mode", ["sync", "async"])
def test_consume_rechecks_expiry_without_single_use(mode: str) -> None:
    reg = IdJagRegistration(id="corp", issuer=IDP, jwks={"keys": [KEY.public_jwk()]}, policy=IdJagPolicy())
    v = IdJagVerifier(issuer=AS, resources=[MCP], registrations=[reg], single_use=False)
    g = v.check(grant(ttl=60), client_id=CLIENT, now=1000)  # exp 1060, skew 30
    with pytest.raises(WagError) as info:
        if mode == "sync":
            v.consume(g, now=1090)
        else:
            asyncio.run(v.aconsume(g, now=1090))
    assert info.value.reason == "expired"
    for _ in range(2):  # not single use: consuming twice in time is fine
        if mode == "sync":
            v.consume(g, now=1089)
        else:
            asyncio.run(v.aconsume(g, now=1089))


def test_allow_loopback_fetchers_refuse_non_loopback_http() -> None:
    """D-I7: the option admits only loopback http, checked before any network access."""
    reg = {"id": "corp", "issuer": "http://127.0.0.1:8443", "discovery": "oauth", "policy": {}}
    v = IdJagVerifier.from_config({"issuer": AS, "resources": [MCP], "allow_loopback": True}, [reg])
    assert v.fetcher is not default_fetcher
    for url in ("http://idp.example.com/jwks", "http://127.0.0.1.nip.io/jwks", "http://10.0.0.1/jwks"):
        with pytest.raises(ValueError, match="loopback"):
            v.fetcher(url)
        with pytest.raises(ValueError, match="loopback"):
            asyncio.run(v.async_fetcher(url))
    # off by default: the plain fetcher refuses every http URL, loopback included
    plain = IdJagVerifier.from_config({"issuer": AS, "resources": [MCP]}, [{**reg, "issuer": IDP}])
    assert plain.fetcher is default_fetcher
    with pytest.raises(ValueError, match="https"):
        plain.fetcher("http://127.0.0.1:8443/jwks")


def test_allow_loopback_discovery_refuses_a_public_http_jwks_uri() -> None:
    issuer = IDP  # the option on; discovery names a non-loopback http jwks_uri
    fetched: list[str] = []

    def fetch(url: str) -> HttpResponse:
        fetched.append(url)
        doc = {"issuer": issuer, "jwks_uri": "http://idp.example.com/jwks"}
        return HttpResponse(200, json.dumps(doc).encode())

    reg = {"id": "corp", "issuer": issuer, "discovery": "oauth", "policy": {}}
    v = IdJagVerifier.from_config(
        {"issuer": AS, "resources": [MCP], "allow_loopback": True}, [reg], fetcher=fetch, clock=lambda: 1000.0
    )
    with pytest.raises(WagError) as exc:
        v.check(grant(issuer=issuer), client_id=CLIENT)
    assert exc.value.reason == "keys_unavailable"
    assert fetched == [issuer + "/.well-known/oauth-authorization-server"]


def test_loopback_validated_registration_is_rechecked_without_the_option() -> None:
    reg = IdJagRegistration(
        id="corp", issuer="http://localhost", jwks={"keys": [KEY.public_jwk()]}, policy=IdJagPolicy()
    )
    IdJagVerifier(issuer=AS, resources=[MCP], registrations=[reg], allow_loopback=True)
    with pytest.raises(ConfigError) as exc:
        IdJagVerifier(issuer=AS, resources=[MCP], registrations=[reg])
    assert exc.value.code == "issuer_invalid"
