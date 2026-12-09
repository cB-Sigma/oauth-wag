"""Unit tests for the public API beyond the shared vectors."""

from __future__ import annotations

import asyncio
import json
import os
import time
from typing import Any

import pytest

from oauth_wag import (
    ConfigError,
    HttpResponse,
    MemoryReplayStore,
    Policy,
    Registration,
    SignError,
    SigningKey,
    TenantPin,
    Verifier,
    WagError,
    authorization_server_metadata,
    error_response,
    parse_token_request,
    sign,
)
from oauth_wag._keys import discovery_url
from oauth_wag.replay import replay_key

AS = "https://as.example.com"
WIP = "https://wip.example.com"


@pytest.fixture
def key() -> SigningKey:
    return SigningKey.generate("ES256", kid="k1")


def make_verifier(key: SigningKey, **kw: Any) -> Verifier:
    reg = Registration(
        id="acme",
        issuer=WIP,
        jwks={"keys": [key.public_jwk()]},
        policy=Policy(subject_prefix="agent/", scopes=["read"], default_scope="read"),
    )
    return Verifier(issuer=AS, registrations=[reg], **kw)


def test_roundtrip(key: SigningKey) -> None:
    v = make_verifier(key)
    token = sign(key, issuer=WIP, subject="agent/1", audience=AS, nickname="Helper")
    g = v.verify(token)
    assert (g.agent.issuer, g.agent.tenant, g.agent.subject) == (WIP, None, "agent/1")
    assert g.scope == "read" and g.scopes == ["read"]
    assert g.nickname == "Helper"
    with pytest.raises(WagError) as info:
        v.verify(token)
    assert info.value.reason == "replay"
    assert info.value.actor == "platform"
    assert info.value.to_oauth()["error"] == "invalid_grant"


@pytest.mark.parametrize("alg", ["ES256", "ES384", "EdDSA", "RS256", "PS256"])
def test_every_algorithm_roundtrips(alg: str) -> None:
    k = SigningKey.generate(alg)
    reg = Registration(
        id="r", issuer=WIP, jwks={"keys": [k.public_jwk()]}, algorithms=(alg,), policy=Policy(subjects=["a"])
    )
    v = Verifier(issuer=AS, registrations=[reg])
    assert v.verify(sign(k, issuer=WIP, subject="a", audience=[AS])).agent.subject == "a"


def test_async_roundtrip(key: SigningKey) -> None:
    v = make_verifier(key)
    token = sign(key, issuer=WIP, subject="agent/1", audience=AS)
    assert asyncio.run(v.averify(token)).agent.subject == "agent/1"


def test_policy_callback(key: SigningKey) -> None:
    reg = Registration(
        id="acme",
        issuer=WIP,
        jwks={"keys": [key.public_jwk()]},
        policy=Policy(subject_prefix="agent/", check=lambda g: g.claims.get("team") == "db"),
    )
    v = Verifier(issuer=AS, registrations=[reg])
    assert v.verify(sign(key, issuer=WIP, subject="agent/1", audience=AS, claims={"team": "db"}))
    with pytest.raises(WagError) as info:
        v.verify(sign(key, issuer=WIP, subject="agent/2", audience=AS, claims={"team": "web"}))
    assert info.value.reason == "agent_not_allowed"


def test_claude_tag_constructor() -> None:
    reg = Registration.claude_tag("org_1", Policy(default_scope="x", scopes=["x"]))
    assert reg.issuer == "https://identity.anthropic.com/agents"
    assert reg.jwks_uri == "https://identity.anthropic.com/agents/jwks.json" and reg.max_lifetime == 600
    assert reg.subject_prefix_rule == "wimse://identity.anthropic.com/org/org_1/agent/"


def test_config_errors(key: SigningKey) -> None:
    jwks = {"keys": [key.public_jwk()]}
    with pytest.raises(ConfigError) as info:
        Verifier(issuer="http://as.example.com", registrations=[])
    assert info.value.code == "issuer_invalid"
    with pytest.raises(ConfigError) as info:
        Verifier(issuer=AS, clock_skew=120, registrations=[])
    with pytest.raises(ConfigError) as info:
        Verifier(
            issuer=AS,
            registrations=[
                Registration(
                    id="a", issuer=WIP, jwks=jwks, tenant=TenantPin("tenant", "x"), policy=Policy(subjects=["s"])
                ),
                Registration(
                    id="b", issuer=WIP, jwks=jwks, tenant=TenantPin("org", "y"), policy=Policy(subjects=["s"])
                ),
            ],
        )
    assert info.value.code == "issuer_ambiguous"
    with pytest.raises(ConfigError) as info:
        Verifier(
            issuer=AS,
            registrations=[
                Registration(id="a", issuer=WIP, jwks=jwks, policy=Policy(subjects=["s"])),
                Registration(id="a", issuer=WIP + "/2", jwks=jwks, policy=Policy(subjects=["s"])),
            ],
        )
    assert info.value.code == "issuer_ambiguous"


def test_sign_errors(key: SigningKey) -> None:
    with pytest.raises(SignError):
        sign(key, issuer=WIP, subject="a", audience=AS, ttl=True)  # type: ignore[arg-type]
    with pytest.raises(SignError):
        sign(key, issuer=WIP, subject="a", audience=AS, claims={"scope": "x"})


def test_signing_key_jwk_roundtrip() -> None:
    for alg in ("ES256", "ES384", "EdDSA"):
        k = SigningKey.generate(alg, kid="x")
        assert k.public_jwk()["alg"] == alg and "d" not in k.public_jwk()
    with pytest.raises(ValueError):
        SigningKey(SigningKey.generate("ES384")._key, "ES256", None)


def test_discovery_url() -> None:
    assert discovery_url("https://a.example/t/1", "openid") == "https://a.example/t/1/.well-known/openid-configuration"
    assert (
        discovery_url("https://a.example/t/1", "oauth")
        == "https://a.example/.well-known/oauth-authorization-server/t/1"
    )
    assert discovery_url("https://a.example", "oauth") == "https://a.example/.well-known/oauth-authorization-server"


def test_key_cache_ttl(key: SigningKey) -> None:
    calls = []

    def fetch(url: str) -> HttpResponse:
        calls.append(url)
        return HttpResponse(200, json.dumps({"keys": [key.public_jwk()]}).encode())

    reg = Registration(id="r", issuer=WIP, jwks_uri=WIP + "/jwks", policy=Policy(subject_prefix="a"))
    v = Verifier(issuer=AS, registrations=[reg], fetcher=fetch, key_cache_ttl=100)
    t0 = 1_800_000_000
    for i, dt in enumerate((0, 50, 99, 100, 150)):
        tok = sign(key, issuer=WIP, subject="a1", audience=AS, now=t0 + dt, jti=f"j{i}")
        v.verify(tok, now=t0 + dt)
    assert len(calls) == 2


def test_default_fetcher_refuses_http() -> None:
    from oauth_wag import default_fetcher

    with pytest.raises(ValueError):
        default_fetcher("http://example.com/jwks")


def test_memory_store_expiry_and_bound() -> None:
    now = [0.0]
    s = MemoryReplayStore(max_entries=2, clock=lambda: now[0])
    assert s.insert_if_absent("a", 10) and not s.insert_if_absent("a", 10)
    assert s.insert_if_absent("b", 10)
    with pytest.raises(RuntimeError):
        s.insert_if_absent("c", 10)
    now[0] = 11
    assert s.insert_if_absent("a", 10) and len(s) == 1


def test_replay_key_separates_components() -> None:
    assert replay_key("i", "c", "t", "j") != replay_key("i", None, None, "j")
    assert replay_key("i", "c", "t", "j") != replay_key("i", "c", "tj", "")
    assert replay_key("i", "c", "", "j") != replay_key("i", "c", None, "j")


def test_token_request_parsing() -> None:
    grant = "urn:ietf:params:oauth:grant-type:jwt-bearer"
    r = parse_token_request({"grant_type": [grant], "assertion": ["x"], "resource": ["https://r"]})
    assert (r.assertion, r.resource, r.scope) == ("x", "https://r", None)
    from oauth_wag import TokenRequestError

    for form in (
        {"grant_type": "client_credentials", "assertion": "x"},
        {"grant_type": grant},
        {"grant_type": grant, "assertion": ["x", "y"]},
    ):
        with pytest.raises(TokenRequestError):
            parse_token_request(form)


def test_error_response_retry_after() -> None:
    status, headers, body = error_response(WagError("keys_unavailable", "down"))
    assert status == 503 and headers["Retry-After"] and body["error"] == "temporarily_unavailable"
    status, headers, body = error_response(WagError("scope_not_allowed"))
    assert status == 400 and body["error"] == "invalid_scope" and "administrator" in body["error_description"]


def test_metadata_rejects_bad_token_endpoint() -> None:
    with pytest.raises(ValueError):
        authorization_server_metadata(AS, "http://as.example.com/token")


@pytest.mark.skipif(not os.environ.get("OAUTH_WAG_REDIS_URL"), reason="set OAUTH_WAG_REDIS_URL to run")
def test_redis_stores(key: SigningKey) -> None:
    import redis
    import redis.asyncio as aredis

    from oauth_wag import AsyncRedisReplayStore, RedisReplayStore

    url = os.environ["OAUTH_WAG_REDIS_URL"]
    client = redis.Redis.from_url(url)
    client.flushdb()
    v = make_verifier(key, replay_store=RedisReplayStore(client))
    tok = sign(key, issuer=WIP, subject="agent/1", audience=AS)
    v.verify(tok)
    with pytest.raises(WagError, match="replay"):
        v.verify(tok)
    ttl = client.ttl(
        replay_key(
            WIP, None, None, json.loads(__import__("base64").urlsafe_b64decode(tok.split(".")[1] + "==="))["jti"]
        )
    )
    assert 0 < ttl <= 90

    async def run() -> None:
        ac = aredis.Redis.from_url(url)
        av = make_verifier(key, replay_store=AsyncRedisReplayStore(ac))
        t2 = sign(key, issuer=WIP, subject="agent/2", audience=AS)
        await av.averify(t2)
        with pytest.raises(WagError, match="replay"):
            await av.averify(t2)
        await ac.aclose()

    asyncio.run(run())
    assert time.time()


def test_policy_types_are_strict(key: SigningKey) -> None:
    jwks = {"keys": [key.public_jwk()]}
    for bad in (
        Policy(subjects="agent/alice"),
        Policy(subject_prefix="a", scopes="read"),  # type: ignore[arg-type]
        Policy(claims={"role": "admin"}),
        Policy(subject_prefix="a", resources="https://x"),  # type: ignore[dict-item]
        Policy(subject_prefix="a", claims={"nickname": ["Ops"]}),
        Policy(subjects=[]),
    ):
        with pytest.raises(ConfigError) as info:
            Verifier(issuer=AS, registrations=[Registration(id="r", issuer=WIP, jwks=jwks, policy=bad)])
        assert info.value.code == "policy_invalid"
    with pytest.raises(ConfigError):
        Registration.from_dict(
            {"id": "r", "issuer": WIP, "jwks": jwks, "policy": {"subject_prefix": "a"}, "subject_prefix_rule": ""}
        )


def test_async_lock_works_across_event_loops(key: SigningKey) -> None:
    def fetch(url: str) -> HttpResponse:
        return HttpResponse(200, json.dumps({"keys": [key.public_jwk()]}).encode())

    async def afetch(url: str) -> HttpResponse:
        await asyncio.sleep(0)
        return fetch(url)

    reg = Registration(id="r", issuer=WIP, jwks_uri=WIP + "/jwks", policy=Policy(subject_prefix="a"))
    v = Verifier(issuer=AS, registrations=[reg], async_fetcher=afetch, key_cache_ttl=1)
    for _ in range(3):

        async def burst() -> None:
            toks = [sign(key, issuer=WIP, subject="a1", audience=AS) for _ in range(5)]
            await asyncio.gather(*(v.averify(t) for t in toks))

        asyncio.run(burst())


def test_verifier_is_frozen_and_checks_store(key: SigningKey) -> None:
    import dataclasses

    v = make_verifier(key)
    with pytest.raises(dataclasses.FrozenInstanceError):
        v.clock_skew = 10**9  # type: ignore[misc]

    class AsyncOnly:
        async def ainsert_if_absent(self, key: str, ttl: int) -> bool:
            return True

    av = make_verifier(key, replay_store=AsyncOnly())
    with pytest.raises(TypeError):
        av.verify(sign(key, issuer=WIP, subject="agent/1", audience=AS))
    assert asyncio.run(av.averify(sign(key, issuer=WIP, subject="agent/1", audience=AS)))
    with pytest.raises(ConfigError):
        make_verifier(key, replay_store=object())
    with pytest.raises(ConfigError):
        Verifier.from_config({}, [])
    with pytest.raises(ConfigError):
        Registration.from_dict({"issuer": WIP})


def test_loopback_and_query_rules() -> None:
    from oauth_wag._config import check_issuer_url

    for ok in ("http://[::1]", "http://[::1]:8000", "http://localhost:3000", "http://127.0.0.1"):
        check_issuer_url(ok, allow_loopback_http=True)
    for bad in ("http://example.com", "http://localhost.evil.example"):
        with pytest.raises(ValueError):
            check_issuer_url(bad, allow_loopback_http=True)
    check_issuer_url("https://idp.example/jwks?v=2", allow_query=True)
    with pytest.raises(ValueError):
        check_issuer_url("https://idp.example/x?v=2")


def test_slow_key_endpoint_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    import oauth_wag._keys as keys

    def slow(url: str, deadline: float) -> HttpResponse:
        time.sleep(3)
        return HttpResponse(200, b"{}")

    monkeypatch.setattr(keys, "FETCH_TIMEOUT", 0.5)
    monkeypatch.setattr(keys, "_fetch_blocking", slow)
    t0 = time.monotonic()
    with pytest.raises(TimeoutError):
        keys.default_fetcher("https://idp.example/jwks")
    assert time.monotonic() - t0 < 2


def test_metadata_keeps_string_values() -> None:
    md = authorization_server_metadata(AS, AS + "/token", {"grant_types_supported": "authorization_code"})
    assert md["grant_types_supported"] == ["authorization_code", "urn:ietf:params:oauth:grant-type:jwt-bearer"]
