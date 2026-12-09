"""Runs every case in spec/vectors against the Python implementation."""

from __future__ import annotations

import asyncio
import json
from collections import Counter
from typing import Any

import pytest
from conftest import load

from oauth_wag import (
    ConfigError,
    HttpResponse,
    MemoryReplayStore,
    SignError,
    SigningKey,
    Verifier,
    WagError,
    authorization_server_metadata,
    protected_resource_metadata,
    sign,
)
from oauth_wag._jose import b64u_decode, parse_jwks, verify_signature

VERIFY = load("verify.json")
SIGN = load("sign.json")
METADATA = load("metadata.json")


class FakeHttp:
    def __init__(self, routes: dict[str, list[dict[str, Any]]]) -> None:
        self.routes = routes
        self.calls: Counter[str] = Counter()

    def __call__(self, url: str) -> HttpResponse:
        self.calls[url] += 1
        if url not in self.routes:
            raise ConnectionError(f"unexpected fetch {url}")
        seq = self.routes[url]
        r = seq[min(self.calls[url], len(seq)) - 1]
        if "json" in r:
            body = json.dumps(r["json"]).encode()
        else:
            body = r.get("body", "").encode()
        return HttpResponse(r["status"], body)

    async def fetch_async(self, url: str) -> HttpResponse:
        return self(url)


class FailingStore:
    def insert_if_absent(self, key: str, ttl: int) -> bool:
        raise ConnectionError("down")

    async def ainsert_if_absent(self, key: str, ttl: int) -> bool:
        raise ConnectionError("down")


def build(case: dict[str, Any], http: FakeHttp) -> Verifier:
    store: Any = FailingStore() if case.get("replay_store") == "failing" else MemoryReplayStore()
    return Verifier.from_config(
        case["verifier"], case["registrations"], fetcher=http, async_fetcher=http.fetch_async, replay_store=store
    )


def check(step: dict[str, Any], outcome: Any) -> None:
    exp = step["expect"]
    if exp["ok"]:
        assert not isinstance(outcome, WagError), f"refused: {outcome}"
        assert outcome.agent.issuer == exp["agent"]["issuer"]
        assert outcome.agent.tenant == exp["agent"]["tenant"]
        assert outcome.agent.subject == exp["agent"]["subject"]
        assert outcome.scope == exp["scope"]
        for k, v in exp.get("claims", {}).items():
            assert outcome.claims[k] == v
    else:
        assert isinstance(outcome, WagError), "accepted, expected " + exp["reason"]
        assert (outcome.reason, outcome.error) == (exp["reason"], exp["error"])


CASES = VERIFY["cases"]


@pytest.mark.parametrize("mode", ["sync", "async"])
@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_verify_vector(case: dict[str, Any], mode: str) -> None:
    http = FakeHttp(case["http"])
    if "expect_config_error" in case:
        with pytest.raises(ConfigError) as info:
            build(case, http)
        assert info.value.code == case["expect_config_error"]
        return
    v = build(case, http)
    for step in case["steps"]:
        req = step["request"]
        kw = {"resource": req.get("resource"), "scope": req.get("scope"), "now": step["now"]}
        try:
            if mode == "sync":
                outcome: Any = v.verify(req["assertion"], **kw)
            else:
                outcome = asyncio.run(v.averify(req["assertion"], **kw))
        except WagError as exc:
            outcome = exc
        check(step, outcome)
    for url, n in case.get("expect_fetches", {}).items():
        assert http.calls[url] == n, f"{url}: {http.calls[url]} fetches, expected {n}"


@pytest.mark.parametrize("v", VERIFY["replay_keys"], ids=lambda v: v["jti"])
def test_replay_key_vector(v: dict[str, Any]) -> None:
    from oauth_wag.replay import replay_key

    assert replay_key(v["issuer"], v["tenant_claim"], v["tenant_value"], v["jti"]) == v["key"]


def test_reason_table_matches() -> None:
    from oauth_wag import REASONS

    assert {k: {"error": e, "actor": a} for k, (e, a) in REASONS.items()} == VERIFY["reasons"]


@pytest.mark.parametrize("case", SIGN["cases"], ids=[c["id"] for c in SIGN["cases"]])
def test_sign_vector(case: dict[str, Any], test_keys: dict[str, dict[str, Any]]) -> None:
    inp = dict(case["input"])
    jwk = test_keys[inp.pop("key")]
    key = SigningKey.from_jwk(jwk)
    if "error" in case["expect"]:
        with pytest.raises(SignError):
            sign(key, **inp)
        return
    token = sign(key, **inp)
    h, p, s = token.split(".")
    header = json.loads(b64u_decode(h))
    payload = json.loads(b64u_decode(p))
    assert header == case["expect"]["header"]
    if case["expect"].get("jti_generated"):
        jti = payload.pop("jti")
        assert isinstance(jti, str) and len(jti) >= 22
    assert payload == case["expect"]["payload"]
    (pub,) = parse_jwks({"keys": [jwk]})
    assert verify_signature(pub, header["alg"], f"{h}.{p}".encode(), b64u_decode(s))


@pytest.mark.parametrize("case", METADATA["cases"], ids=[c["id"] for c in METADATA["cases"]])
def test_metadata_vector(case: dict[str, Any]) -> None:
    fn: Any = authorization_server_metadata if case["kind"] == "authorization_server" else protected_resource_metadata
    inp = case["input"]
    if case["kind"] == "authorization_server":
        call = lambda: fn(inp["issuer"], inp["token_endpoint"], inp.get("base"))  # noqa: E731
    else:
        rest = {k: v for k, v in inp.items() if k not in ("resource", "authorization_servers")}
        call = lambda: fn(inp["resource"], inp["authorization_servers"], **rest)  # noqa: E731
    if "error" in case["expect"]:
        with pytest.raises(ValueError):
            call()
    else:
        assert call() == case["expect"]
