"""Runs every case in spec/vectors/idjag.json against oauth_wag.idjag."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest
from conftest import load
from test_vectors import FailingStore, FakeHttp

from oauth_wag import IDJAG_REASONS, ConfigError, MemoryReplayStore, SignError, SigningKey, WagError
from oauth_wag import authorization_server_metadata as as_metadata
from oauth_wag._jose import b64u_decode, parse_jwks, verify_signature
from oauth_wag.idjag import IdJagGrant, IdJagVerifier, dispatch, idjag_replay_key, sign_idjag
from oauth_wag.replay import replay_key

IDJAG = load("idjag.json")
CASES = IDJAG["cases"]


def build(case: dict[str, Any], http: FakeHttp) -> IdJagVerifier:
    store: Any = FailingStore() if case.get("replay_store") == "failing" else MemoryReplayStore()
    return IdJagVerifier.from_config(
        case["verifier"], case["registrations"], fetcher=http, async_fetcher=http.fetch_async, replay_store=store
    )


def check(step: dict[str, Any], outcome: Any) -> None:
    exp = step["expect"]
    if exp["ok"]:
        assert isinstance(outcome, IdJagGrant), f"refused: {outcome}"
        assert outcome.user.issuer == exp["user"]["issuer"]
        assert outcome.user.tenant == exp["user"]["tenant"]
        assert outcome.user.subject == exp["user"]["subject"]
        assert outcome.client_id == exp["client_id"]
        assert outcome.scope == exp["scope"]
        assert list(outcome.resources) == exp["resources"]
        # email, email_verified and aud_sub: present exactly when expected
        assert outcome.email == exp.get("email")
        assert outcome.email_verified == exp.get("email_verified")
        assert outcome.aud_sub == exp.get("aud_sub")
        for k, v in exp.get("claims", {}).items():
            assert outcome.claims[k] == v
    else:
        assert isinstance(outcome, WagError), "accepted, expected " + exp["reason"]
        assert (outcome.reason, outcome.error) == (exp["reason"], exp["error"])
        assert outcome.actor == IDJAG["reasons"][exp["reason"]]["actor"]


@pytest.mark.parametrize("mode", ["sync", "async", "check-consume"])
@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_idjag_vector(case: dict[str, Any], mode: str) -> None:
    http = FakeHttp(case["http"])
    if "expect_config_error" in case:
        with pytest.raises(ConfigError) as info:
            build(case, http)
        assert info.value.code == case["expect_config_error"]
        return
    v = build(case, http)
    for step in case["steps"]:
        req = dict(step["request"])
        assertion = req.pop("assertion")
        kw: dict[str, Any] = {"now": step["now"], **req}
        try:
            if mode == "sync":
                outcome: Any = v.verify(assertion, **kw)
            elif mode == "async":
                outcome = asyncio.run(v.averify(assertion, **kw))
            else:
                outcome = v.check(assertion, **kw)
                v.consume(outcome, now=step["now"])
        except WagError as exc:
            outcome = exc
        check(step, outcome)


def test_reason_table_matches() -> None:
    ours = {k: {"error": e, "actor": a} for k, (e, a) in IDJAG_REASONS.items()}
    # user_unknown is raised by applications (resolve_user hook), not by the verifier.
    assert {k: v for k, v in ours.items() if k != "user_unknown"} == IDJAG["reasons"]


@pytest.mark.parametrize("case", IDJAG["dispatch"], ids=[c["id"] for c in IDJAG["dispatch"]])
def test_dispatch_vector(case: dict[str, Any]) -> None:
    assert dispatch(case["assertion"]) == case["expect"]


@pytest.mark.parametrize("case", IDJAG["sign"], ids=[c["id"] for c in IDJAG["sign"]])
def test_sign_vector(case: dict[str, Any], test_keys: dict[str, dict[str, Any]]) -> None:
    inp = dict(case["input"])
    jwk = test_keys[inp.pop("key")]
    key = SigningKey.from_jwk(jwk)
    if "error" in case["expect"]:
        with pytest.raises(SignError):
            sign_idjag(key, **inp)
        return
    token = sign_idjag(key, **inp)
    expected = case["expect"]["token"]
    h, p, s = token.split(".")
    eh, ep, _ = expected.split(".")
    # Header and payload are byte-identical (member order included); ECDSA signatures are
    # randomised here, so the signature is checked by verifying it.
    assert (h, p) == (eh, ep), (json.loads(b64u_decode(p)), json.loads(b64u_decode(ep)))
    (pub,) = parse_jwks({"keys": [jwk]})
    assert verify_signature(pub, json.loads(b64u_decode(h))["alg"], f"{h}.{p}".encode(), b64u_decode(s))
    if jwk["kty"] == "RSA":
        assert token == expected  # RSASSA-PKCS1-v1_5 is deterministic


@pytest.mark.parametrize("case", IDJAG["metadata"], ids=[c["id"] for c in IDJAG["metadata"]])
def test_metadata_vector(case: dict[str, Any]) -> None:
    inp = dict(case["input"])
    issuer, endpoint, base = inp.pop("issuer"), inp.pop("token_endpoint"), inp.pop("base", None)
    if "error" in case["expect"]:
        with pytest.raises(ValueError):
            as_metadata(issuer, endpoint, base, **inp)
    else:
        assert as_metadata(issuer, endpoint, base, **inp) == case["expect"]


def test_idjag_replay_key_is_the_wag_key() -> None:
    case = next(c for c in CASES if c["id"] == "accept-multi-tenant")
    v = build(case, FakeHttp({}))
    step = case["steps"][0]
    req = dict(step["request"])
    grant = v.check(req.pop("assertion"), now=step["now"], **req)
    assert idjag_replay_key(grant) == replay_key(grant.user.issuer, "tenant", "t-acme", grant.jti)
    single = next(c for c in CASES if c["id"] == "accept-rs256")
    v = build(single, FakeHttp({}))
    req = dict(single["steps"][0]["request"])
    grant = v.check(req.pop("assertion"), now=single["steps"][0]["now"], **req)
    assert idjag_replay_key(grant) == replay_key(grant.user.issuer, None, None, grant.jti)
