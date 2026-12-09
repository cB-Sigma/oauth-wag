"""Runs every entry in spec/vectors/cimd.json against oauth_wag.cimd."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
from conftest import load
from test_vectors import FailingStore, FakeHttp

from oauth_wag import CIMD_REASONS, MemoryReplayStore, WagError
from oauth_wag.cimd import (
    CimdSettings,
    ClientAuthenticator,
    ClientMetadata,
    authenticate_client,
    cache_ttl,
    check_client_id,
    client_assertion_replay_key,
    is_special_use,
    matches_redirect_uri,
    validate_document,
)

CIMD = load("cimd.json")
DEFAULT = CimdSettings.from_dict(CIMD["default_settings"])


def settings_of(entry: dict[str, Any]) -> CimdSettings:
    return CimdSettings.from_dict(entry["settings"]) if "settings" in entry else DEFAULT


def test_reason_table_matches() -> None:
    assert {k: {"error": e, "actor": a} for k, (e, a) in CIMD_REASONS.items()} == CIMD["reasons"]


@pytest.mark.parametrize("case", CIMD["client_id"], ids=lambda c: c["url"])
def test_client_id_vector(case: dict[str, Any]) -> None:
    s = settings_of(case)
    if case["expect"] == "ok":
        check_client_id(case["url"], s)
        return
    with pytest.raises(WagError) as info:
        check_client_id(case["url"], s)
    assert info.value.reason == case["expect"]
    assert info.value.error == CIMD["reasons"][case["expect"]]["error"]


@pytest.mark.parametrize("case", CIMD["special_use"], ids=lambda c: c["ip"])
def test_special_use_vector(case: dict[str, Any]) -> None:
    assert is_special_use(case["ip"]) is case["special"]


@pytest.mark.parametrize("case", CIMD["documents"], ids=lambda c: c["id"])
@pytest.mark.parametrize("as_bytes", [False, True], ids=["str", "bytes"])
def test_document_vector(case: dict[str, Any], as_bytes: bool) -> None:
    body: Any = case["body"].encode("utf-8") if as_bytes else case["body"]
    exp = case["expect"]
    try:
        outcome: Any = validate_document(case["client_id"], body, settings_of(case))
    except WagError as exc:
        outcome = exc
    if not exp["ok"]:
        assert isinstance(outcome, WagError), "accepted, expected " + exp["reason"]
        assert (outcome.reason, outcome.error) == (exp["reason"], exp["error"])
        return
    assert isinstance(outcome, ClientMetadata), f"refused: {outcome}"
    assert outcome.client_id == exp["client_id"]
    assert outcome.auth_method == exp["auth_method"]
    assert list(outcome.grant_types) == exp["grant_types"]
    assert list(outcome.response_types) == exp["response_types"]
    if "redirect_uris" in exp:
        assert list(outcome.redirect_uris) == exp["redirect_uris"]
    if "jwks_uri" in exp:
        assert outcome.jwks_uri == exp["jwks_uri"]


@pytest.mark.parametrize("case", CIMD["redirect_uris"], ids=lambda c: c["uri"])
def test_redirect_uri_vector(case: dict[str, Any]) -> None:
    assert matches_redirect_uri(case["redirect_uris"], case["uri"]) is case["match"]


@pytest.mark.parametrize("case", CIMD["cache"], ids=lambda c: c["description"])
def test_cache_vector(case: dict[str, Any]) -> None:
    assert cache_ttl(case["headers"], DEFAULT) == case["ttl"]


@pytest.mark.parametrize("v", CIMD["client_assertion_replay_keys"], ids=lambda v: v["jti"])
def test_client_assertion_replay_key_vector(v: dict[str, Any]) -> None:
    assert client_assertion_replay_key(v["client_id"], v["jti"]) == v["key"]


CA = CIMD["client_assertion"]


@pytest.mark.parametrize("mode", ["sync", "async", "function"])
@pytest.mark.parametrize("case", CA, ids=[c["id"] for c in CA])
def test_client_assertion_vector(case: dict[str, Any], mode: str) -> None:
    http = FakeHttp(case["http"])
    store: Any = FailingStore() if case.get("replay_store") == "failing" else MemoryReplayStore()
    settings = CimdSettings.from_dict(case["settings"])
    metadata = ClientMetadata.from_dict(case["metadata"])
    auth = ClientAuthenticator(settings, fetcher=http, async_fetcher=http.fetch_async, replay_store=store)
    for step in case["steps"]:
        try:
            if mode == "sync":
                outcome: Any = auth.authenticate(step["form"], metadata, now=step["now"])
            elif mode == "async":
                outcome = asyncio.run(auth.aauthenticate(step["form"], metadata, now=step["now"]))
            else:
                outcome = authenticate_client(
                    step["form"], metadata, settings, fetcher=http, replay_store=store, now=step["now"]
                )
        except WagError as exc:
            outcome = exc
        exp = step["expect"]
        if exp["ok"]:
            assert not isinstance(outcome, WagError), f"refused: {outcome}"
            assert (outcome.client_id, outcome.authenticated) == (exp["client_id"], exp["authenticated"])
        else:
            assert isinstance(outcome, WagError), "accepted, expected " + exp["reason"]
            assert (outcome.reason, outcome.error) == (exp["reason"], exp["error"])
