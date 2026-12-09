#!/usr/bin/env python3
"""Generate the language-neutral oauth-wag test vectors.

    python spec/generator/generate.py           # (re)write spec/vectors/*.json
    python spec/generator/generate.py --check   # fail if the committed files differ

Every case is defined in this file. The output is deterministic, so CI runs
``--check`` to prove the committed vectors match their definitions.
See spec/README.md for the format and docs/design.md for the rules.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from jose import b64u, canonical, compact, hmac_sha256, public_jwk  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
FORMAT = "oauth-wag-vectors/1"
SPEC = "draft-carleton-workload-authz-grant-02"

KEYS = {k["kid"]: k for k in json.loads((ROOT / "keys" / "test-keys.json").read_text())["keys"]}
K1 = KEYS["wip-es256-1"]
K2 = KEYS["wip-es256-2"]
ATTACKER = KEYS["attacker-es256"]
K384 = KEYS["wip-es384-1"]
OTHER = KEYS["other-wip-es256"]
ED = KEYS["wip-eddsa-1"]
RS = KEYS["wip-rs256-1"]

NOW = 1785271700
AS = "https://as.example.com"
TOKEN_ENDPOINT = "https://as.example.com/token"
WIP = "https://wip.example.com"
WIP_JWKS = "https://wip.example.com/jwks.json"
SHARED = "https://shared.example.com"
CT_ISSUER = "https://identity.anthropic.com/agents"
CT_DISCOVERY = CT_ISSUER + "/.well-known/openid-configuration"
CT_JWKS = CT_ISSUER + "/jwks.json"
CT_ORG = "org_01Hx7rQkPzT9sN3mVbJw2eYd"
CT_SUB = f"wimse://identity.anthropic.com/org/{CT_ORG}/agent/cagt_01Mz4kVnXr8TqWb2pLsJ7hYe"
MA_ISSUER = "https://identity.anthropic.com/issuers/iss_abcdefghijklmnopqrstuv"
MA_SUB = MA_ISSUER.replace("https://", "wimse://") + "/agent/agent_011CYm1BLqPXpQRk5khsSXrs"
SUB = "agent/7f3d9as3"
RESOURCE = "https://mcp.example.com/mcp"

WAG_TYP = "oauth-wag+jwt"
JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer"
WAG_PROFILE = "urn:ietf:params:oauth:grant-profile:wag"

# Reason codes: the cross-language contract. reason -> (OAuth error, actor).
REASONS: dict[str, tuple[str, str]] = {
    "malformed": ("invalid_grant", "platform"),
    "typ_invalid": ("invalid_grant", "platform"),
    "alg_not_allowed": ("invalid_grant", "platform"),
    "crit_unsupported": ("invalid_grant", "platform"),
    "claim_missing": ("invalid_grant", "platform"),
    "claim_invalid": ("invalid_grant", "platform"),
    "issuer_unknown": ("invalid_grant", "administrator"),
    "tenant_unknown": ("invalid_grant", "administrator"),
    "issuer_ambiguous": ("invalid_grant", "administrator"),
    "keys_unavailable": ("temporarily_unavailable", "server"),
    "key_not_found": ("invalid_grant", "platform"),
    "signature_invalid": ("invalid_grant", "platform"),
    "cnf_unsupported": ("invalid_grant", "platform"),
    "aud_mismatch": ("invalid_grant", "platform"),
    "expired": ("invalid_grant", "platform"),
    "not_yet_valid": ("invalid_grant", "platform"),
    "lifetime_exceeded": ("invalid_grant", "platform"),
    "aud_tenant_invalid": ("invalid_grant", "administrator"),
    "agent_not_allowed": ("invalid_grant", "administrator"),
    "resource_missing": ("invalid_target", "platform"),
    "resource_not_allowed": ("invalid_target", "administrator"),
    "scope_not_allowed": ("invalid_scope", "administrator"),
    "replay": ("invalid_grant", "platform"),
    "replay_unavailable": ("temporarily_unavailable", "server"),
}

CONFIG_ERRORS = [
    "policy_missing",
    "policy_issuer_only",
    "issuer_invalid",
    "issuer_ambiguous",
    "keys_missing",
    "alg_forbidden",
    "tenant_required",
    "policy_invalid",
    "verifier_invalid",
]

# --------------------------------------------------------------------------- helpers


def jwks(*keys: dict[str, Any]) -> dict[str, Any]:
    return {"keys": [public_jwk(k) for k in keys]}


DEFAULT_POLICY = {
    "subject_prefix": "agent/",
    "scopes": ["tickets:read", "comments:write"],
    "default_scope": "tickets:read",
}


def reg(**over: Any) -> dict[str, Any]:
    r: dict[str, Any] = {
        "id": "acme",
        "issuer": WIP,
        "jwks": jwks(K1, K2),
        "policy": copy.deepcopy(DEFAULT_POLICY),
    }
    for k, v in over.items():
        if v is None:
            r.pop(k, None)
        else:
            r[k] = v
    return r


def verifier(**over: Any) -> dict[str, Any]:
    v: dict[str, Any] = {
        "issuer": AS,
        "token_endpoint": None,
        "clock_skew": 30,
        "max_lifetime": 300,
        "require_resource": False,
        "key_cache_ttl": 300,
        "key_refetch_interval": 30,
    }
    v.update(over)
    return v


def claims(**over: Any) -> dict[str, Any]:
    c: dict[str, Any] = {
        "iss": WIP,
        "sub": SUB,
        "aud": AS,
        "iat": NOW - 10,
        "exp": NOW + 110,
        "jti": "7d0f5a2b-93c8-4f0e-9c33-1b6a0e6d5f10",
        "nickname": "Database Migration helper",
    }
    for k, v in over.items():
        if k.endswith("_"):
            k = k[:-1]
        c[k] = v
    return c


def drop(c: dict[str, Any], *names: str) -> dict[str, Any]:
    return {k: v for k, v in c.items() if k not in names}


def header(key: dict[str, Any] = K1, **over: Any) -> dict[str, Any]:
    h: dict[str, Any] = {"typ": WAG_TYP, "alg": key["alg"], "kid": key["kid"]}
    for k, v in over.items():
        if v is None:
            h.pop(k, None)
        else:
            h[k] = v
    return h


def tok(c: dict[str, Any] | None = None, key: dict[str, Any] = K1, **hdr: Any) -> str:
    return compact(header(key, **hdr), c if c is not None else claims(), key)


def ok(subject: str = SUB, *, issuer: str = WIP, tenant: str | None = None,
       scope: str = "tickets:read", **extra: Any) -> dict[str, Any]:
    e: dict[str, Any] = {
        "ok": True,
        "agent": {"issuer": issuer, "tenant": tenant, "subject": subject},
        "scope": scope,
    }
    e.update(extra)
    return e


def fail(reason: str) -> dict[str, Any]:
    error, _actor = REASONS[reason]
    return {"ok": False, "error": error, "reason": reason}


def step(assertion: str, expect: dict[str, Any], *, now: int = NOW, resource: str | None = None,
         scope: str | None = None) -> dict[str, Any]:
    request: dict[str, Any] = {"assertion": assertion}
    if resource is not None:
        request["resource"] = resource
    if scope is not None:
        request["scope"] = scope
    return {"now": now, "request": request, "expect": expect}


CASES: list[dict[str, Any]] = []


def case(id: str, description: str, steps: list[dict[str, Any]] | dict[str, Any], *,
         tags: tuple[str, ...] = (), registrations: list[dict[str, Any]] | None = None,
         verifier_: dict[str, Any] | None = None, http: dict[str, Any] | None = None,
         expect_fetches: dict[str, int] | None = None, replay_store: str | None = None) -> None:
    if isinstance(steps, dict):
        steps = [steps]
    c: dict[str, Any] = {
        "id": id,
        "description": description,
        "tags": list(tags),
        "verifier": verifier_ or verifier(),
        "registrations": registrations if registrations is not None else [reg()],
        "http": http or {},
        "steps": steps,
    }
    if expect_fetches is not None:
        c["expect_fetches"] = expect_fetches
    if replay_store is not None:
        c["replay_store"] = replay_store
    if any(x["id"] == id for x in CASES):
        raise SystemExit(f"duplicate case id {id}")
    CASES.append(c)


def config_case(id: str, description: str, registrations: list[dict[str, Any]], error: str,
                *, verifier_: dict[str, Any] | None = None, tags: tuple[str, ...] = ()) -> None:
    assert error in CONFIG_ERRORS
    CASES.append({
        "id": id,
        "description": description,
        "tags": ["config", *tags],
        "verifier": verifier_ or verifier(),
        "registrations": registrations,
        "http": {},
        "expect_config_error": error,
    })


def resp(body: Any, status: int = 200, *, raw: str | None = None) -> dict[str, Any]:
    if raw is not None:
        return {"status": status, "body": raw}
    return {"status": status, "json": body} if status == 200 else {"status": status}


# --------------------------------------------------------------------------- verify cases


def build_verify_cases() -> None:
    good = tok()

    # ---- the oktadev/wag-dev scenarios (minimum coverage) -----------------
    case("unseen-agent", "A previously unseen agent presents its first grant and is accepted: "
         "no per-agent registration.", step(good, ok()), tags=("oktadev:unseen-agent", "accept"))
    case("typ-jwt", "typ is JWT, e.g. an ID token from the same issuer.",
         step(tok(typ="JWT"), fail("typ_invalid")), tags=("oktadev:wrong-typ",))
    case("untrusted-issuer", "iss matches no registration.",
         step(tok(claims(iss="https://evil.example")), fail("issuer_unknown")),
         tags=("oktadev:untrusted-issuer",))
    tampered_sig = good[:-6] + ("AAAAAA" if not good.endswith("AAAAAA") else "BBBBBB")
    case("tampered-signature", "Signature bytes altered.", step(tampered_sig, fail("signature_invalid")),
         tags=("oktadev:tampered-signature",))
    case("unregistered-key-same-kid", "Signed by a key the registration does not hold, reusing a "
         "registered kid.", step(compact(header(K1), claims(), ATTACKER), fail("signature_invalid")),
         tags=("oktadev:unregistered-key",))
    case("unregistered-key-new-kid", "Signed by an unregistered key with its own kid (inline JWKS: "
         "no refetch possible).", step(tok(key=ATTACKER), fail("key_not_found")),
         tags=("oktadev:unregistered-key",))
    case("wrong-audience", "aud names another authorization server.",
         step(tok(claims(aud="https://other.example")), fail("aud_mismatch")),
         tags=("oktadev:wrong-audience",))
    case("expired", "exp is more than the clock skew in the past.",
         step(tok(claims(iat=NOW - 200, exp=NOW - 60)), fail("expired")), tags=("oktadev:expired",))
    case("oktadev-missing-jti", "jti claim absent.", step(tok(drop(claims(), "jti")), fail("claim_missing")),
         tags=("oktadev:missing-jti",))
    case("replayed-assertion", "The same grant presented twice; the second use is refused.",
         [step(good, ok()), step(good, fail("replay"), now=NOW + 1)], tags=("oktadev:replayed-assertion",))
    case("no-resource", "The verifier requires a resource indicator and the request has none.",
         step(good, fail("resource_missing")), verifier_=verifier(require_resource=True),
         tags=("oktadev:no-resource",))

    # ---- parsing ----------------------------------------------------------
    case("malformed-two-segments", "Not a compact JWS.", step("eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJ4In0",
                                                              fail("malformed")))
    case("malformed-jwe", "Five segments (JWE) are rejected.",
         step(good + ".AAAA.BBBB", fail("malformed")))
    h0 = good.split(".")[0]
    case("malformed-base64", "A character outside the base64url alphabet inside the header.",
         step(h0[:10] + "!" + h0[11:] + "." + good.split(".", 1)[1], fail("malformed")))
    case("malformed-padding", "base64url with padding characters is rejected.",
         step(good.split(".")[0] + "==." + ".".join(good.split(".")[1:]), fail("malformed")))
    case("malformed-header-array", "Header JSON is not an object.",
         step(compact('["ES256"]', claims(), K1, alg="ES256"), fail("malformed")))
    case("malformed-payload-array", "Payload JSON is not an object.",
         step(compact(header(), "[1,2,3]", K1), fail("malformed")))
    case("malformed-payload-not-json", "Payload is not JSON.",
         step(compact(header(), "not json", K1), fail("malformed")))
    dup = canonical(claims())[:-1] + ',"sub":"agent/other"}'
    case("malformed-duplicate-claim", "Duplicate claim names are rejected rather than resolved.",
         step(compact(header(), dup, K1), fail("malformed")))
    duph = canonical(header())[:-1] + ',"typ":"JWT"}'
    case("malformed-duplicate-header", "Duplicate header parameter names are rejected.",
         step(compact(duph, claims(), K1, alg="ES256"), fail("malformed")))
    case("malformed-json-serialization", "JWS JSON serialization is rejected.",
         step(json.dumps({"payload": good.split(".")[1], "protected": good.split(".")[0],
                          "signature": good.split(".")[2]}), fail("malformed")))
    case("malformed-too-large", "Assertions over 16384 bytes are rejected before parsing.",
         step(tok(claims(pad="x" * 16384)), fail("malformed")))

    # ---- typ ----------------------------------------------------------------
    case("typ-missing", "No typ header.", step(tok(typ=None), fail("typ_invalid")), tags=("typ",))
    case("typ-case-insensitive", "typ compares case-insensitively (RFC 7515 4.1.9).",
         step(tok(typ="OAuth-WAG+JWT"), ok()), tags=("typ", "accept"))
    case("typ-application-prefix", "typ with the application/ prefix is the same media type.",
         step(tok(typ="application/oauth-wag+jwt"), ok()), tags=("typ", "accept"))
    case("typ-other-plus-jwt", "Another explicit type (ID-JAG) is not a WAG.",
         step(tok(typ="oauth-id-jag+jwt"), fail("typ_invalid")), tags=("typ",))
    case("typ-not-string", "typ must be a string.", step(tok(typ=1), fail("typ_invalid")), tags=("typ",))

    # ---- alg ----------------------------------------------------------------
    unsigned = compact({"typ": WAG_TYP, "alg": "none", "kid": K1["kid"]}, claims(), None)
    case("alg-none", "Unsecured JWS (alg none) is never accepted.", step(unsigned, fail("alg_not_allowed")))
    hs_input = f"{b64u(canonical({'typ': WAG_TYP, 'alg': 'HS256', 'kid': K1['kid']}).encode())}." \
               f"{b64u(canonical(claims()).encode())}"
    hs = hs_input + "." + b64u(hmac_sha256(canonical(public_jwk(K1)).encode(), hs_input.encode()))
    case("alg-hs256-key-confusion", "HMAC algorithms are never accepted (public-key-as-secret confusion).",
         step(hs, fail("alg_not_allowed")))
    case("alg-missing", "No alg header.", step(compact({"typ": WAG_TYP, "kid": K1["kid"]}, claims(), K1,
                                                        alg="ES256"), fail("alg_not_allowed")))
    case("alg-unknown", "An unknown alg value is rejected.",
         step(compact(header(alg="ES999"), claims(), K1, alg="ES256"), fail("alg_not_allowed")))
    case("alg-not-in-registration-allow-list", "ES384 is a supported algorithm but the registration "
         "allows only ES256 (the default).", step(tok(key=K384), fail("alg_not_allowed")),
         registrations=[reg(jwks=jwks(K1, K384))])
    case("alg-es384-allowed", "ES384 accepted when the registration allows it.",
         step(tok(key=K384), ok()), registrations=[reg(jwks=jwks(K384), algorithms=["ES384"])],
         tags=("accept",))
    case("alg-eddsa-allowed", "EdDSA (Ed25519) accepted when the registration allows it.",
         step(tok(key=ED), ok()), registrations=[reg(jwks=jwks(ED), algorithms=["EdDSA"])], tags=("accept",))
    case("alg-rs256-allowed", "RS256 accepted when the registration allows it.",
         step(tok(key=RS), ok()), registrations=[reg(jwks=jwks(RS), algorithms=["RS256"])], tags=("accept",))
    case("alg-header-differs-from-key-alg", "Header says RS256 but the only key with that kid is an "
         "ES256 key: no usable key.", step(compact(header(K1, alg="RS256"), claims(), RS, alg="RS256"),
                                           fail("key_not_found")),
         registrations=[reg(algorithms=["ES256", "RS256"])])
    case("ecdsa-der-signature", "ECDSA signatures must be raw r||s (RFC 7518 3.4), not DER.",
         step(compact(header(), claims(), K1, der=True), fail("signature_invalid")))
    case("crit-header", "Any crit header is unsupported.",
         step(tok(crit=["exp"]), fail("crit_unsupported")))

    # ---- key material in the header is ignored -----------------------------
    case("header-jwk-refused", "A jwk header carrying the attacker's key is never used.",
         step(compact(header(ATTACKER, jwk=public_jwk(ATTACKER)), claims(), ATTACKER),
              fail("malformed")))
    case("header-jku-refused", "A jku header pointing elsewhere is never fetched.",
         step(compact(header(ATTACKER, jku="https://evil.example/jwks.json"), claims(), ATTACKER),
              fail("malformed")),
         http={"https://evil.example/jwks.json": [resp(jwks(ATTACKER))]},
         expect_fetches={"https://evil.example/jwks.json": 0})

    # ---- kid ----------------------------------------------------------------
    case("kid-absent-single-key", "No kid and exactly one registered key fits the alg.",
         step(tok(kid=None), ok()), registrations=[reg(jwks=jwks(K1))], tags=("accept",))
    case("kid-absent-several-keys", "No kid and more than one registered key fits the alg.",
         step(tok(kid=None), fail("key_not_found")))
    case("kid-second-key", "The registration's second key verifies.",
         step(tok(key=K2), ok()), tags=("accept",))

    # ---- required claims ----------------------------------------------------
    for name in ("iss", "sub", "aud", "exp", "iat", "jti"):
        case(f"missing-{name}", f"Required claim {name} absent.",
             step(tok(drop(claims(), name)), fail("claim_missing")), tags=("claims",))
    for label, name, bad in (
        ("iss-number", "iss", 42), ("iss-null", "iss", None), ("sub-number", "sub", 42), ("sub-empty", "sub", ""),
        ("jti-empty", "jti", ""), ("jti-number", "jti", 7), ("exp-string", "exp", "1785271810"),
        ("exp-null", "exp", None), ("iat-bool", "iat", True), ("aud-number", "aud", 5),
        ("aud-empty-array", "aud", []), ("aud-array-of-number", "aud", [5]), ("nbf-string", "nbf", "soon"),
        ("scope-array", "scope", ["tickets:read"]),
    ):
        case(f"invalid-{label}", f"Claim {name} has the wrong type or is empty ({json.dumps(bad)}).",
             step(tok(claims(**{name: bad})), fail("claim_invalid")), tags=("claims",))

    # ---- aud ----------------------------------------------------------------
    case("aud-array-one", "aud as a one-element array (as Anthropic sends it).",
         step(tok(claims(aud=[AS])), ok()), tags=("aud", "accept"))
    case("aud-array-two", "aud with two values, even if one is ours, is rejected.",
         step(tok(claims(aud=[AS, "https://other.example"])), fail("aud_mismatch")), tags=("aud",))
    case("aud-trailing-slash", "aud compares exactly: a trailing slash differs.",
         step(tok(claims(aud=AS + "/")), fail("aud_mismatch")), tags=("aud",))
    case("aud-token-endpoint-not-configured", "The token endpoint URL is not accepted unless configured.",
         step(tok(claims(aud=TOKEN_ENDPOINT)), fail("aud_mismatch")), tags=("aud",))
    case("aud-token-endpoint-configured", "The token endpoint URL is accepted when configured.",
         step(tok(claims(aud=TOKEN_ENDPOINT)), ok()), verifier_=verifier(token_endpoint=TOKEN_ENDPOINT),
         tags=("aud", "accept"))

    # ---- time ---------------------------------------------------------------
    case("expired-within-skew", "exp passed 10 s ago, inside the 30 s skew.",
         step(tok(claims(iat=NOW - 130, exp=NOW - 10)), ok()), tags=("time", "accept"))
    case("expired-at-skew-boundary", "now == exp + skew is expired.",
         step(tok(claims(iat=NOW - 150, exp=NOW - 30)), fail("expired")), tags=("time",))
    case("nbf-future", "nbf beyond the skew.", step(tok(claims(nbf=NOW + 31)), fail("not_yet_valid")),
         tags=("time",))
    case("nbf-within-skew", "nbf 30 s ahead, exactly at the skew.",
         step(tok(claims(nbf=NOW + 30)), ok()), tags=("time", "accept"))
    case("iat-future", "iat beyond the skew.",
         step(tok(claims(iat=NOW + 60, exp=NOW + 120)), fail("not_yet_valid")), tags=("time",))
    case("iat-future-within-skew", "iat 20 s ahead (clock drift) is tolerated.",
         step(tok(claims(iat=NOW + 20, exp=NOW + 80)), ok()), tags=("time", "accept"))
    case("lifetime-exceeded", "exp - iat larger than max_lifetime (300 s).",
         step(tok(claims(iat=NOW - 10, exp=NOW + 291)), fail("lifetime_exceeded")), tags=("time",))
    case("lifetime-at-max", "exp - iat equal to max_lifetime is allowed.",
         step(tok(claims(iat=NOW - 10, exp=NOW + 290)), ok()), tags=("time", "accept"))
    case("numeric-date-fraction", "NumericDate values may be non-integer.",
         step(tok(claims(iat=NOW - 10.5, exp=NOW + 100.25)), ok()), tags=("time", "accept"))

    # ---- cnf ----------------------------------------------------------------
    case("cnf-present", "cnf is rejected until proof of possession is specified.",
         step(tok(claims(cnf={"jkt": "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"})), fail("cnf_unsupported")))
    case("cnf-null", "A null cnf still counts as present.", step(tok(claims(cnf=None)), fail("cnf_unsupported")))

    # ---- extra claims, nickname ---------------------------------------------
    case("unknown-claims-ignored", "Unrecognised claims are ignored and returned to the caller.",
         step(tok(claims(roles=["databases-team"], platform="managed_agents")),
              ok(claims={"roles": ["databases-team"], "nickname": "Database Migration helper"})),
         tags=("accept",))
    case("nickname-not-string", "nickname, if present, must be a string.",
         step(tok(claims(nickname=["Ops"])), fail("claim_invalid")), tags=("claims",))
    case("nickname-null", "A null nickname is present and invalid.",
         step(tok(claims(nickname=None)), fail("claim_invalid")), tags=("claims",))
    case("header-b64-refused", "The b64 header (RFC 7797 unencoded payload) is refused.",
         step(tok(b64=False), fail("malformed")))
    case("nickname-not-identity", "nickname never authorizes: a nickname matching an allowed subject "
         "does not help.", step(tok(claims(sub="intruder/1", nickname="agent/7f3d9as3")),
                                fail("agent_not_allowed")))

    # ---- policy -------------------------------------------------------------
    pol_subjects = dict(DEFAULT_POLICY, subjects=["agent/7f3d9as3"])
    pol_subjects.pop("subject_prefix")
    case("policy-subjects-match", "Exact subject allow-list match.", step(good, ok()),
         registrations=[reg(policy=pol_subjects)], tags=("policy", "accept"))
    case("policy-subjects-miss", "Subject not in the exact allow-list.",
         step(tok(claims(sub="agent/other")), fail("agent_not_allowed")),
         registrations=[reg(policy=pol_subjects)], tags=("policy",))
    case("policy-subject-case-sensitive", "Subjects compare case-sensitively.",
         step(tok(claims(sub="Agent/7f3d9as3")), fail("agent_not_allowed")),
         registrations=[reg(policy=pol_subjects)], tags=("policy",))
    pol_claims = dict(DEFAULT_POLICY, claims={"workspace": ["wrkspc_1", "wrkspc_2"]})
    case("policy-claims-match", "Required claim value matches.",
         step(tok(claims(workspace="wrkspc_2")), ok()), registrations=[reg(policy=pol_claims)],
         tags=("policy", "accept"))
    case("policy-claims-miss", "Required claim value differs.",
         step(tok(claims(workspace="wrkspc_9")), fail("agent_not_allowed")),
         registrations=[reg(policy=pol_claims)], tags=("policy",))
    case("policy-claims-absent", "Required claim absent.",
         step(good, fail("agent_not_allowed")), registrations=[reg(policy=pol_claims)], tags=("policy",))
    pol_roles = dict(DEFAULT_POLICY, claims={"roles": ["databases-team"]})
    pol_roles.pop("subject_prefix")
    case("policy-claims-array", "An array claim matches if any element is allowed.",
         step(tok(claims(roles=["web", "databases-team"])), ok()), registrations=[reg(policy=pol_roles)],
         tags=("policy", "accept"))

    # ---- resource -------------------------------------------------------------
    pol_res = dict(DEFAULT_POLICY, resources=[RESOURCE])
    case("resource-allowed", "Requested resource is in the allow-list.",
         step(good, ok(), resource=RESOURCE), registrations=[reg(policy=pol_res)],
         verifier_=verifier(require_resource=True), tags=("resource", "accept"))
    case("resource-not-allowed", "Requested resource is not in the allow-list.",
         step(good, fail("resource_not_allowed"), resource="https://other.example.com/mcp"),
         registrations=[reg(policy=pol_res)], tags=("resource",))
    case("resource-optional", "Without require_resource and without a resource allow-list, a missing "
         "resource is fine.", step(good, ok()), tags=("resource", "accept"))

    # ---- scope --------------------------------------------------------------
    case("scope-default", "No scope requested or asserted: the policy default is granted.",
         step(good, ok(scope="tickets:read")), tags=("scope", "accept"))
    case("scope-requested", "Requested scopes inside the policy are granted, in request order, deduplicated.",
         step(good, ok(scope="comments:write tickets:read"), scope="comments:write tickets:read comments:write"),
         tags=("scope", "accept"))
    case("scope-requested-not-allowed", "A requested scope outside the policy.",
         step(good, fail("scope_not_allowed"), scope="tickets:read admin"), tags=("scope",))
    case("scope-asserted", "With no request scope, the grant's scope claim is the request.",
         step(tok(claims(scope="comments:write")), ok(scope="comments:write")), tags=("scope", "accept"))
    case("scope-asserted-intersection", "Without a request scope, the grant's scope claim is narrowed to the "
         "policy (the AS may grant a subset).",
         step(tok(claims(scope="admin tickets:read")), ok(scope="tickets:read")), tags=("scope", "accept"))
    case("scope-asserted-none-allowed", "Without a request scope, none of the grant's scopes is allowed.",
         step(tok(claims(scope="admin")), fail("scope_not_allowed")), tags=("scope",))
    case("scope-request-outside-assertion", "The request asks for a scope the grant does not assert.",
         step(tok(claims(scope="tickets:read")), fail("scope_not_allowed"), scope="comments:write"),
         tags=("scope",))
    case("scope-request-subset-of-assertion", "The request narrows the grant's scope.",
         step(tok(claims(scope="tickets:read comments:write")), ok(scope="tickets:read"), scope="tickets:read"),
         tags=("scope", "accept"))
    pol_noscope = {"subject_prefix": "agent/"}
    case("scope-none-configured", "No scopes configured and none requested: empty grant.",
         step(good, ok(scope="")), registrations=[reg(policy=pol_noscope)], tags=("scope", "accept"))

    # ---- replay -------------------------------------------------------------
    case("replay-other-issuer-same-jti", "jti is scoped per issuer: the same jti from another "
         "registration is not a replay.",
         [step(good, ok()), step(compact(header(OTHER), claims(iss="https://other-wip.example.com"), OTHER),
                                 ok(issuer="https://other-wip.example.com"))],
         registrations=[reg(), reg(id="other", issuer="https://other-wip.example.com", jwks=jwks(OTHER))],
         tags=("replay", "accept"))
    case("replay-rejected-attempt-does-not-burn-jti", "A grant refused for another reason does not "
         "consume its jti.",
         [step(good, fail("resource_missing")), step(good, ok(), resource=RESOURCE)],
         verifier_=verifier(require_resource=True), tags=("replay",))

    case("replay-store-unavailable", "The replay store fails: fail closed with a retryable error.",
         step(good, fail("replay_unavailable")), replay_store="failing", tags=("replay",))

    # ---- multi-tenant shared issuer -----------------------------------------
    t_a = reg(id="tenant-a", issuer=SHARED, jwks=jwks(K1), tenant={"claim": "tenant", "value": "ten_A"})
    t_b = reg(id="tenant-b", issuer=SHARED, jwks=jwks(K1), tenant={"claim": "tenant", "value": "ten_B"},
              policy=dict(DEFAULT_POLICY, scopes=["tickets:read"]))
    case("tenant-match", "Shared issuer; the pinned tenant claim selects the registration.",
         [step(tok(claims(iss=SHARED, tenant="ten_B")), ok(issuer=SHARED, tenant="ten_B")),
          step(tok(claims(iss=SHARED, tenant="ten_A", jti="j2")), ok(issuer=SHARED, tenant="ten_A"))],
         registrations=[t_a, t_b], tags=("tenant", "accept"))
    case("tenant-mismatch", "Shared issuer; tenant value matches no registration.",
         step(tok(claims(iss=SHARED, tenant="ten_C")), fail("tenant_unknown")),
         registrations=[t_a, t_b], tags=("tenant",))
    case("tenant-missing", "Shared issuer; tenant claim absent.",
         step(tok(claims(iss=SHARED)), fail("tenant_unknown")), registrations=[t_a, t_b], tags=("tenant",))
    case("tenant-not-string", "Shared issuer; tenant claim is not a string.",
         step(tok(claims(iss=SHARED, tenant=["ten_A"])), fail("tenant_unknown")),
         registrations=[t_a, t_b], tags=("tenant",))
    case("tenant-replay-namespace", "jti is scoped per (issuer, tenant).",
         [step(tok(claims(iss=SHARED, tenant="ten_A")), ok(issuer=SHARED, tenant="ten_A")),
          step(tok(claims(iss=SHARED, tenant="ten_B")), ok(issuer=SHARED, tenant="ten_B")),
          step(tok(claims(iss=SHARED, tenant="ten_B")), fail("replay"))],
         registrations=[t_a, t_b], tags=("tenant", "replay"))

    # ---- aud_tenant -----------------------------------------------------------
    case("aud-tenant-match", "aud_tenant listed in the registration.",
         step(tok(claims(aud_tenant="acme-prod")), ok()), registrations=[reg(aud_tenants=["acme-prod"])],
         tags=("aud_tenant", "accept"))
    case("aud-tenant-missing", "Registration expects aud_tenant; claim absent.",
         step(good, fail("aud_tenant_invalid")), registrations=[reg(aud_tenants=["acme-prod"])],
         tags=("aud_tenant",))
    case("aud-tenant-unlisted", "aud_tenant not in the registration's list.",
         step(tok(claims(aud_tenant="acme-dev")), fail("aud_tenant_invalid")),
         registrations=[reg(aud_tenants=["acme-prod"])], tags=("aud_tenant",))
    case("aud-tenant-unexpected", "aud_tenant present but the registration configures none.",
         step(tok(claims(aud_tenant="acme-prod")), fail("aud_tenant_invalid")), tags=("aud_tenant",))

    # ---- key sources over HTTP (fake fetcher) ---------------------------------
    case("jwks-uri", "Keys fetched from the registration's jwks_uri.",
         step(good, ok()), registrations=[reg(jwks=None, jwks_uri=WIP_JWKS)],
         http={WIP_JWKS: [resp(jwks(K1))]}, expect_fetches={WIP_JWKS: 1}, tags=("keys", "accept"))
    disc = WIP + "/.well-known/openid-configuration"
    case("discovery-openid", "Keys via OIDC discovery under the issuer.", step(good, ok()),
         registrations=[reg(jwks=None, discovery="openid")],
         http={disc: [resp({"issuer": WIP, "jwks_uri": WIP_JWKS})], WIP_JWKS: [resp(jwks(K1))]},
         expect_fetches={disc: 1, WIP_JWKS: 1}, tags=("keys", "accept"))
    disc8414 = "https://wip.example.com/.well-known/oauth-authorization-server/tenants/t1"
    case("discovery-rfc8414-path", "RFC 8414 discovery inserts the well-known segment before the issuer path.",
         step(tok(claims(iss=WIP + "/tenants/t1")), ok(issuer=WIP + "/tenants/t1")),
         registrations=[reg(issuer=WIP + "/tenants/t1", jwks=None, discovery="oauth")],
         http={disc8414: [resp({"issuer": WIP + "/tenants/t1", "jwks_uri": WIP_JWKS})], WIP_JWKS: [resp(jwks(K1))]},
         expect_fetches={disc8414: 1, WIP_JWKS: 1}, tags=("keys", "accept"))
    case("discovery-issuer-mismatch", "Discovery document whose issuer differs is never used.",
         step(good, fail("keys_unavailable")), registrations=[reg(jwks=None, discovery="openid")],
         http={disc: [resp({"issuer": "https://evil.example", "jwks_uri": WIP_JWKS})], WIP_JWKS: [resp(jwks(K1))]},
         expect_fetches={WIP_JWKS: 0}, tags=("keys",))
    case("discovery-jwks-uri-not-https", "A jwks_uri that is not https is never fetched.",
         step(good, fail("keys_unavailable")), registrations=[reg(jwks=None, discovery="openid")],
         http={disc: [resp({"issuer": WIP, "jwks_uri": "http://wip.example.com/jwks.json"})],
               "http://wip.example.com/jwks.json": [resp(jwks(K1))]},
         expect_fetches={"http://wip.example.com/jwks.json": 0}, tags=("keys",))
    case("jwks-fetch-error", "Key fetch fails: fail closed with a retryable error.",
         step(good, fail("keys_unavailable")), registrations=[reg(jwks=None, jwks_uri=WIP_JWKS)],
         http={WIP_JWKS: [resp(None, 500)]}, tags=("keys",))
    case("jwks-not-a-jwks", "Key endpoint returns JSON that is not a JWK Set.",
         step(good, fail("keys_unavailable")), registrations=[reg(jwks=None, jwks_uri=WIP_JWKS)],
         http={WIP_JWKS: [resp({"keys": "nope"})]}, tags=("keys",))
    case("jwks-rotation-refetch", "Unknown kid triggers one refetch, which finds the rotated key.",
         [step(good, ok()), step(tok(claims(jti="j2"), key=K2), ok(), now=NOW + 60)],
         registrations=[reg(jwks=None, jwks_uri=WIP_JWKS)],
         http={WIP_JWKS: [resp(jwks(K1)), resp(jwks(K1, K2))]}, expect_fetches={WIP_JWKS: 2},
         tags=("keys", "accept"))
    case("jwks-refetch-rate-limited", "A second unknown kid within the refetch interval (30 s) does "
         "not refetch.",
         [step(good, ok()), step(tok(claims(jti="j2"), key=K2), ok(), now=NOW + 60),
          step(tok(claims(jti="j3"), key=ATTACKER), fail("key_not_found"), now=NOW + 61)],
         registrations=[reg(jwks=None, jwks_uri=WIP_JWKS)],
         http={WIP_JWKS: [resp(jwks(K1)), resp(jwks(K1, K2)), resp(jwks(K1, K2, ATTACKER))]},
         expect_fetches={WIP_JWKS: 2}, tags=("keys",))

    # ---- registration isolation ---------------------------------------------
    case("key-of-other-issuer", "A key registered for another issuer never verifies this issuer's grants.",
         step(compact(header(OTHER), claims(), OTHER), fail("key_not_found")),
         registrations=[reg(), reg(id="other", issuer="https://other-wip.example.com", jwks=jwks(OTHER))])

    # ---- Anthropic Managed Agents shape (default profile) ---------------------
    ma_disc = MA_ISSUER + "/.well-known/openid-configuration"
    ma_jwks = "https://identity.anthropic.com/issuers/iss_abcdefghijklmnopqrstuv/jwks.json"
    ma_claims = {
        "iss": MA_ISSUER, "sub": MA_SUB, "aud": [AS], "iat": NOW - 5, "nbf": NOW - 20, "exp": NOW + 40,
        "jti": "K7QZ3M2XVBN4WJ5RT6YHCD2PLE", "tenant": "iss_abcdefghijklmnopqrstuv",
        "workspace": "wrkspc_01JwQvzr7rXLA5AGx3HKfFUJ", "agent_id": "agent_011CYm1BLqPXpQRk5khsSXrs",
        "nickname": "Ticket triage", "platform": "managed_agents", "scope": "tickets:read",
    }
    ma_reg = reg(id="anthropic-ma", issuer=MA_ISSUER, jwks=None, discovery="openid",
                 policy={"subject_prefix": MA_SUB.rsplit("/agent/", 1)[0] + "/agent/",
                         "claims": {"workspace": ["wrkspc_01JwQvzr7rXLA5AGx3HKfFUJ"]},
                         "scopes": ["tickets:read"], "resources": [RESOURCE]})
    case("anthropic-managed-agents", "A Claude Managed Agents grant: per-customer issuer via discovery, "
         "one-element aud array, 45 s lifetime, extra claims.",
         step(compact(header(K1), ma_claims, K1), ok(MA_SUB, issuer=MA_ISSUER, scope="tickets:read",
                                                    claims={"agent_id": "agent_011CYm1BLqPXpQRk5khsSXrs"}),
              resource=RESOURCE),
         registrations=[ma_reg], verifier_=verifier(require_resource=True),
         http={ma_disc: [resp({"issuer": MA_ISSUER, "jwks_uri": ma_jwks})], ma_jwks: [resp(jwks(K1))]},
         tags=("anthropic", "accept"))

    # ---- Claude Tag compatibility profile ------------------------------------
    ct_claims = {
        "iss": CT_ISSUER, "sub": CT_SUB, "aud": [AS], "iat": NOW - 5, "nbf": NOW - 20, "exp": NOW + 595,
        "jti": "MX4KT2R7WBH5QZ3NDJ6PVA25FC", "tenant": CT_ORG, "agent_id": "cagt_01Mz4kVnXr8TqWb2pLsJ7hYe",
        "profile_id": "capp_01Qw9tHnKj5Rz3mXb7PvL2cY", "platform": "slack",
        "slack_workspace_id": "T01HX7RQKPZT", "slack_channel_id": "C01MZ4KVNXRT",
    }
    ct_http = {CT_JWKS: [resp(jwks(K1))]}
    ct_reg = {"id": "claude-tag", "profile": "claude_tag", "tenant": {"claim": "tenant", "value": CT_ORG},
              "policy": {"scopes": ["tickets:read"], "default_scope": "tickets:read"}}
    ct_ok = ok(CT_SUB, issuer=CT_ISSUER, tenant=CT_ORG)

    def ct(c: dict[str, Any] = ct_claims, **hdr: Any) -> str:
        return compact(header(K1, **hdr), c, K1)

    case("claude-tag-accept", "Claude Tag profile: shared issuer, pinned org, 10-minute grant, keys from the "
         "documented JWKS URL.",
         step(ct(), ct_ok), registrations=[ct_reg], http=copy.deepcopy(ct_http), expect_fetches={CT_JWKS: 1},
         tags=("claude_tag", "accept"))
    case("claude-tag-typ-application-jwt", "Claude Tag profile: application/jwt is the same media type.",
         step(ct(typ="application/JWT"), ct_ok), registrations=[ct_reg], http=copy.deepcopy(ct_http),
         tags=("claude_tag", "accept", "typ"))
    case("claude-tag-typ-null", "Claude Tag profile: typ null is present and invalid, not absent.",
         step(compact(dict(header(K1), typ=None), ct_claims, K1), fail("typ_invalid")),
         registrations=[ct_reg], http=copy.deepcopy(ct_http), tags=("claude_tag", "typ"))
    case("typ-jwt-plain-registration-with-claude-tag-present", "typ JWT is still refused for a plain "
         "registration when a Claude Tag registration also exists.",
         step(tok(typ="JWT"), fail("typ_invalid")), registrations=[reg(), ct_reg], http=copy.deepcopy(ct_http),
         tags=("claude_tag", "typ"))
    case("claude-tag-typ-jwt", "Claude Tag profile also accepts typ JWT, which Claude Tag tokens may carry.",
         step(ct(typ="JWT"), ct_ok), registrations=[ct_reg], http=copy.deepcopy(ct_http),
         tags=("claude_tag", "accept"))
    case("claude-tag-typ-absent", "Claude Tag profile accepts a missing typ.",
         step(ct(typ=None), ct_ok), registrations=[ct_reg], http=copy.deepcopy(ct_http),
         tags=("claude_tag", "accept"))
    case("claude-tag-typ-other", "Claude Tag profile still rejects other explicit types.",
         step(ct(typ="oauth-id-jag+jwt"), fail("typ_invalid")), registrations=[ct_reg],
         http=copy.deepcopy(ct_http), tags=("claude_tag",))
    case("claude-tag-off-by-default", "Without the profile, a Claude Tag token for a plain registration of "
         "the same issuer is held to the default lifetime.",
         step(ct(), fail("lifetime_exceeded")),
         registrations=[{"id": "ct-plain", "issuer": CT_ISSUER, "jwks_uri": CT_JWKS,
                         "tenant": {"claim": "tenant", "value": CT_ORG},
                         "policy": {"subject_prefix": f"wimse://identity.anthropic.com/org/{CT_ORG}/agent/",
                                    "default_scope": "tickets:read", "scopes": ["tickets:read"]}}],
         http=copy.deepcopy(ct_http), tags=("claude_tag",))
    case("claude-tag-other-org", "Claude Tag profile: grant for another org.",
         step(ct(dict(ct_claims, tenant="org_other", sub=CT_SUB.replace(CT_ORG, "org_other"))),
              fail("tenant_unknown")),
         registrations=[ct_reg], http=copy.deepcopy(ct_http), tags=("claude_tag",))
    case("claude-tag-sub-other-org", "Claude Tag profile: tenant matches but sub names another org.",
         step(ct(dict(ct_claims, sub=CT_SUB.replace(CT_ORG, "org_other"))), fail("agent_not_allowed")),
         registrations=[ct_reg], http=copy.deepcopy(ct_http), tags=("claude_tag",))
    case("claude-tag-sub-extra-path", "Claude Tag profile: the agent id is one segment of [A-Za-z0-9_-].",
         step(ct(dict(ct_claims, sub=CT_SUB + "/x")), fail("agent_not_allowed")),
         registrations=[ct_reg], http=copy.deepcopy(ct_http), tags=("claude_tag",))
    case("claude-tag-sub-empty-id", "Claude Tag profile: the agent id is not empty.",
         step(ct(dict(ct_claims, sub=f"wimse://identity.anthropic.com/org/{CT_ORG}/agent/")), fail("agent_not_allowed")),
         registrations=[ct_reg], http=copy.deepcopy(ct_http), tags=("claude_tag",))
    case("claude-tag-lifetime", "Claude Tag profile: more than 600 s is too long.",
         step(ct(dict(ct_claims, exp=NOW + 600)), fail("lifetime_exceeded")),
         registrations=[ct_reg], http=copy.deepcopy(ct_http), tags=("claude_tag",))
    case("claude-tag-es384", "Claude Tag profile: ES256 only.",
         step(compact(header(K384), ct_claims, K384), fail("alg_not_allowed")),
         registrations=[ct_reg], http={CT_JWKS: [resp(jwks(K1, K384))]},
         tags=("claude_tag",))
    ct_reg_subjects = dict(ct_reg, policy={"subjects": [CT_SUB], "default_scope": "tickets:read",
                                           "scopes": ["tickets:read"]})
    case("claude-tag-pinned-subject", "Claude Tag profile with an exact subject allow-list.",
         [step(ct(), ct_ok),
          step(ct(dict(ct_claims, jti="j2", sub=CT_SUB.replace("cagt_01", "cagt_02"))), fail("agent_not_allowed"))],
         registrations=[ct_reg_subjects], http=copy.deepcopy(ct_http), tags=("claude_tag",))

    # ---- configuration errors ---------------------------------------------------
    config_case("config-policy-missing", "A registration must carry a policy.", [reg(policy=None)],
                "policy_missing")
    config_case("config-policy-issuer-only", "A policy that restricts nothing beyond the issuer is refused.",
                [reg(policy={"scopes": ["tickets:read"]})], "policy_issuer_only")
    config_case("config-policy-empty-prefix", "An empty subject_prefix is issuer-only.",
                [reg(policy={"subject_prefix": ""})], "policy_issuer_only")
    config_case("config-issuer-http", "Issuer identifiers must be https.", [reg(issuer="http://wip.example.com")],
                "issuer_invalid")
    config_case("config-issuer-query", "Issuer identifiers have no query or fragment.",
                [reg(issuer=WIP + "?x=1")], "issuer_invalid")
    config_case("config-ambiguous", "Two registrations an assertion could both match.",
                [reg(), reg(id="acme-2")], "issuer_ambiguous")
    config_case("config-ambiguous-tenant", "Same issuer, one pinned tenant and one unpinned.",
                [reg(tenant={"claim": "tenant", "value": "t1"}), reg(id="acme-2")], "issuer_ambiguous")
    config_case("config-no-keys", "A registration needs exactly one key source.", [reg(jwks=None)],
                "keys_missing")
    config_case("config-alg-none", "none is never allowed.", [reg(algorithms=["none"])], "alg_forbidden")
    config_case("config-alg-hs256", "HMAC is never allowed.", [reg(algorithms=["HS256"])], "alg_forbidden")
    config_case("config-claude-tag-no-tenant", "The Claude Tag profile requires a pinned org (checked first).",
                [{"id": "claude-tag", "profile": "claude_tag"}], "tenant_required")
    build_revision_cases()


# --------------------------------------------------------------------------- revision 2 cases
# Added after independent review: exact parsing rules, check order (two faults per case),
# key selection and refetch details, tenants, scope, policy and configuration validation.

B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
ED_L = 2**252 + 27742317777372353535851937790883648493
FIXTURES = Path(__file__).resolve().parent / "fixtures.json"


def compact_raw(header_bytes: bytes, payload_bytes: bytes, key: dict[str, Any]) -> str:
    from jose import sign_bytes

    si = f"{b64u(header_bytes)}.{b64u(payload_bytes)}"
    return si + "." + b64u(sign_bytes(key["alg"], key, si.encode()))


def with_sig(token: str, sig: bytes) -> str:
    h, p, _ = token.split(".")
    return f"{h}.{p}.{b64u(sig)}"


def fixture_ps256(salt: int = 32) -> str:
    """PS256 signatures are randomised, so one token is generated once and kept as a fixture."""
    name = "ps256" if salt == 32 else f"ps256_salt{salt}"
    data = json.loads(FIXTURES.read_text()) if FIXTURES.exists() else {}
    if name not in data:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding

        from jose import private_key

        hdr = canonical({"typ": WAG_TYP, "alg": "PS256", "kid": RS["kid"]})
        si = f"{b64u(hdr.encode())}.{b64u(canonical(claims(jti=name.replace('_', '-') + '-fixture')).encode())}"
        sig = private_key(RS).sign(si.encode(), padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=salt),
                                   hashes.SHA256())
        data[name] = si + "." + b64u(sig)
        FIXTURES.write_text(json.dumps(data, indent=2) + "\n")
    return str(data[name])


def exact_size_token(size: int) -> str:
    for n in range(size):
        t = tok(claims(pad="x" * n))
        if len(t) == size:
            return t
        if len(t) > size:
            break
    for n in range(size):  # shift by changing the jti length
        for j in range(1, 4):
            t = tok(claims(pad="x" * n, jti="j" * j))
            if len(t) == size:
                return t
    raise SystemExit("cannot build an exact-size token")


def build_revision_cases() -> None:
    good = tok()
    h, p, sgn = good.split(".")

    # ---- strict base64url on every segment, including the signature ----------
    last = sgn[-1]
    flipped = B64_ALPHABET[B64_ALPHABET.index(last) | 1]
    assert flipped != last
    case("b64-signature-trailing-bits", "Unused trailing bits of the signature segment are not zero.",
         step(f"{h}.{p}.{sgn[:-1]}{flipped}", fail("malformed")), tags=("base64",))
    case("b64-signature-padded", "Padding on the signature segment.", step(good + "==", fail("malformed")),
         tags=("base64",))
    case("b64-signature-newline", "A newline inside the signature segment.",
         step(f"{h}.{p}.{sgn[:20]}\n{sgn[20:]}", fail("malformed")), tags=("base64",))
    j = 0
    while True:
        t = tok(claims(jti=f"std-alphabet-{j}"))
        if "-" in t.split(".")[2] or "_" in t.split(".")[2]:
            break
        j += 1
    th, tp, ts = t.split(".")
    case("b64-signature-standard-alphabet", "The standard base64 alphabet (+ /) in the signature segment.",
         step(f"{th}.{tp}.{ts.replace('-', '+').replace('_', '/')}", fail("malformed")), tags=("base64",))

    # ---- I-JSON ----------------------------------------------------------------
    body = canonical(claims())
    hdr = canonical(header()).encode()
    case("json-bom", "A UTF-8 byte order mark before the claims set.",
         step(compact_raw(hdr, b"\xef\xbb\xbf" + body.encode(), K1), fail("malformed")), tags=("json",))
    case("json-invalid-utf8", "Invalid UTF-8 inside a claim value.",
         step(compact_raw(hdr, body.encode().replace(b"Database", b"Data\xffbase"), K1), fail("malformed")),
         tags=("json",))
    case("json-lone-surrogate", "An unpaired UTF-16 surrogate escape in a string.",
         step(compact_raw(hdr, body.replace('"agent/7f3d9as3"', '"agent/\\ud800"').encode(), K1),
              fail("malformed")), tags=("json",))
    case("json-surrogate-pair", "A correctly paired surrogate escape is fine.",
         step(compact_raw(hdr, body.replace('"Database Migration helper"', '"helper \\ud83d\\ude00"').encode(), K1),
              ok()), tags=("json", "accept"))
    case("json-nan", "NaN is not JSON.", step(compact_raw(hdr, body.replace(f'"exp":{NOW + 110}', '"exp":NaN')
                                                          .encode(), K1), fail("malformed")), tags=("json",))
    case("json-number-overflow", "A number that is not finite as a double, even in an unknown claim.",
         step(compact_raw(hdr, (body[:-1] + ',"big":1e400}').encode(), K1), fail("malformed")), tags=("json",))
    case("json-big-integer-ok", "A large but finite number in an unknown claim is fine.",
         step(compact_raw(hdr, (body[:-1] + ',"big":123456789012345678901234567890}').encode(), K1), ok()),
         tags=("json", "accept"))
    case("json-nested-duplicate", "Duplicate member names inside a nested object.",
         step(compact_raw(hdr, (body[:-1] + ',"roles":{"a":1,"a":2}}').encode(), K1), fail("malformed")),
         tags=("json",))
    case("json-escaped-duplicate", "A duplicate that only appears after unescaping (\\u0073ub = sub).",
         step(compact_raw(hdr, (body[:-1] + ',"\\u0073ub":"agent/evil"}').encode(), K1), fail("malformed")),
         tags=("json",))
    deep_ok = "[" * 31 + "]" * 31
    deep_bad = "[" * 32 + "]" * 32
    case("json-depth-32", "Nesting depth 32 (the claims object counts as 1) is accepted.",
         step(compact_raw(hdr, (body[:-1] + f',"deep":{deep_ok}}}').encode(), K1), ok()), tags=("json", "accept"))
    case("json-depth-33", "Nesting depth 33 is rejected.",
         step(compact_raw(hdr, (body[:-1] + f',"deep":{deep_bad}}}').encode(), K1), fail("malformed")),
         tags=("json",))
    case("json-exponent-notation", "NumericDate in exponent notation.",
         step(compact_raw(hdr, body.replace(f'"exp":{NOW + 110}', '"exp":1.78527181e9').encode(), K1), ok()),
         tags=("json", "time", "accept"))
    case("json-escaped-iss", "Escaped slashes in iss compare after unescaping.",
         step(compact_raw(hdr, body.replace('"https://wip.example.com"', '"https:\\/\\/wip.example.com"')
                          .encode(), K1), ok()), tags=("json", "accept"))
    case("size-exactly-16384", "An assertion of exactly 16384 bytes is accepted.",
         step(exact_size_token(16384), ok()), tags=("accept",))

    # ---- typ ----------------------------------------------------------------------
    case("typ-jwt-unknown-issuer", "typ JWT is re-checked after matching, so an unknown issuer reports "
         "issuer_unknown.", step(tok(claims(iss="https://evil.example"), typ="JWT"), fail("issuer_unknown")),
         tags=("typ",))
    case("typ-with-parameters", "Media type parameters are not allowed.",
         step(tok(typ="oauth-wag+jwt; charset=utf-8"), fail("typ_invalid")), tags=("typ",))
    case("typ-whitespace", "Surrounding whitespace is not allowed.", step(tok(typ=" oauth-wag+jwt"),
                                                                         fail("typ_invalid")), tags=("typ",))
    case("typ-double-prefix", "application/ is stripped once only.",
         step(tok(typ="application/application/oauth-wag+jwt"), fail("typ_invalid")), tags=("typ",))
    case("typ-null", "typ null is present and invalid.", step(compact(dict(header(), typ=None), claims(), K1),
                                                              fail("typ_invalid")), tags=("typ",))

    # ---- check order: two faults, the earlier step wins --------------------------
    def order(id: str, desc: str, token: str, reason: str, **kw: Any) -> None:
        case(f"order-{id}", desc, step(token, fail(reason), **{k: v for k, v in kw.items()
                                                                 if k in ("resource", "scope")}),
             tags=("order",), **{k: v for k, v in kw.items() if k not in ("resource", "scope")})

    order("typ-before-alg", "Bad typ and alg none.", compact({"typ": "JWT+x", "alg": "none"}, claims(), None),
          "typ_invalid")
    order("alg-before-crit", "alg none and crit.", compact({"typ": WAG_TYP, "alg": "none", "crit": ["x"]},
                                                           claims(), None), "alg_not_allowed")
    order("crit-before-iss", "crit and missing iss.", tok(drop(claims(), "iss"), crit=["x"]), "crit_unsupported")
    order("issuer-before-alg-list", "Unknown issuer and an algorithm the registrations do not allow.",
          tok(claims(iss="https://evil.example"), key=K384), "issuer_unknown")
    order("alg-list-before-key", "Algorithm not allowed and unknown kid.", tok(key=K384, kid="nope"),
          "alg_not_allowed")
    bad_sig_expired = with_sig(tok(claims(iat=NOW - 200, exp=NOW - 60)), b"\x01" * 64)
    order("signature-before-expired", "Bad signature on an expired grant.", bad_sig_expired, "signature_invalid")
    order("sub-before-aud", "Missing sub and wrong aud.", tok(drop(claims(aud="https://x.example"), "sub")),
          "claim_missing")
    order("jti-type-before-cnf", "jti empty and cnf present.", tok(claims(jti="", cnf={"jkt": "x"})),
          "claim_invalid")
    order("cnf-before-aud", "cnf and wrong aud.", tok(claims(aud="https://x.example", cnf={"jkt": "x"})),
          "cnf_unsupported")
    order("aud-before-expired", "Wrong aud on an expired grant.",
          tok(claims(aud="https://x.example", iat=NOW - 200, exp=NOW - 60)), "aud_mismatch")
    order("expired-before-nbf", "Expired with nbf in the future.",
          tok(claims(iat=NOW - 200, exp=NOW - 60, nbf=NOW + 100)), "expired")
    order("nbf-before-lifetime", "nbf in the future and lifetime too long.",
          tok(claims(iat=NOW - 10, exp=NOW + 500, nbf=NOW + 100)), "not_yet_valid")
    order("lifetime-before-aud-tenant", "Lifetime too long and an unexpected aud_tenant.",
          tok(claims(iat=NOW - 10, exp=NOW + 500, aud_tenant="x")), "lifetime_exceeded")
    order("aud-tenant-before-policy", "Unexpected aud_tenant and a disallowed agent.",
          tok(claims(aud_tenant="x", sub="intruder/1")), "aud_tenant_invalid")
    order("policy-before-resource", "Disallowed agent and disallowed resource.", tok(claims(sub="intruder/1")),
          "agent_not_allowed", resource="https://other.example/mcp",
          registrations=[reg(policy=dict(DEFAULT_POLICY, resources=[RESOURCE]))])
    order("resource-before-scope", "Disallowed resource and disallowed scope.", good, "resource_not_allowed",
          resource="https://other.example/mcp", scope="admin",
          registrations=[reg(policy=dict(DEFAULT_POLICY, resources=[RESOURCE]))])
    case("order-scope-before-replay", "A replayed grant with a disallowed scope reports the scope.",
         [step(good, ok()), step(good, fail("scope_not_allowed"), scope="admin")], tags=("order",))
    order("exp-before-iat-type", "exp invalid and iat missing: claims are checked in order sub, aud, exp, iat, jti.",
          tok(drop(claims(exp="x"), "iat")), "claim_invalid")

    # ---- claims -------------------------------------------------------------------
    case("exp-before-iat", "exp earlier than iat.", step(tok(claims(iat=NOW, exp=NOW - 1)), fail("claim_invalid")),
         tags=("claims", "time"))
    case("exp-equals-iat", "exp equal to iat.", step(tok(claims(iat=NOW, exp=NOW)), fail("claim_invalid")),
         tags=("claims", "time"))
    case("nbf-null", "Optional claim nbf present as null.", step(tok(claims(nbf=None)), fail("claim_invalid")),
         tags=("claims",))
    case("scope-null", "Optional claim scope present as null.", step(tok(claims(scope=None)), fail("claim_invalid")),
         tags=("claims",))
    case("aud-array-null", "aud [null].", step(tok(claims(aud=[None])), fail("claim_invalid")), tags=("aud",))
    case("aud-array-duplicate", "aud with our issuer twice is still two values.",
         step(tok(claims(aud=[AS, AS])), fail("aud_mismatch")), tags=("aud",))
    case("aud-empty-string", "aud empty string.", step(tok(claims(aud="")), fail("aud_mismatch")), tags=("aud",))
    case("exp-zero", "exp 0 (1970) is expired.", step(tok(claims(iat=-100, exp=0)), fail("expired")), tags=("time",))
    case("iss-trailing-slash", "iss compares exactly: a trailing slash differs.",
         step(tok(claims(iss=WIP + "/")), fail("issuer_unknown")), tags=("issuer",))
    case("iss-host-case", "iss compares exactly: host case differs.",
         step(tok(claims(iss="https://WIP.example.com")), fail("issuer_unknown")), tags=("issuer",))
    nfc, nfd = "agent/café", "agent/café"
    pol_nfc = {"subjects": [nfc], "default_scope": "tickets:read", "scopes": ["tickets:read"]}
    case("sub-no-unicode-normalization", "No Unicode normalisation: NFD does not match an NFC allow-list entry.",
         step(tok(claims(sub=nfd)), fail("agent_not_allowed")), registrations=[reg(policy=pol_nfc)],
         tags=("policy",))
    case("sub-unicode-exact", "The exact NFC subject matches.", step(tok(claims(sub=nfc)), ok(nfc)),
         registrations=[reg(policy=pol_nfc)], tags=("policy", "accept"))
    case("replay-same-jti-other-sub", "Replay is keyed on (issuer, tenant, jti), not on sub.",
         [step(good, ok()), step(tok(claims(sub="agent/other")), fail("replay"))], tags=("replay",))
    case("aud-tenant-not-string", "aud_tenant that is not a string.",
         step(tok(claims(aud_tenant=5)), fail("aud_tenant_invalid")), registrations=[reg(aud_tenants=["5"])],
         tags=("aud_tenant",))
    pol_num = dict(DEFAULT_POLICY, claims={"tier": ["1"]})
    case("policy-claim-number-vs-string", "Policy claim values are strings; a number never matches.",
         step(tok(claims(tier=1)), fail("agent_not_allowed")), registrations=[reg(policy=pol_num)], tags=("policy",))

    # ---- keys -----------------------------------------------------------------------
    case("kid-empty-string", "An empty kid matches nothing.", step(tok(kid=""), fail("key_not_found")),
         tags=("keys",))
    case("kid-number", "A non-string kid.", step(tok(kid=1), fail("key_not_found")), tags=("keys",))
    k1_nokid = {k: v for k, v in public_jwk(K1).items() if k != "kid"}
    case("kid-token-key-without-kid", "A kid in the grant never matches a key without kid.",
         step(good, fail("key_not_found")), registrations=[reg(jwks={"keys": [k1_nokid]})], tags=("keys",))
    case("kid-absent-key-without-kid", "No kid on either side, one fitting key.",
         step(tok(kid=None), ok()), registrations=[reg(jwks={"keys": [k1_nokid]})], tags=("keys", "accept"))
    dup1 = dict(public_jwk(K1), kid="dup")
    dup2 = dict(public_jwk(K2), kid="dup")
    case("kid-duplicate-in-set", "Several keys share a kid: every fitting one is tried.",
         step(compact(header(K2, kid="dup"), claims(), K2), ok()),
         registrations=[reg(jwks={"keys": [dup1, dup2]})], tags=("keys", "accept"))
    bare = {k: v for k, v in public_jwk(K1).items() if k not in ("alg", "use")}
    case("key-without-alg-or-use", "A key without alg and use is selected by its type and curve.",
         step(good, ok()), registrations=[reg(jwks={"keys": [bare]})], tags=("keys", "accept"))
    off_curve = dict(public_jwk(K2), kid="bad-point", y=public_jwk(K1)["y"])
    rsa_small = {"kty": "RSA", "kid": "rsa-1024", "alg": "RS256", "n": b64u(b"\xc1" + b"\x01" * 127), "e": "AQAB"}
    oct_key = {"kty": "oct", "kid": "oct", "k": "c2VjcmV0"}
    x25519 = {"kty": "OKP", "crv": "X25519", "kid": "x", "x": public_jwk(ED)["x"]}
    enc = dict(public_jwk(K2), kid="enc-key", use="enc")
    noverify = dict(public_jwk(K2), kid="no-verify", key_ops=["encrypt"])
    ops_string = dict(public_jwk(K2), kid="ops-string", key_ops="verify")
    mixed = {"keys": [oct_key, off_curve, rsa_small, x25519, enc, noverify, ops_string, public_jwk(K1)]}
    case("jwks-partially-unusable", "Unusable keys in a set are skipped; the usable one verifies.",
         step(good, ok()), registrations=[reg(jwks=mixed)], tags=("keys", "accept"))
    for kid, desc in (("bad-point", "an EC point not on the curve"), ("rsa-1024", "an RSA key under 2048 bits"),
                      ("enc-key", "a key with use enc"), ("no-verify", "a key whose key_ops exclude verify"),
                      ("ops-string", "a key whose key_ops is a string, not an array")):
        signer = RS if kid == "rsa-1024" else K2
        hdr_k = header(signer, kid=kid)
        case(f"key-skipped-{kid}", f"A grant naming {desc} finds no key.",
             step(compact(hdr_k, claims(), signer), fail("key_not_found")),
             registrations=[reg(jwks=mixed, algorithms=["ES256", "RS256"])], tags=("keys",))
    case("long-sub-and-jti", "sub and jti have no length limit of their own (only the 16384-byte token limit).",
         step(tok(claims(sub="agent/" + "s" * 2000, jti="j" * 300)), ok("agent/" + "s" * 2000)), tags=("claims", "accept"))
    x5t = dict(public_jwk(K1))
    x5t["x5t#S256"] = b64u(hashlib.sha256(b"oauth-wag x5t#S256 fixture").digest())
    case("key-with-x5t-s256", "A key carrying the registered x5t#S256 member (no x5c) is usable.",
         step(good, ok()), registrations=[reg(jwks={"keys": [x5t]})], tags=("keys", "accept"))
    k2_dup = json.dumps(dict(public_jwk(K2), kid="dup-use"))[:-1] + ', "use": "enc", "use": "sig"}'
    dup_body = '{"keys": [' + k2_dup + ", " + json.dumps(public_jwk(K1)) + "]}"
    case("jwks-duplicate-member-last-wins",
         "Fetched JWK Sets are plain JSON: a duplicate member name (use: enc, then sig) takes the last value.",
         step(compact(header(K2, kid="dup-use"), claims(), K2), ok()),
         registrations=[reg(jwks=None, jwks_uri=WIP_JWKS)], http={WIP_JWKS: [resp(None, raw=dup_body)]},
         tags=("keys",))
    case("kid-names-p384-key-for-es256", "ES256 header whose kid names a P-384 key.",
         step(compact(header(K1, kid=K384["kid"]), claims(), K1), fail("key_not_found")),
         registrations=[reg(jwks=jwks(K1, K384), algorithms=["ES256", "ES384"])], tags=("keys",))
    case("kid-names-ec-key-for-rs256", "RS256 header whose kid names an EC key while an RSA key exists.",
         step(compact(header(RS, kid=K1["kid"]), claims(), RS), fail("key_not_found")),
         registrations=[reg(jwks=jwks(K1, RS), algorithms=["ES256", "RS256"])], tags=("keys",))
    case("ps256", "PS256 (randomised signature, kept as a fixture) when allowed.",
         step(fixture_ps256(), ok()),
         registrations=[reg(jwks={"keys": [{k: v for k, v in public_jwk(RS).items() if k != "alg"}]},
                            algorithms=["PS256"])],
         tags=("keys", "accept"))
    ps_reg = [reg(jwks={"keys": [{k: v for k, v in public_jwk(RS).items() if k != "alg"}]}, algorithms=["PS256"])]
    case("ps256-salt-64", "PS256 with a 64-byte salt: the salt must be 32 bytes (the hash length).",
         step(fixture_ps256(64), fail("signature_invalid")), registrations=ps_reg, tags=("sig",))
    case("header-nonce-number", "An unknown header member such as a numeric nonce is ignored.",
         step(tok(nonce=1), ok()), tags=("header", "accept"))
    case("key-with-private-members", "A published private JWK is used for its public part.",
         step(good, ok()), registrations=[reg(jwks={"keys": [dict(K1)]})], tags=("keys", "accept"))
    rs_pub = public_jwk(RS)
    big_e = dict(rs_pub, kid="rsa-big-e", e=b64u((2**31 + 1).to_bytes(4, "big")))
    big_n = dict(rs_pub, kid="rsa-4104", n=b64u(b"\xc1" + b"\x01" * 512))
    upper = dict(public_jwk(K2), kid="upper-case")
    upper["KTY"] = upper.pop("kty")
    bounded = {"keys": [big_e, big_n, upper, public_jwk(K1)]}
    for kid, desc, signer in (("rsa-big-e", "an RSA key with exponent 2^31 + 1", RS),
                              ("rsa-4104", "an RSA modulus over 4096 bits", RS),
                              ("upper-case", "a key spelling kty as KTY", K2)):
        case(f"key-skipped-{kid}", f"A grant naming {desc} finds no key.",
             step(compact(header(signer, kid=kid), claims(), signer), fail("key_not_found")),
             registrations=[reg(jwks=bounded, algorithms=["ES256", "RS256"])], tags=("keys",))
    case("signature-all-zero", "ES256 r = s = 0 (CVE-2022-21449).", step(with_sig(good, b"\x00" * 64),
                                                                         fail("signature_invalid")), tags=("sig",))
    case("signature-empty", "Empty signature segment.", step(f"{h}.{p}.", fail("signature_invalid")), tags=("sig",))
    raw_sig = __import__("jose").b64u_decode(sgn)
    case("signature-63-bytes", "ES256 signature one byte short.", step(with_sig(good, raw_sig[:63]),
                                                                      fail("signature_invalid")), tags=("sig",))
    case("signature-65-bytes", "ES256 signature one byte long.", step(with_sig(good, raw_sig + b"\x00"),
                                                                     fail("signature_invalid")), tags=("sig",))
    ed_tok = tok(key=ED)
    ed_sig = __import__("jose").b64u_decode(ed_tok.split(".")[2])
    s_val = int.from_bytes(ed_sig[32:], "little") + ED_L
    ed_bad = ed_sig[:32] + s_val.to_bytes(32, "little")
    case("eddsa-non-canonical-s", "Ed25519 signature with S >= L (malleable form) is rejected.",
         step(with_sig(ed_tok, ed_bad), fail("signature_invalid")),
         registrations=[reg(jwks=jwks(ED), algorithms=["EdDSA"])], tags=("sig",))
    case("header-x5u-x5c-refused", "x5u/x5c headers are never used.",
         step(compact(header(ATTACKER, x5u="https://evil.example/cert", x5c=["MIIB"]), claims(), ATTACKER),
              fail("malformed")), registrations=[reg(jwks=None, jwks_uri=WIP_JWKS)],
         http={WIP_JWKS: [resp(jwks(K1))], "https://evil.example/cert": [resp(jwks(ATTACKER))]},
         expect_fetches={WIP_JWKS: 0, "https://evil.example/cert": 0}, tags=("keys",))
    case("header-jku-refused-url-registration", "jku is never fetched, also for URL-based registrations.",
         step(compact(header(ATTACKER, jku="https://evil.example/jwks.json"), claims(), ATTACKER),
              fail("malformed")), registrations=[reg(jwks=None, jwks_uri=WIP_JWKS)],
         http={WIP_JWKS: [resp(jwks(K1))], "https://evil.example/jwks.json": [resp(jwks(ATTACKER))]},
         expect_fetches={WIP_JWKS: 0, "https://evil.example/jwks.json": 0}, tags=("keys",))
    case("header-jwk-reusing-kid-refused", "An embedded jwk reusing a registered kid: the registered key is used.",
         step(compact(header(K1, jwk=public_jwk(ATTACKER)), claims(), ATTACKER), fail("malformed")),
         tags=("keys",))
    case("header-jwk-no-kid-refused", "An embedded jwk without kid against a one-key registration.",
         step(compact(header(ATTACKER, kid=None, jwk=public_jwk(ATTACKER)), claims(), ATTACKER),
              fail("malformed")), registrations=[reg(jwks=jwks(K1))], tags=("keys",))

    # ---- fetching and caching -----------------------------------------------------------
    url_reg = [reg(jwks=None, jwks_uri=WIP_JWKS)]
    case("jwks-first-request-unknown-kid", "The initial fetch counts: no immediate second fetch.",
         step(tok(key=K2), fail("key_not_found")), registrations=url_reg,
         http={WIP_JWKS: [resp(jwks(K1)), resp(jwks(K1, K2))]}, expect_fetches={WIP_JWKS: 1}, tags=("fetch",))
    case("jwks-refetch-at-interval", "Exactly key_refetch_interval after the last fetch, a refetch is allowed.",
         [step(good, ok()), step(tok(claims(jti="j2"), key=K2), ok(), now=NOW + 30)], registrations=url_reg,
         http={WIP_JWKS: [resp(jwks(K1)), resp(jwks(K1, K2))]}, expect_fetches={WIP_JWKS: 2}, tags=("fetch",))
    case("jwks-failure-rate-limited", "After a failed fetch, no new attempt until the interval passes.",
         [step(good, fail("keys_unavailable")), step(tok(claims(jti="j2")), fail("keys_unavailable"), now=NOW + 10),
          step(tok(claims(jti="j3")), ok(), now=NOW + 30)], registrations=url_reg,
         http={WIP_JWKS: [resp(None, 500), resp(jwks(K1))]}, expect_fetches={WIP_JWKS: 2}, tags=("fetch",))
    case("jwks-stale-served-on-failure", "Cache expired and the refresh fails: the last good keys keep working.",
         [step(good, ok()), step(tok(claims(jti="j2", iat=NOW + 390, exp=NOW + 450)), ok(), now=NOW + 400)],
         registrations=url_reg, http={WIP_JWKS: [resp(jwks(K1)), resp(None, 503)]},
         expect_fetches={WIP_JWKS: 2}, tags=("fetch",))
    case("jwks-cache-ttl", "Within key_cache_ttl the keys are reused; at the TTL they are refetched.",
         [step(good, ok()), step(tok(claims(jti="j2", iat=NOW + 290, exp=NOW + 350)), ok(), now=NOW + 299),
          step(tok(claims(jti="j3", iat=NOW + 290, exp=NOW + 350)), ok(), now=NOW + 300)],
         registrations=url_reg, http={WIP_JWKS: [resp(jwks(K1))]}, expect_fetches={WIP_JWKS: 2}, tags=("fetch",))
    case("jwks-refetch-fails-unknown-kid", "Unknown kid and the refetch fails: retryable.",
         [step(good, ok()), step(tok(claims(jti="j2"), key=K2), fail("keys_unavailable"), now=NOW + 60)],
         registrations=url_reg, http={WIP_JWKS: [resp(jwks(K1)), resp(None, 500)]},
         expect_fetches={WIP_JWKS: 2}, tags=("fetch",))
    case("jwks-redirect-not-followed", "A redirect from the key endpoint is a failure.",
         step(good, fail("keys_unavailable")), registrations=url_reg, http={WIP_JWKS: [resp(None, 302)]},
         tags=("fetch",))
    case("jwks-not-json", "Key endpoint returns something that is not JSON.",
         step(good, fail("keys_unavailable")), registrations=url_reg,
         http={WIP_JWKS: [resp(None, raw="<html>oops</html>")]}, tags=("fetch",))
    disc = WIP + "/.well-known/openid-configuration"
    case("discovery-rotation-refetches-both", "A refresh re-reads the discovery document and the JWK Set.",
         [step(good, ok()), step(tok(claims(jti="j2"), key=K2), ok(), now=NOW + 60)],
         registrations=[reg(jwks=None, discovery="openid")],
         http={disc: [resp({"issuer": WIP, "jwks_uri": WIP_JWKS})], WIP_JWKS: [resp(jwks(K1)), resp(jwks(K1, K2))]},
         expect_fetches={disc: 2, WIP_JWKS: 2}, tags=("fetch",))
    d8414 = WIP + "/.well-known/oauth-authorization-server"
    case("discovery-rfc8414-no-path", "RFC 8414 discovery for an issuer without a path.", step(good, ok()),
         registrations=[reg(jwks=None, discovery="oauth")],
         http={d8414: [resp({"issuer": WIP, "jwks_uri": WIP_JWKS})], WIP_JWKS: [resp(jwks(K1))]},
         expect_fetches={d8414: 1, WIP_JWKS: 1}, tags=("fetch", "accept"))
    case("discovery-issuer-trailing-slash", "OIDC discovery strips one trailing slash before appending.",
         step(tok(claims(iss=WIP + "/")), ok(issuer=WIP + "/")),
         registrations=[reg(issuer=WIP + "/", jwks=None, discovery="openid")],
         http={disc: [resp({"issuer": WIP + "/", "jwks_uri": WIP_JWKS})], WIP_JWKS: [resp(jwks(K1))]},
         expect_fetches={disc: 1}, tags=("fetch", "accept"))

    # ---- Anthropic Managed Agents with aud_tenant ------------------------------------
    ma_disc = MA_ISSUER + "/.well-known/openid-configuration"
    ma_jwks = MA_ISSUER + "/jwks.json"
    ma_claims = {
        "iss": MA_ISSUER, "sub": MA_SUB, "aud": [AS], "iat": NOW - 5, "nbf": NOW - 20, "exp": NOW + 40,
        "jti": "K7QZ3M2XVBN4WJ5RT6YHCD2PLF", "tenant": "iss_abcdefghijklmnopqrstuv", "aud_tenant": "acme-prod",
        "workspace": "wrkspc_01JwQvzr7rXLA5AGx3HKfFUJ", "agent_id": "agent_011CYm1BLqPXpQRk5khsSXrs",
        "platform": "managed_agents", "scope": "tickets:read",
    }
    ma_policy = {"subject_prefix": MA_SUB.rsplit("/agent/", 1)[0] + "/agent/", "scopes": ["tickets:read"]}
    ma_http = {ma_disc: [resp({"issuer": MA_ISSUER, "jwks_uri": ma_jwks})], ma_jwks: [resp(jwks(K1))]}
    case("anthropic-managed-agents-aud-tenant", "Managed Agents grant carrying aud_tenant, configured.",
         step(compact(header(K1), ma_claims, K1), ok(MA_SUB, issuer=MA_ISSUER)),
         registrations=[reg(id="ma", issuer=MA_ISSUER, jwks=None, discovery="openid", aud_tenants=["acme-prod"],
                            policy=ma_policy)], http=copy.deepcopy(ma_http), tags=("anthropic", "accept"))
    case("anthropic-managed-agents-aud-tenant-unconfigured", "Managed Agents grant addressed to an account "
         "this deployment does not configure.",
         step(compact(header(K1), ma_claims, K1), fail("aud_tenant_invalid")),
         registrations=[reg(id="ma", issuer=MA_ISSUER, jwks=None, discovery="openid", policy=ma_policy)],
         http=copy.deepcopy(ma_http), tags=("anthropic",))

    case("json-noncharacter", "Unicode noncharacters are not I-JSON.",
         step(compact_raw(hdr, body.replace('"Database Migration helper"', '"helper \\uffff"').encode(), K1),
              fail("malformed")), tags=("json",))
    case("scope-grant-claim-spaces-only", "A grant scope claim of only spaces has no tokens: it neither "
         "restricts the request nor is requested.",
         [step(tok(claims(scope="   ")), ok(scope="comments:write"), scope="comments:write"),
          step(tok(claims(scope="   ", jti="j2")), ok(scope="tickets:read"))], tags=("scope", "accept"))
    d8414s = WIP + "/.well-known/oauth-authorization-server/t1"
    case("discovery-rfc8414-trailing-slash", "RFC 8414 3.1: one terminating slash of the issuer path is removed.",
         step(tok(claims(iss=WIP + "/t1/")), ok(issuer=WIP + "/t1/")),
         registrations=[reg(issuer=WIP + "/t1/", jwks=None, discovery="oauth")],
         http={d8414s: [resp({"issuer": WIP + "/t1/", "jwks_uri": WIP_JWKS})], WIP_JWKS: [resp(jwks(K1))]},
         expect_fetches={d8414s: 1}, tags=("fetch", "accept"))
    case("jwks-uri-with-query", "A jwks_uri may carry a query string.", step(good, ok()),
         registrations=[reg(jwks=None, jwks_uri=WIP_JWKS + "?v=2")],
         http={WIP_JWKS + "?v=2": [resp(jwks(K1))]}, tags=("fetch", "accept"))
    # ---- URL grammar (design section 3) --------------------------------------------------
    for i, (bad, why) in enumerate((
        ("HTTPS://wip.example.com", "the scheme is a literal lower-case https://"),
        ("https:///wip.example.com", "an empty host"),
        ("https://wip.example.com:99999", "a port above 65535"),
        ("https://wip.example.com:abc", "a non-numeric port"),
        ("https://[::1", "an unterminated IPv6 literal"),
        ("https://wip.example.com/a|b", "a character outside RFC 3986 in the path"),
        ("https://wip example.com", "whitespace in the host"),
        ("https://user@wip.example.com", "userinfo"),
        ("https://wip.example.com/caf\u00e9", "a non-ASCII path (an IRI)"),
    )):
        config_case(f"config-url-grammar-{i + 1}", f"Issuer refused: {why}.", [reg(issuer=bad)], "issuer_invalid")
    case("url-grammar-accepts", "Port, path, percent-encoding and @ in the path are allowed.",
         step(tok(claims(iss="https://wip.example.com:8443/t/%7Euser@x")), ok(issuer="https://wip.example.com:8443/t/%7Euser@x")),
         registrations=[reg(issuer="https://wip.example.com:8443/t/%7Euser@x")], tags=("accept",))
    config_case("config-verifier-issuer-uppercase-localhost", "Loopback http is a literal lower-case form.", [reg()],
                "issuer_invalid", verifier_=verifier(issuer="http://LOCALHOST:8080"))
    config_case("config-verifier-require-resource-type", "require_resource must be a boolean.", [reg()],
                "verifier_invalid", verifier_=verifier(require_resource="true"))
    config_case("config-policy-null", "policy null is a missing policy.", [reg(policy=None) | {"policy": None}],
                "policy_missing")
    case("policy-claim-named-proto", "A policy claim named __proto__ is enforced like any other.",
         step(good, fail("agent_not_allowed")),
         registrations=[reg(policy=dict(DEFAULT_POLICY, claims={"__proto__": ["x"]}))], tags=("policy",))
    rsa_tok = tok(key=RS)
    rh, rp, rsig = rsa_tok.split(".")
    raw = __import__("jose").b64u_decode(rsig)
    case("rsa-signature-wrong-length", "RSA signatures are exactly the modulus length (a leading zero byte "
         "may not be dropped).", step(f"{rh}.{rp}.{b64u(raw[1:] if raw[0] == 0 else raw + b'\x00')}",
                                      fail("signature_invalid")),
         registrations=[reg(jwks=jwks(RS), algorithms=["RS256"])], tags=("sig",))
    n_lead = dict(public_jwk(RS), n=b64u(b"\x00" + __import__("jose").b64u_decode(public_jwk(RS)["n"])))
    case("rsa-key-leading-zero-modulus", "An RSA JWK whose n has a leading zero byte still verifies.",
         step(rsa_tok, ok()), registrations=[reg(jwks={"keys": [n_lead]}, algorithms=["RS256"])],
         tags=("keys", "accept"))
    case("verifier-integral-float-settings", "30.0 and 30 are the same JSON number for integer settings.",
         step(good, ok()), verifier_=verifier(clock_skew=30.0, max_lifetime=300.0), tags=("accept",))
    k2_null_kid = dict(public_jwk(K2), kid=None)
    rsa_even_e = dict(public_jwk(RS), kid="rsa-even-e", e=b64u(b"\x01\x00\x00"))
    case("jwks-null-members-skipped", "A JWK with kid, alg or use null is unusable and skipped.",
         step(tok(kid=None), ok()),
         registrations=[reg(jwks={"keys": [k2_null_kid, {k: v for k, v in public_jwk(K1).items() if k != "kid"}]})],
         tags=("keys", "accept"))
    config_case("config-jwks-only-bad-rsa-exponent", "An RSA key with an even exponent is unusable.",
                [reg(jwks={"keys": [rsa_even_e]}, algorithms=["RS256"])], "keys_missing")
    config_case("config-aud-tenants-empty", "An empty aud_tenants list is a mistake, not 'not configured'.",
                [reg(aud_tenants=[])], "policy_invalid")

    # ---- scope details ------------------------------------------------------------------
    case("scope-tab-is-not-a-separator", "Only U+0020 separates scopes.",
         step(good, fail("scope_not_allowed"), scope="tickets:read\tcomments:write"), tags=("scope",))
    case("scope-whitespace-only", "A request scope of only spaces counts as none.",
         step(good, ok(scope="tickets:read"), scope="   "), tags=("scope", "accept"))

    # ---- tenants ------------------------------------------------------------------------
    case("tenant-claim-name-is-part-of-pin", "A grant carrying the pin under another claim name does not match.",
         step(tok(claims(iss=SHARED, org="ten_A")), fail("tenant_unknown")),
         registrations=[reg(id="tenant-a", issuer=SHARED, jwks=jwks(K1), tenant={"claim": "tenant", "value": "ten_A"})],
         tags=("tenant",))

    # ---- configuration --------------------------------------------------------------------
    jw = jwks(K1)
    config_case("config-tenant-claims-differ", "Registrations sharing an issuer must pin the same claim name.",
                [reg(issuer=SHARED, tenant={"claim": "tenant", "value": "a"}),
                 reg(id="b", issuer=SHARED, tenant={"claim": "org", "value": "b"})], "issuer_ambiguous")
    config_case("config-tenant-empty-value", "A tenant pin needs a non-empty value.",
                [reg(tenant={"claim": "tenant", "value": ""})], "policy_invalid")
    config_case("config-two-key-sources", "Two key sources.", [reg(jwks_uri=WIP_JWKS)], "keys_missing")
    config_case("config-empty-jwks", "An inline JWK Set with no usable key.", [reg(jwks={"keys": []})],
                "keys_missing")
    config_case("config-jwks-uri-fragment", "jwks_uri has no fragment.",
                [reg(jwks=None, jwks_uri=WIP_JWKS + "#x")], "keys_missing")
    config_case("config-jwks-uri-http", "jwks_uri must be https.", [reg(jwks=None, jwks_uri="http://wip.example.com/j")],
                "keys_missing")
    config_case("config-empty-algorithms", "Empty algorithm allow-list.", [reg(algorithms=[])], "alg_forbidden")
    config_case("config-policy-string-not-list", "A string where a list is expected never becomes a "
                "substring match.", [reg(policy={"subjects": "agent/alice-admin"})], "policy_invalid")
    config_case("config-policy-claim-values-not-strings", "Policy claim values are strings.",
                [reg(policy={"claims": {"tier": [1]}})], "policy_invalid")
    config_case("config-policy-nickname", "nickname never authorizes.",
                [reg(policy={"subject_prefix": "agent/", "claims": {"nickname": ["Ops Admin"]}})], "policy_invalid")
    config_case("config-policy-iss-claim-is-issuer-only", "A policy on iss alone is issuer-only.",
                [reg(policy={"claims": {"iss": [WIP]}})], "policy_issuer_only")
    config_case("config-policy-empty-subjects", "subjects, if present, must be non-empty.",
                [reg(policy={"subjects": []})], "policy_invalid")
    config_case("config-default-scope-not-allowed", "default_scope must be within scopes.",
                [reg(policy={"subject_prefix": "agent/", "scopes": ["a"], "default_scope": "b"})], "policy_invalid")
    config_case("config-claude-tag-with-issuer", "The Claude Tag profile fixes the issuer and keys itself.",
                [{"id": "ct", "profile": "claude_tag", "issuer": "https://evil.example/agents",
                  "tenant": {"claim": "tenant", "value": CT_ORG}, "policy": {"scopes": ["a"]}}], "policy_invalid")
    config_case("config-claude-tag-with-jwks", "The Claude Tag profile fixes the keys itself.",
                [{"id": "ct", "profile": "claude_tag", "jwks": jwks(ATTACKER),
                  "tenant": {"claim": "tenant", "value": CT_ORG}, "policy": {"scopes": ["a"]}}], "policy_invalid")
    config_case("config-order-issuer-before-policy", "Configuration checks run in a fixed order.",
                [reg(issuer="http://wip.example.com", policy=None)], "issuer_invalid")
    config_case("config-skew-too-large", "clock_skew above 60 s.", [reg()], "verifier_invalid",
                verifier_=verifier(clock_skew=61))
    config_case("config-max-lifetime-zero", "max_lifetime must be positive.", [reg()], "verifier_invalid",
                verifier_=verifier(max_lifetime=0))
    config_case("config-refetch-interval-zero", "key_refetch_interval must be at least 1.", [reg()],
                "verifier_invalid", verifier_=verifier(key_refetch_interval=0))


def replay_key_vectors() -> list[dict[str, Any]]:
    import hashlib

    out = []
    for issuer, claim, value, jti in ((WIP, None, None, "7d0f5a2b-93c8-4f0e-9c33-1b6a0e6d5f10"),
                                      (SHARED, "tenant", "ten_A", "j-1"),
                                      (CT_ISSUER, "tenant", CT_ORG, "MX4KT2R7WBH5QZ3NDJ6PVA25FC"),
                                      ("https://wip.example.com/café", None, None, "jé☃")):
        h = hashlib.sha256()
        for part in (issuer, claim, value, jti):
            h.update(b"~" if part is None else b"%d:%s," % (len(part.encode()), part.encode()))
        out.append({"issuer": issuer, "tenant_claim": claim, "tenant_value": value, "jti": jti,
                    "key": "oauth-wag:jti:" + h.hexdigest()})
    return out


# --------------------------------------------------------------------------- sign cases


def build_sign_cases() -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []

    def add(id: str, description: str, inp: dict[str, Any], expect: dict[str, Any]) -> None:
        out.append({"id": id, "description": description, "input": inp, "expect": expect})

    base = {"key": "wip-es256-1", "issuer": WIP, "subject": SUB, "audience": AS, "now": NOW,
            "jti": "fixed-jti-1"}
    add("sign-minimal", "Defaults: 60 s lifetime, typ oauth-wag+jwt, alg and kid from the key.", base,
        {"header": {"typ": WAG_TYP, "alg": "ES256", "kid": "wip-es256-1"},
         "payload": {"iss": WIP, "sub": SUB, "aud": AS, "iat": NOW, "exp": NOW + 60, "jti": "fixed-jti-1"}})
    add("sign-full", "Lifetime, scope, nickname, tenant and extra claims.",
        dict(base, ttl=300, scope="tickets:read comments:write", nickname="Database Migration helper",
             claims={"tenant": "ten_A", "roles": ["databases-team"]}),
        {"header": {"typ": WAG_TYP, "alg": "ES256", "kid": "wip-es256-1"},
         "payload": {"iss": WIP, "sub": SUB, "aud": AS, "iat": NOW, "exp": NOW + 300, "jti": "fixed-jti-1",
                     "scope": "tickets:read comments:write", "nickname": "Database Migration helper",
                     "tenant": "ten_A", "roles": ["databases-team"]}})
    add("sign-audience-array", "A one-element audience array is preserved.",
        dict(base, audience=[AS]),
        {"header": {"typ": WAG_TYP, "alg": "ES256", "kid": "wip-es256-1"},
         "payload": {"iss": WIP, "sub": SUB, "aud": [AS], "iat": NOW, "exp": NOW + 60, "jti": "fixed-jti-1"}})
    for kid, alg in (("wip-es384-1", "ES384"), ("wip-eddsa-1", "EdDSA"), ("wip-rs256-1", "RS256")):
        add(f"sign-{alg.lower()}", f"{alg} key.", dict(base, key=kid),
            {"header": {"typ": WAG_TYP, "alg": alg, "kid": kid},
             "payload": {"iss": WIP, "sub": SUB, "aud": AS, "iat": NOW, "exp": NOW + 60, "jti": "fixed-jti-1"}})
    add("sign-nickname-astral-64", "64 astral characters are 64 code points (not 128 UTF-16 units).",
        dict(base, nickname="\U0001F600" * 64),
        {"header": {"typ": WAG_TYP, "alg": "ES256", "kid": "wip-es256-1"},
         "payload": {"iss": WIP, "sub": SUB, "aud": AS, "iat": NOW, "exp": NOW + 60, "jti": "fixed-jti-1",
                     "nickname": "\U0001F600" * 64}})
    add("sign-generated-jti", "Without an explicit jti a random one of at least 128 bits is generated.",
        {k: v for k, v in base.items() if k != "jti"},
        {"header": {"typ": WAG_TYP, "alg": "ES256", "kid": "wip-es256-1"},
         "payload": {"iss": WIP, "sub": SUB, "aud": AS, "iat": NOW, "exp": NOW + 60},
         "jti_generated": True})
    for id, desc, over in (
        ("sign-error-ttl-zero", "ttl must be positive.", {"ttl": 0}),
        ("sign-error-ttl-too-long", "ttl above 3600 s is refused.", {"ttl": 3601}),
        ("sign-error-reserved-claim", "Extra claims cannot override registered claims.", {"claims": {"exp": 1}}),
        ("sign-error-cnf", "cnf is not issued.", {"claims": {"cnf": {"jkt": "x"}}}),
        ("sign-error-issuer-http", "issuer must be https.", {"issuer": "http://wip.example.com"}),
        ("sign-error-audience-two", "audience must be one value.", {"audience": [AS, "https://b.example"]}),
        ("sign-error-empty-subject", "subject must be non-empty.", {"subject": ""}),
        ("sign-error-nickname-too-long", "nickname is limited to 64 characters.", {"nickname": "n" * 65}),
        ("sign-error-nickname-astral-65", "nickname length counts Unicode code points.",
         {"nickname": "\U0001F600" * 65}),
        ("sign-error-empty-jti", "jti must be non-empty.", {"jti": ""}),
    ):
        add(id, desc, dict(base, **over), {"error": "invalid_argument"})
    return out


# --------------------------------------------------------------------------- metadata cases


def build_metadata_cases() -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    out.append({
        "id": "as-metadata-minimal", "kind": "authorization_server",
        "description": "RFC 8414 metadata advertising WAG support.",
        "input": {"issuer": AS, "token_endpoint": TOKEN_ENDPOINT},
        "expect": {"issuer": AS, "token_endpoint": TOKEN_ENDPOINT,
                   "grant_types_supported": [JWT_BEARER],
                   "authorization_grant_profiles_supported": [WAG_PROFILE],
                   "token_endpoint_auth_methods_supported": ["none"]},
    })
    out.append({
        "id": "as-metadata-merge", "kind": "authorization_server",
        "description": "Existing metadata is kept; values are appended once, never duplicated.",
        "input": {"issuer": AS, "token_endpoint": TOKEN_ENDPOINT,
                  "base": {"issuer": AS, "token_endpoint": TOKEN_ENDPOINT, "jwks_uri": AS + "/jwks",
                           "grant_types_supported": ["client_credentials", JWT_BEARER],
                           "authorization_grant_profiles_supported": ["urn:example:other"],
                           "token_endpoint_auth_methods_supported": ["private_key_jwt"]}},
        "expect": {"issuer": AS, "token_endpoint": TOKEN_ENDPOINT, "jwks_uri": AS + "/jwks",
                   "grant_types_supported": ["client_credentials", JWT_BEARER],
                   "authorization_grant_profiles_supported": ["urn:example:other", WAG_PROFILE],
                   "token_endpoint_auth_methods_supported": ["private_key_jwt", "none"]},
    })
    out.append({
        "id": "as-metadata-issuer-mismatch", "kind": "authorization_server",
        "description": "base metadata with a different issuer is an error.",
        "input": {"issuer": AS, "token_endpoint": TOKEN_ENDPOINT, "base": {"issuer": "https://x.example"}},
        "expect": {"error": "invalid_argument"},
    })
    out.append({
        "id": "as-metadata-token-endpoint-mismatch", "kind": "authorization_server",
        "description": "base metadata with a different token_endpoint is an error.",
        "input": {"issuer": AS, "token_endpoint": TOKEN_ENDPOINT, "base": {"token_endpoint": AS + "/oauth/token"}},
        "expect": {"error": "invalid_argument"},
    })
    out.append({
        "id": "as-metadata-issuer-http", "kind": "authorization_server",
        "description": "issuer must be https without query or fragment.",
        "input": {"issuer": "http://as.example.com", "token_endpoint": TOKEN_ENDPOINT},
        "expect": {"error": "invalid_argument"},
    })
    out.append({
        "id": "prm-minimal", "kind": "protected_resource",
        "description": "RFC 9728 protected resource metadata.",
        "input": {"resource": RESOURCE, "authorization_servers": [AS]},
        "expect": {"resource": RESOURCE, "authorization_servers": [AS], "bearer_methods_supported": ["header"]},
    })
    out.append({
        "id": "prm-full", "kind": "protected_resource",
        "description": "With scopes and a resource name.",
        "input": {"resource": RESOURCE, "authorization_servers": [AS], "scopes_supported": ["tickets:read"],
                  "resource_name": "Ticket tracker MCP"},
        "expect": {"resource": RESOURCE, "authorization_servers": [AS], "bearer_methods_supported": ["header"],
                   "scopes_supported": ["tickets:read"], "resource_name": "Ticket tracker MCP"},
    })
    out.append({
        "id": "prm-no-as", "kind": "protected_resource",
        "description": "At least one authorization server is required.",
        "input": {"resource": RESOURCE, "authorization_servers": []},
        "expect": {"error": "invalid_argument"},
    })
    return out


# --------------------------------------------------------------------------- output


def render() -> dict[str, str]:
    CASES.clear()
    build_verify_cases()
    head = {"format": FORMAT, "spec": SPEC,
            "generated_by": "spec/generator/generate.py (do not edit by hand)"}
    files = {
        "verify.json": dict(head, reasons={k: {"error": e, "actor": a} for k, (e, a) in REASONS.items()},
                            config_errors=CONFIG_ERRORS, replay_keys=replay_key_vectors(), cases=CASES),
        "sign.json": dict(head, keys="spec/keys/test-keys.json", cases=build_sign_cases()),
        "metadata.json": dict(head, cases=build_metadata_cases()),
    }
    import idjag  # noqa: PLC0415  (imports this module; loaded late on purpose)

    files["idjag.json"] = idjag.render()
    import cimd  # noqa: PLC0415

    files["cimd.json"] = cimd.render()
    return {name: json.dumps(body, indent=2, ensure_ascii=False) + "\n" for name, body in files.items()}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="verify committed vectors are up to date")
    args = ap.parse_args()
    out_dir = ROOT / "vectors"
    stale = []
    for name, text in render().items():
        path = out_dir / name
        if args.check:
            if not path.exists() or path.read_text() != text:
                stale.append(name)
        else:
            out_dir.mkdir(exist_ok=True)
            path.write_text(text)
    if stale:
        print("stale vectors (run spec/generator/generate.py):", ", ".join(stale), file=sys.stderr)
        return 1
    if not args.check:
        print(f"wrote {len(CASES)} verify cases to {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
