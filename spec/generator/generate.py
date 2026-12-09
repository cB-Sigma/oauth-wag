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


def resp(body: Any, status: int = 200) -> dict[str, Any]:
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
    case("malformed-base64", "Header is not base64url.", step("!!!." + good.split(".", 1)[1], fail("malformed")))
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
    case("embedded-jwk-ignored", "A jwk header carrying the attacker's key is never used.",
         step(compact(header(ATTACKER, jwk=public_jwk(ATTACKER)), claims(), ATTACKER),
              fail("key_not_found")))
    case("jku-ignored", "A jku header pointing elsewhere is never fetched.",
         step(compact(header(ATTACKER, jku="https://evil.example/jwks.json"), claims(), ATTACKER),
              fail("key_not_found")),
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
    case("scope-asserted-not-allowed", "The grant's scope claim asks for more than the policy allows.",
         step(tok(claims(scope="tickets:read admin")), fail("scope_not_allowed")), tags=("scope",))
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
    ct_http = {CT_DISCOVERY: [resp({"issuer": CT_ISSUER, "jwks_uri": CT_JWKS})], CT_JWKS: [resp(jwks(K1))]}
    ct_reg = {"id": "claude-tag", "profile": "claude_tag", "tenant": {"claim": "tenant", "value": CT_ORG},
              "policy": {"scopes": ["tickets:read"], "default_scope": "tickets:read"}}
    ct_ok = ok(CT_SUB, issuer=CT_ISSUER, tenant=CT_ORG)

    def ct(c: dict[str, Any] = ct_claims, **hdr: Any) -> str:
        return compact(header(K1, **hdr), c, K1)

    case("claude-tag-accept", "Claude Tag profile: shared issuer, pinned org, 10-minute grant.",
         step(ct(), ct_ok), registrations=[ct_reg], http=copy.deepcopy(ct_http), tags=("claude_tag", "accept"))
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
         registrations=[{"id": "ct-plain", "issuer": CT_ISSUER, "discovery": "openid",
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
    case("claude-tag-lifetime", "Claude Tag profile: more than 600 s is too long.",
         step(ct(dict(ct_claims, exp=NOW + 600)), fail("lifetime_exceeded")),
         registrations=[ct_reg], http=copy.deepcopy(ct_http), tags=("claude_tag",))
    case("claude-tag-es384", "Claude Tag profile: ES256 only.",
         step(compact(header(K384), ct_claims, K384), fail("alg_not_allowed")),
         registrations=[ct_reg], http={CT_DISCOVERY: ct_http[CT_DISCOVERY], CT_JWKS: [resp(jwks(K1, K384))]},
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
    config_case("config-claude-tag-no-tenant", "The Claude Tag profile requires a pinned org.",
                [{"id": "claude-tag", "profile": "claude_tag", "policy": {"default_scope": "x", "scopes": ["x"]}}],
                "tenant_required")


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
                   "authorization_grant_profiles_supported": [WAG_PROFILE]},
    })
    out.append({
        "id": "as-metadata-merge", "kind": "authorization_server",
        "description": "Existing metadata is kept; values are appended once, never duplicated.",
        "input": {"issuer": AS, "token_endpoint": TOKEN_ENDPOINT,
                  "base": {"issuer": AS, "token_endpoint": TOKEN_ENDPOINT, "jwks_uri": AS + "/jwks",
                           "grant_types_supported": ["client_credentials", JWT_BEARER],
                           "authorization_grant_profiles_supported": ["urn:example:other"]}},
        "expect": {"issuer": AS, "token_endpoint": TOKEN_ENDPOINT, "jwks_uri": AS + "/jwks",
                   "grant_types_supported": ["client_credentials", JWT_BEARER],
                   "authorization_grant_profiles_supported": ["urn:example:other", WAG_PROFILE]},
    })
    out.append({
        "id": "as-metadata-issuer-mismatch", "kind": "authorization_server",
        "description": "base metadata with a different issuer is an error.",
        "input": {"issuer": AS, "token_endpoint": TOKEN_ENDPOINT, "base": {"issuer": "https://x.example"}},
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
                            config_errors=CONFIG_ERRORS, cases=CASES),
        "sign.json": dict(head, keys="spec/keys/test-keys.json", cases=build_sign_cases()),
        "metadata.json": dict(head, cases=build_metadata_cases()),
    }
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
