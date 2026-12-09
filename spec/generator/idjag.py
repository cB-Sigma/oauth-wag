"""ID-JAG vectors (spec/vectors/idjag.json): docs/design-idjag.md in executable form.

Imported by generate.py; reuses its keys, constants and JOSE helpers.
"""

from __future__ import annotations

import copy
from typing import Any

import generate as g
from jose import compact, public_jwk

IDJAG_TYP = "oauth-id-jag+jwt"
IDJAG_PROFILE = "urn:ietf:params:oauth:grant-profile:id-jag"
SPEC = "draft-ietf-oauth-identity-assertion-authz-grant-06"
IDP = "https://idp.example.com"
IDP_MT = "https://login.saas-idp.example"
IDP_JWKS = IDP + "/jwks"
CLIENT = "https://client.example.com/client.json"
OTHER_CLIENT = "s6BhdRkqt3"
USER = "00u1a2b3c4d5e6f7"
RES2 = "https://mcp2.example.com/mcp"
RES_OTHER = "https://other-ras.example.net/api"
RS, K1, K2, K384, ATTACKER = g.RS, g.K1, g.K2, g.K384, g.ATTACKER

REASONS: dict[str, tuple[str, str]] = {
    **{k: v for k, v in g.REASONS.items()},
    "agent_not_allowed": ("access_denied", "administrator"),
    "resource_missing": ("invalid_grant", "platform"),
    "resource_not_allowed": ("invalid_grant", "administrator"),
    "scope_not_allowed": ("invalid_scope", "administrator"),
    "actor_token_unsupported": ("invalid_request", "client"),
    "dpop_unsupported": ("invalid_request", "client"),
    "client_auth_required": ("invalid_client", "client"),
    "client_mismatch": ("invalid_grant", "client"),
    "client_not_allowed": ("access_denied", "administrator"),
    "resource_mismatch": ("invalid_grant", "client"),
}
# scope_not_allowed is invalid_scope for a request-scope mismatch and access_denied
# when the policy intersection is empty; the vectors name the error per case.

CONFIG_ERRORS = ["tenant_required", "issuer_invalid", "keys_missing", "alg_forbidden", "policy_missing",
                 "policy_invalid", "issuer_ambiguous", "verifier_invalid"]

CASES: list[dict[str, Any]] = []


def verifier(**over: Any) -> dict[str, Any]:
    v: dict[str, Any] = {
        "issuer": g.AS,
        "resources": [g.RESOURCE, RES2],
        "require_resource": False,
        "single_use": True,
        "clock_skew": 30,
        "max_lifetime": 300,
        "key_cache_ttl": 300,
        "key_refetch_interval": 30,
    }
    v.update(over)
    return v


def reg(**over: Any) -> dict[str, Any]:
    r: dict[str, Any] = {"id": "corp", "issuer": IDP, "jwks": g.jwks(RS, K1), "policy": {}}
    for k, v in over.items():
        if v is None:
            r.pop(k, None)
        else:
            r[k] = v
    return r


def claims(**over: Any) -> dict[str, Any]:
    c: dict[str, Any] = {
        "iss": IDP,
        "sub": USER,
        "aud": g.AS,
        "client_id": CLIENT,
        "jti": "9f1c6a2e-4b7d-4e0a-8c3f-2d5b7e9a1c40",
        "iat": g.NOW - 10,
        "exp": g.NOW + 290,
        "resource": g.RESOURCE,
        "scope": "tickets:read comments:write",
        "email": "pat@corp.example",
    }
    for k, v in over.items():
        if k.endswith("_"):
            k = k[:-1]
        if v is None:
            c.pop(k, None)
        else:
            c[k] = v
    return c


def header(key: dict[str, Any] = RS, **over: Any) -> dict[str, Any]:
    h: dict[str, Any] = {"typ": IDJAG_TYP, "alg": key["alg"], "kid": key["kid"]}
    for k, v in over.items():
        if v is None:
            h.pop(k, None)
        else:
            h[k] = v
    return h


def tok(c: dict[str, Any] | None = None, key: dict[str, Any] = RS, **hdr: Any) -> str:
    return compact(header(key, **hdr), c if c is not None else claims(), key)


def ok(*, subject: str = USER, tenant: str | None = None, client_id: str = CLIENT,
       scope: str = "tickets:read comments:write", resources: list[str] | None = None,
       issuer: str = IDP, **extra: Any) -> dict[str, Any]:
    e: dict[str, Any] = {
        "ok": True,
        "user": {"issuer": issuer, "tenant": tenant, "subject": subject},
        "client_id": client_id,
        "scope": scope,
        "resources": [g.RESOURCE] if resources is None else resources,
    }
    e.update(extra)
    return e


def fail(reason: str, error: str | None = None) -> dict[str, Any]:
    return {"ok": False, "error": error or REASONS[reason][0], "reason": reason}


def step(assertion: str, expect: dict[str, Any], *, now: int = g.NOW, client_id: str | None = CLIENT,
         resource: str | None = None, scope: str | None = None, actor_token: bool = False,
         dpop: bool = False) -> dict[str, Any]:
    request: dict[str, Any] = {"assertion": assertion, "client_id": client_id}
    if resource is not None:
        request["resource"] = resource
    if scope is not None:
        request["scope"] = scope
    if actor_token:
        request["actor_token"] = True
    if dpop:
        request["dpop"] = True
    return {"now": now, "request": request, "expect": expect}


def case(id: str, description: str, steps: list[dict[str, Any]] | dict[str, Any], *,
         tags: tuple[str, ...] = (), registrations: list[dict[str, Any]] | None = None,
         verifier_: dict[str, Any] | None = None, http: dict[str, Any] | None = None,
         replay_store: str | None = None) -> None:
    if isinstance(steps, dict):
        steps = [steps]
    for s in steps:
        e = s["expect"]
        if not e["ok"]:
            assert e["reason"] in REASONS, e["reason"]
    c: dict[str, Any] = {
        "id": id,
        "description": description,
        "tags": list(tags),
        "verifier": verifier_ or verifier(),
        "registrations": registrations if registrations is not None else [reg()],
        "http": http or {},
        "steps": steps,
    }
    if replay_store is not None:
        c["replay_store"] = replay_store
    if any(x["id"] == id for x in CASES):
        raise SystemExit(f"duplicate idjag case id {id}")
    CASES.append(c)


def config_case(id: str, description: str, registrations: list[dict[str, Any]], error: str, *,
                verifier_: dict[str, Any] | None = None) -> None:
    assert error in CONFIG_ERRORS
    CASES.append({"id": id, "description": description, "tags": ["config"],
                  "verifier": verifier_ or verifier(), "registrations": registrations, "http": {},
                  "expect_config_error": error})


def build_cases() -> None:
    good = tok()

    # ---- acceptance ---------------------------------------------------------
    case("accept-rs256", "An RS256 ID-JAG from a registered IdP, presented by the client it names.",
         step(good, ok()), tags=("accept",))
    case("accept-es256", "ES256 is accepted by default too.", step(tok(key=K1), ok()), tags=("accept",))
    case("accept-typ-media-type", "typ application/oauth-id-jag+jwt, upper case, is the same type.",
         step(tok(typ="Application/OAUTH-ID-JAG+JWT"), ok()), tags=("accept", "typ"))
    case("accept-aud-array", "aud as a one-element array.", step(tok(claims(aud=[g.AS])), ok()),
         tags=("accept", "aud"))
    case("accept-resource-array", "resource as an array: the granted audience is the whole array.",
         step(tok(claims(resource=[g.RESOURCE, RES2])), ok(resources=[g.RESOURCE, RES2])),
         tags=("accept", "resource"))
    case("accept-request-resource-narrows", "A resource parameter picks one of the grant's resources.",
         step(tok(claims(resource=[g.RESOURCE, RES2])), ok(resources=[RES2]), resource=RES2),
         tags=("accept", "resource"))
    case("accept-no-resource", "No resource claim and none requested: empty audience, the AS picks.",
         step(tok(claims(resource=None)), ok(resources=[])), tags=("accept", "resource"))
    case("accept-no-resource-claim-request-governed",
         "No resource claim; a requested resource this RAS governs is granted.",
         step(tok(claims(resource=None)), ok(resources=[RES2]), resource=RES2), tags=("accept", "resource"))
    case("accept-scope-policy-intersection", "Granted scope is the grant's scope within the policy's.",
         step(good, ok(scope="tickets:read")),
         registrations=[reg(policy={"scopes": ["tickets:read", "files:read"]})], tags=("accept", "scope"))
    case("accept-request-scope-narrows", "A scope parameter narrows the grant's scope.",
         step(good, ok(scope="comments:write"), scope="comments:write"), tags=("accept", "scope"))
    case("accept-default-scope", "No scope claim: the policy's default_scope.",
         step(tok(claims(scope=None)), ok(scope="tickets:read")),
         registrations=[reg(policy={"scopes": ["tickets:read"], "default_scope": "tickets:read"})],
         tags=("accept", "scope"))
    case("accept-no-scope", "No scope claim and no default: empty scope.",
         step(tok(claims(scope=None)), ok(scope="")), tags=("accept", "scope"))
    case("accept-multi-tenant", "A multi-tenant IdP registration pinned to one tenant.",
         step(tok(claims(iss=IDP_MT, tenant="t-acme")), ok(issuer=IDP_MT, tenant="t-acme")),
         registrations=[reg(issuer=IDP_MT, multi_tenant=True, tenant="t-acme")], tags=("accept", "tenant"))
    case("tenant-claim-single-tenant", "A tenant claim means a multi-tenant issuer: a registration not marked "
         "multi_tenant refuses it, so users of different tenants are never merged.",
         step(tok(claims(tenant="whatever")), fail("tenant_unknown")), tags=("tenant",))
    case("accept-trusted-email", "email and aud_sub are returned only when the registration trusts them.",
         step(tok(claims(aud_sub="u-77")), ok(email="pat@corp.example", email_verified=False, aud_sub="u-77")),
         registrations=[reg(trust_email=True, trust_aud_sub=True)], tags=("accept", "subject"))
    case("accept-email-verified", "email_verified is returned with a trusted email.",
         step(tok(claims(email_verified=True)), ok(email="pat@corp.example", email_verified=True)),
         registrations=[reg(trust_email=True)], tags=("accept", "subject"))
    case("accept-email-unverified", "A trusted email without email_verified reports false.",
         step(good, ok(email="pat@corp.example", email_verified=False)),
         registrations=[reg(trust_email=True)], tags=("accept", "subject"))
    case("email-verified-string", "email_verified must be a boolean.",
         step(tok(claims(email_verified="true")), fail("claim_invalid")), tags=("claims",))
    case("accept-untrusted-email", "Untrusted email and aud_sub are not returned.",
         step(tok(claims(aud_sub="u-77")), ok()), tags=("accept", "subject"))
    case("accept-aud-tenant", "aud_tenant listed in the registration.",
         step(tok(claims(aud_tenant="ras-tenant-1")), ok()),
         registrations=[reg(aud_tenants=["ras-tenant-1"])], tags=("accept", "aud_tenant"))
    case("accept-passthrough-claims", "act, authorization_details, sub_id, amr are verified types and passed through.",
         step(tok(claims(act={"sub": "agent-9"}, authorization_details=[{"type": "x"}],
                         sub_id={"format": "opaque", "id": "x"}, amr=["pwd"])),
              ok(claims={"act": {"sub": "agent-9"}, "authorization_details": [{"type": "x"}]})),
         tags=("accept",))
    case("accept-policy-trusted-email", "A policy matching a trusted, verified email.",
         step(tok(claims(email_verified=True)), ok(email="pat@corp.example", email_verified=True)),
         registrations=[reg(trust_email=True, policy={"claims": {"email": ["pat@corp.example"]}})],
         tags=("accept", "policy"))
    case("accept-client-policy", "A client on the registration's allow-list.",
         step(good, ok()), registrations=[reg(policy={"clients": [CLIENT]})], tags=("accept", "client"))
    case("accept-subject-policy", "A subject_prefix policy that matches.",
         step(good, ok()), registrations=[reg(policy={"subject_prefix": "00u"})], tags=("accept", "policy"))
    case("accept-discovery-oauth", "Keys via RFC 8414 discovery (the draft's SHOULD).",
         step(good, ok()), registrations=[reg(jwks=None, discovery="oauth")],
         http={IDP + "/.well-known/oauth-authorization-server": [g.resp({"issuer": IDP, "jwks_uri": IDP_JWKS})],
               IDP_JWKS: [g.resp(g.jwks(RS))]}, tags=("accept", "keys"))
    lo, lo_jwks = "http://127.0.0.1:8443", "http://localhost:8443/jwks"
    case("accept-loopback-issuer-opt-in", "allow_loopback admits an http loopback IdP issuer (development).",
         step(tok(claims(iss=lo)), ok(issuer=lo)), registrations=[reg(issuer=lo)],
         verifier_=verifier(allow_loopback=True), tags=("accept", "loopback"))
    case("accept-loopback-jwks-uri-opt-in", "allow_loopback admits an http loopback jwks_uri.",
         step(tok(claims(iss=lo)), ok(issuer=lo)), registrations=[reg(issuer=lo, jwks=None, jwks_uri=lo_jwks)],
         verifier_=verifier(allow_loopback=True), http={lo_jwks: [g.resp(g.jwks(RS))]}, tags=("accept", "loopback"))
    case("accept-loopback-discovery-opt-in", "allow_loopback admits RFC 8414 discovery on an http loopback issuer.",
         step(tok(claims(iss=lo)), ok(issuer=lo)), registrations=[reg(issuer=lo, jwks=None, discovery="oauth")],
         verifier_=verifier(allow_loopback=True),
         http={lo + "/.well-known/oauth-authorization-server": [g.resp({"issuer": lo, "jwks_uri": lo + "/jwks"})],
               lo + "/jwks": [g.resp(g.jwks(RS))]}, tags=("accept", "loopback"))
    case("accept-nbf", "nbf in the past is fine.", step(tok(claims(nbf=g.NOW - 5)), ok()), tags=("accept", "time"))

    # ---- replay ---------------------------------------------------------------
    case("replay", "The same ID-JAG twice: the second is a replay.",
         [step(good, ok()), step(good, fail("replay"))], tags=("replay",))
    case("replay-off", "single_use false accepts a resubmitted ID-JAG (draft §4.4.4).",
         [step(good, ok()), step(good, ok())], verifier_=verifier(single_use=False), tags=("replay",))
    case("replay-store-down", "Replay store failure fails closed.", step(good, fail("replay_unavailable")),
         replay_store="failing", tags=("replay",))
    case("replay-not-consumed-on-failure", "A refused request does not consume the jti.",
         [step(good, fail("client_mismatch"), client_id=OTHER_CLIENT), step(good, ok())], tags=("replay",))

    # ---- step 0: request ------------------------------------------------------------
    case("actor-token", "actor_token is not supported, decided before the assertion is read.",
         step("not-a-jwt", fail("actor_token_unsupported"), actor_token=True), tags=("request",))
    case("dpop", "A DPoP header is not supported yet.", step(good, fail("dpop_unsupported"), dpop=True),
         tags=("request",))
    case("no-client-auth", "No client authentication and no sender constraint: invalid_client.",
         step(good, fail("client_auth_required"), client_id=None), tags=("request", "client"))
    case("no-client-auth-before-malformed", "Missing client authentication is reported before a malformed grant.",
         step("x.y", fail("client_auth_required"), client_id=None), tags=("request", "order"))
    case("actor-token-before-client-auth", "actor_token is checked before client authentication.",
         step(good, fail("actor_token_unsupported"), client_id=None, actor_token=True), tags=("request", "order"))

    # ---- header -------------------------------------------------------------------
    case("malformed", "Not a JWS.", step("a.b", fail("malformed")), tags=("malformed",))
    case("malformed-jwk-header", "A jwk header is refused like in WAG.",
         step(tok(jwk=public_jwk(ATTACKER)), fail("malformed")), tags=("malformed",))
    case("typ-wag", "A WAG is not an ID-JAG.", step(tok(typ=g.WAG_TYP), fail("typ_invalid")), tags=("typ",))
    case("typ-jwt", "typ JWT (an ID token) is refused: no JWT exception for ID-JAG.",
         step(tok(typ="JWT"), fail("typ_invalid")), tags=("typ",))
    case("typ-absent", "typ absent is refused.", step(tok(typ=None), fail("typ_invalid")), tags=("typ",))
    case("typ-at-jwt", "An access token (at+jwt) is refused.", step(tok(typ="at+jwt"), fail("typ_invalid")),
         tags=("typ",))
    case("wag-token", "A real WAG presented to the ID-JAG verifier.", step(g.tok(), fail("typ_invalid")),
         tags=("typ",))
    case("alg-none", "alg none.", step(compact(header(alg="none"), claims(), RS, alg="RS256"), fail("alg_not_allowed")), tags=("alg",))
    case("alg-not-in-registration", "ES384 is supported but not in the registration's default list.",
         step(tok(key=K384), fail("alg_not_allowed")), registrations=[reg(jwks=g.jwks(RS, K384))], tags=("alg",))
    case("crit", "Any crit header.", step(tok(crit=["exp"]), fail("crit_unsupported")), tags=("header",))

    # ---- issuer and tenant ---------------------------------------------------------
    case("iss-missing", "No iss.", step(tok(claims(iss=None)), fail("claim_missing")), tags=("issuer",))
    case("issuer-unknown", "An IdP nobody registered.", step(tok(claims(iss="https://evil.example")),
                                                              fail("issuer_unknown")), tags=("issuer",))
    case("tenant-missing", "A multi-tenant registration needs the tenant claim.",
         step(tok(claims(iss=IDP_MT)), fail("tenant_unknown")),
         registrations=[reg(issuer=IDP_MT, multi_tenant=True, tenant="t-acme")], tags=("tenant",))
    case("tenant-other", "Another tenant of a multi-tenant IdP.",
         step(tok(claims(iss=IDP_MT, tenant="t-evil")), fail("tenant_unknown")),
         registrations=[reg(issuer=IDP_MT, multi_tenant=True, tenant="t-acme")], tags=("tenant",))
    case("tenant-two-pins", "Two tenants of one IdP, each its own registration; the right one matches.",
         step(tok(claims(iss=IDP_MT, tenant="t-beta")), ok(issuer=IDP_MT, tenant="t-beta")),
         registrations=[reg(id="acme", issuer=IDP_MT, multi_tenant=True, tenant="t-acme"),
                        reg(id="beta", issuer=IDP_MT, multi_tenant=True, tenant="t-beta")],
         tags=("tenant", "accept"))

    # ---- keys and signature ----------------------------------------------------------
    case("signature-invalid", "Signed by another key under the registered kid.",
         step(compact(header(K1), claims(), ATTACKER), fail("signature_invalid")), tags=("sig",))
    case("key-not-found", "Unknown kid.", step(tok(kid="nope"), fail("key_not_found")), tags=("keys",))

    # ---- claims ---------------------------------------------------------------------------
    case("client-id-missing", "client_id is required.", step(tok(claims(client_id=None)), fail("claim_missing")),
         tags=("claims",))
    case("client-id-number", "client_id must be a string.", step(tok(claims(client_id=7)), fail("claim_invalid")),
         tags=("claims",))
    case("client-id-empty", "client_id must not be empty.", step(tok(claims(client_id="")), fail("claim_invalid")),
         tags=("claims",))
    case("sub-missing", "sub is required.", step(tok(claims(sub=None)), fail("claim_missing")), tags=("claims",))
    case("jti-missing", "jti is required.", step(tok(claims(jti=None)), fail("claim_missing")), tags=("claims",))
    case("sub-before-client-id", "Claim order: sub before client_id.",
         step(tok(claims(sub=None, client_id=None)), fail("claim_missing")), tags=("claims", "order"))
    case("resource-number", "resource must be a string or an array of strings.",
         step(tok(claims(resource=3)), fail("claim_invalid")), tags=("claims", "resource"))
    case("resource-empty-array", "resource must not be an empty array.",
         step(tok(claims(resource=[])), fail("claim_invalid")), tags=("claims", "resource"))
    case("resource-duplicates", "resource array entries must be unique.",
         step(tok(claims(resource=[g.RESOURCE, g.RESOURCE])), fail("claim_invalid")), tags=("claims", "resource"))
    case("resource-empty-string", "resource must not be an empty string.",
         step(tok(claims(resource="")), fail("claim_invalid")), tags=("claims", "resource"))
    case("scope-number", "scope must be a string.", step(tok(claims(scope=1)), fail("claim_invalid")),
         tags=("claims",))
    case("email-number", "email must be a string.", step(tok(claims(email=1)), fail("claim_invalid")),
         tags=("claims",))
    case("tenant-number", "tenant must be a string (multi-tenant registration: no match).",
         step(tok(claims(iss=IDP_MT, tenant=1)), fail("tenant_unknown")),
         registrations=[reg(issuer=IDP_MT, multi_tenant=True, tenant="t-acme")], tags=("tenant",))
    case("act-string", "act must be an object.", step(tok(claims(act="agent")), fail("claim_invalid")),
         tags=("claims",))
    case("exp-before-iat", "exp <= iat.", step(tok(claims(exp=g.NOW - 10)), fail("claim_invalid")),
         tags=("claims",))
    case("cnf", "cnf (DPoP or mTLS binding) is not supported yet.",
         step(tok(claims(cnf={"jkt": "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"})), fail("cnf_unsupported")),
         tags=("cnf",))

    # ---- aud and time -------------------------------------------------------------------------
    case("aud-other-ras", "An ID-JAG for another RAS (§9.4).",
         step(tok(claims(aud="https://other-ras.example.net")), fail("aud_mismatch")), tags=("aud",))
    case("aud-token-endpoint", "The token endpoint is not an accepted audience for ID-JAG.",
         step(tok(claims(aud=g.TOKEN_ENDPOINT)), fail("aud_mismatch")), tags=("aud",))
    case("aud-array-two", "aud with two elements.", step(tok(claims(aud=[g.AS, RES_OTHER])), fail("aud_mismatch")),
         tags=("aud",))
    case("expired", "Expired beyond the skew.", step(tok(claims(iat=g.NOW - 400, exp=g.NOW - 100)), fail("expired")),
         tags=("time",))
    case("not-yet-valid", "iat in the future.", step(tok(claims(iat=g.NOW + 100, exp=g.NOW + 300)),
                                                      fail("not_yet_valid")), tags=("time",))
    case("lifetime", "Lifetime over 300 s.", step(tok(claims(iat=g.NOW - 10, exp=g.NOW + 291)),
                                                  fail("lifetime_exceeded")), tags=("time",))
    case("lifetime-registration", "A registration may allow longer grants.",
         step(tok(claims(iat=g.NOW - 10, exp=g.NOW + 590)), ok()),
         registrations=[reg(max_lifetime=600)], tags=("time", "accept"))
    case("aud-tenant-unexpected", "aud_tenant when the registration lists none.",
         step(tok(claims(aud_tenant="ras-tenant-1")), fail("aud_tenant_invalid")), tags=("aud_tenant",))

    # ---- client binding and policy --------------------------------------------------------------
    case("client-mismatch", "The authenticated client is not the one the ID-JAG names (§4.4.1).",
         step(good, fail("client_mismatch"), client_id=OTHER_CLIENT), tags=("client",))
    case("client-not-allowed", "The client is not on the registration's allow-list.",
         step(tok(claims(client_id=OTHER_CLIENT)), fail("client_not_allowed"), client_id=OTHER_CLIENT),
         registrations=[reg(policy={"clients": [CLIENT]})], tags=("client", "policy"))
    case("subject-not-allowed", "A subject outside the policy.", step(good, fail("agent_not_allowed")),
         registrations=[reg(policy={"subjects": ["00uOTHER"]})], tags=("policy",))
    case("expired-before-client-mismatch", "Time is checked before the client binding.",
         step(tok(claims(iat=g.NOW - 400, exp=g.NOW - 100)), fail("expired"), client_id=OTHER_CLIENT),
         tags=("order",))
    case("client-mismatch-before-policy", "Client binding before policy.",
         step(good, fail("client_mismatch"), client_id=OTHER_CLIENT),
         registrations=[reg(policy={"subjects": ["00uOTHER"]})], tags=("order",))

    # ---- resource ---------------------------------------------------------------------------------
    case("resource-not-governed", "A resource this RAS does not govern: invalid_grant, not invalid_target (§4.4.3).",
         step(tok(claims(resource=RES_OTHER)), fail("resource_not_allowed")), tags=("resource",))
    case("resource-one-of-two-not-governed", "Every listed resource must be governed.",
         step(tok(claims(resource=[g.RESOURCE, RES_OTHER])), fail("resource_not_allowed")), tags=("resource",))
    case("resource-required", "require_resource and no resource claim.",
         step(tok(claims(resource=None)), fail("resource_missing")),
         verifier_=verifier(require_resource=True), tags=("resource",))
    case("resource-request-not-in-grant", "A resource parameter outside the grant's resources.",
         step(good, fail("resource_mismatch"), resource=RES2), tags=("resource",))
    case("resource-request-not-governed", "No resource claim; a requested resource this RAS does not govern.",
         step(tok(claims(resource=None)), fail("resource_mismatch"), resource=RES_OTHER), tags=("resource",))

    # ---- scope ------------------------------------------------------------------------------------
    case("scope-request-outside-grant", "Requested scope the grant does not carry: invalid_scope.",
         step(good, fail("scope_not_allowed"), scope="admin"), tags=("scope",))
    case("scope-request-outside-policy", "Requested scope the policy does not allow: invalid_scope.",
         step(good, fail("scope_not_allowed"), scope="comments:write"),
         registrations=[reg(policy={"scopes": ["tickets:read"]})], tags=("scope",))
    case("scope-request-without-grant-scope", "No scope claim and no default: a requested scope was never authorized.",
         step(tok(claims(scope=None)), fail("scope_not_allowed"), scope="admin"), tags=("scope",))
    case("scope-request-within-default", "No scope claim: a requested scope within default_scope.",
         step(tok(claims(scope=None)), ok(scope="tickets:read"), scope="tickets:read"),
         registrations=[reg(policy={"scopes": ["tickets:read", "files:read"], "default_scope": "tickets:read"})],
         tags=("scope", "accept"))
    case("scope-request-outside-default", "No scope claim: a requested scope outside default_scope.",
         step(tok(claims(scope=None)), fail("scope_not_allowed"), scope="files:read"),
         registrations=[reg(policy={"scopes": ["tickets:read", "files:read"], "default_scope": "tickets:read"})],
         tags=("scope",))
    case("scope-policy-empty-intersection", "None of the grant's scopes is allowed: access_denied.",
         step(good, fail("scope_not_allowed", "access_denied")),
         registrations=[reg(policy={"scopes": ["files:read"]})], tags=("scope",))

    # ---- configuration -------------------------------------------------------------------------------
    config_case("config-multi-tenant-unpinned", "multi_tenant without a tenant pin.",
                [reg(multi_tenant=True)], "tenant_required")
    config_case("config-issuer-http", "Issuer must be https.", [reg(issuer="http://idp.example.com")],
                "issuer_invalid")
    config_case("config-no-keys", "No key source.", [reg(jwks=None)], "keys_missing")
    config_case("config-alg-hs256", "HMAC is never allowed.", [reg(algorithms=["HS256"])], "alg_forbidden")
    config_case("config-policy-missing", "A policy is required (it may be empty).", [reg(policy=None)],
                "policy_missing")
    config_case("config-clients-string", "clients must be a list.", [reg(policy={"clients": CLIENT})],
                "policy_invalid")
    config_case("config-trust-email-string", "trust_email must be a boolean.", [reg(trust_email="yes")],
                "policy_invalid")
    config_case("config-default-scope-outside", "default_scope must be within scopes.",
                [reg(policy={"scopes": ["a"], "default_scope": "b"})], "policy_invalid")
    config_case("config-tenant-single-tenant", "A tenant pin without multi_tenant.",
                [reg(tenant="t-acme")], "policy_invalid")
    config_case("config-policy-email-untrusted", "A policy may match email only when the registration trusts it.",
                [reg(policy={"claims": {"email": ["pat@corp.example"]}})], "policy_invalid")
    config_case("config-policy-aud-sub-untrusted", "A policy may match aud_sub only when the registration trusts it.",
                [reg(policy={"claims": {"aud_sub": ["u-77"]}})], "policy_invalid")
    config_case("config-policy-email-verified", "email_verified is a boolean and cannot be a policy claim.",
                [reg(trust_email=True, policy={"claims": {"email_verified": ["true"]}})], "policy_invalid")
    config_case("config-scopes-empty", "An empty scopes list.", [reg(policy={"scopes": []})], "policy_invalid")
    config_case("config-claims-empty-list", "A policy claim with no allowed values.",
                [reg(policy={"claims": {"groups": []}})], "policy_invalid")
    config_case("config-loopback-issuer-default", "An http loopback issuer is refused by default.",
                [reg(issuer="http://127.0.0.1:8443")], "issuer_invalid")
    config_case("config-loopback-jwks-uri-default", "An http loopback jwks_uri is refused by default.",
                [reg(jwks=None, jwks_uri="http://localhost:8443/jwks")], "keys_missing")
    config_case("config-loopback-opt-in-public-http", "allow_loopback does not admit a non-loopback http issuer.",
                [reg(issuer="http://idp.example.com")], "issuer_invalid", verifier_=verifier(allow_loopback=True))
    config_case("config-loopback-opt-in-public-http-jwks", "allow_loopback does not admit a non-loopback http jwks_uri.",
                [reg(jwks=None, jwks_uri="http://idp.example.com/jwks")], "keys_missing",
                verifier_=verifier(allow_loopback=True))
    config_case("config-loopback-lookalike", "Only the exact loopback hosts: 127.0.0.1.nip.io is not loopback.",
                [reg(issuer="http://127.0.0.1.nip.io")], "issuer_invalid", verifier_=verifier(allow_loopback=True))
    config_case("config-allow-loopback-string", "allow_loopback must be a boolean.", [reg()], "verifier_invalid",
                verifier_=verifier(allow_loopback="yes"))
    config_case("config-ambiguous", "Two unpinned registrations for one issuer.",
                [reg(id="a"), reg(id="b")], "issuer_ambiguous")
    config_case("config-ambiguous-same-tenant", "Two registrations pinning the same tenant.",
                [reg(id="a", issuer=IDP_MT, multi_tenant=True, tenant="t"),
                 reg(id="b", issuer=IDP_MT, multi_tenant=True, tenant="t")], "issuer_ambiguous")
    config_case("config-resources-missing", "The verifier must list the resources it governs.",
                [reg()], "verifier_invalid", verifier_=verifier(resources=None))
    config_case("config-resources-empty", "An empty resources list.", [reg()], "verifier_invalid",
                verifier_=verifier(resources=[]))
    config_case("config-single-use-string", "single_use must be a boolean.", [reg()], "verifier_invalid",
                verifier_=verifier(single_use="no"))
    config_case("config-token-endpoint", "token_endpoint is not an ID-JAG verifier setting.", [reg()],
                "verifier_invalid", verifier_=verifier(token_endpoint=g.TOKEN_ENDPOINT))


def dispatch_cases() -> list[dict[str, Any]]:
    out = []

    def d(id: str, token: str, expect: str) -> None:
        out.append({"id": id, "assertion": token, "expect": expect})

    d("idjag", tok(), "idjag")
    d("idjag-media-type", tok(typ="application/oauth-id-jag+jwt"), "idjag")
    d("wag", g.tok(), "wag")
    d("wag-jwt", g.tok(typ="JWT"), "wag")
    d("wag-absent", g.tok(typ=None), "wag")
    d("at-jwt", tok(typ="at+jwt"), "none")
    d("typ-number", tok(typ=1), "none")
    d("not-a-jws", "abc", "none")
    return out


def sign_cases() -> list[dict[str, Any]]:
    base = {"key": RS["kid"], "issuer": IDP, "subject": USER, "audience": g.AS, "client_id": CLIENT,
            "now": g.NOW, "jti": "sign-1"}
    out = []

    def s(id: str, desc: str, over: dict[str, Any], expect: dict[str, Any]) -> None:
        inp = dict(base)
        for k, v in over.items():
            if v is None:
                inp.pop(k, None)
            else:
                inp[k] = v
        out.append({"id": id, "description": desc, "input": inp, "expect": expect})

    def signed(inp_over: dict[str, Any], claims_: dict[str, Any], key: dict[str, Any] = RS) -> dict[str, Any]:
        return {"token": compact({"typ": IDJAG_TYP, "alg": key["alg"], "kid": key["kid"]}, claims_, key)}

    c0 = {"iss": IDP, "sub": USER, "aud": g.AS, "client_id": CLIENT, "jti": "sign-1", "iat": g.NOW,
          "exp": g.NOW + 300}
    s("sign-minimal", "Minimal ID-JAG; default ttl 300 s.", {}, signed({}, c0))
    c1 = dict(c0, exp=g.NOW + 120, scope="tickets:read", resource=g.RESOURCE, tenant="t-acme", email="pat@corp.example")
    s("sign-full", "With scope, resource, tenant and email.",
      {"ttl": 120, "scope": "tickets:read", "resource": g.RESOURCE, "tenant": "t-acme",
       "email": "pat@corp.example"}, signed({}, c1))
    c2 = dict(c0, resource=[g.RESOURCE, RES2])
    s("sign-resource-array", "resource as an array.", {"resource": [g.RESOURCE, RES2]}, signed({}, c2))
    c3 = dict(c0)
    s("sign-es256", "ES256 key.", {"key": K1["kid"]},
      {"token": compact({"typ": IDJAG_TYP, "alg": "ES256", "kid": K1["kid"]}, c3, K1)})
    bad = {"error": "invalid_argument"}
    s("sign-ttl-zero", "ttl must be positive.", {"ttl": 0}, bad)
    s("sign-ttl-long", "ttl at most 3600 s.", {"ttl": 3601}, bad)
    s("sign-issuer-http", "Issuer must be https.", {"issuer": "http://idp.example.com"}, bad)
    s("sign-empty-subject", "Subject must not be empty.", {"subject": ""}, bad)
    s("sign-empty-client", "client_id must not be empty.", {"client_id": ""}, bad)
    s("sign-claims-override", "claims may not override a named claim.", {"claims": {"client_id": "x"}}, bad)
    s("sign-claims-cnf", "claims may not add cnf.", {"claims": {"cnf": {"jkt": "x"}}}, bad)
    return out


def metadata_cases() -> list[dict[str, Any]]:
    j = g.JWT_BEARER
    return [
        {"id": "profiles-idjag", "description": "ID-JAG only: no 'none' auth method is added (clients authenticate).",
         "input": {"issuer": g.AS, "token_endpoint": g.TOKEN_ENDPOINT, "profiles": ["idjag"]},
         "expect": {"issuer": g.AS, "token_endpoint": g.TOKEN_ENDPOINT, "grant_types_supported": [j],
                    "authorization_grant_profiles_supported": [IDJAG_PROFILE]}},
        {"id": "profiles-both", "description": "WAG and ID-JAG together.",
         "input": {"issuer": g.AS, "token_endpoint": g.TOKEN_ENDPOINT, "profiles": ["wag", "idjag"]},
         "expect": {"issuer": g.AS, "token_endpoint": g.TOKEN_ENDPOINT, "grant_types_supported": [j],
                    "authorization_grant_profiles_supported": [g.WAG_PROFILE, IDJAG_PROFILE],
                    "token_endpoint_auth_methods_supported": ["none"]}},
        {"id": "profiles-cimd", "description": "CIMD support adds client_id_metadata_document_supported.",
         "input": {"issuer": g.AS, "token_endpoint": g.TOKEN_ENDPOINT, "profiles": ["idjag"], "cimd": True,
                   "base": {"token_endpoint_auth_methods_supported": ["private_key_jwt"]}},
         "expect": {"issuer": g.AS, "token_endpoint": g.TOKEN_ENDPOINT, "grant_types_supported": [j],
                    "authorization_grant_profiles_supported": [IDJAG_PROFILE],
                    "token_endpoint_auth_methods_supported": ["private_key_jwt"],
                    "client_id_metadata_document_supported": True}},
        {"id": "profiles-unknown", "description": "An unknown profile name is an error.",
         "input": {"issuer": g.AS, "token_endpoint": g.TOKEN_ENDPOINT, "profiles": ["saml"]},
         "expect": {"error": "invalid_argument"}},
        {"id": "profiles-empty", "description": "At least one profile.",
         "input": {"issuer": g.AS, "token_endpoint": g.TOKEN_ENDPOINT, "profiles": []},
         "expect": {"error": "invalid_argument"}},
    ]


def render() -> dict[str, Any]:
    CASES.clear()
    build_cases()
    return {
        "format": g.FORMAT,
        "spec": SPEC,
        "generated_by": "spec/generator/generate.py (do not edit by hand)",
        "keys": "spec/keys/test-keys.json",
        "reasons": {k: {"error": e, "actor": a} for k, (e, a) in REASONS.items()},
        "config_errors": CONFIG_ERRORS,
        "cases": copy.deepcopy(CASES),
        "dispatch": dispatch_cases(),
        "sign": sign_cases(),
        "metadata": metadata_cases(),
    }
