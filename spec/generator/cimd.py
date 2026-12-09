"""CIMD vectors (spec/vectors/cimd.json): docs/design-cimd.md in executable form.

Imported by generate.py; reuses its keys, constants and JOSE helpers.
"""

from __future__ import annotations

import json
from typing import Any

import generate as g
from jose import compact, public_jwk

SPEC = "draft-ietf-oauth-client-id-metadata-document-03"
CLIENT = "https://app.example.com/oauth/client.json"
CLIENT_JWKS = "https://app.example.com/oauth/jwks.json"
ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
CK, CK2, ATTACKER, RS = g.K2, g.K1, g.ATTACKER, g.RS

REASONS: dict[str, tuple[str, str]] = {
    "client_id_invalid": ("invalid_client", "client"),
    "client_host_not_allowed": ("invalid_client", "administrator"),
    "client_id_confusable": ("invalid_client", "client"),
    "client_metadata_unavailable": ("invalid_client", "client"),
    "client_metadata_invalid": ("invalid_client", "client"),
    "client_id_mismatch": ("invalid_client", "client"),
    "client_auth_method_unsupported": ("invalid_client", "client"),
    "client_grant_types_unsupported": ("invalid_client", "client"),
    "client_auth_unexpected": ("invalid_client", "client"),
    "client_assertion_invalid": ("invalid_client", "client"),
    "client_assertion_replay": ("invalid_client", "client"),
    "replay_unavailable": ("temporarily_unavailable", "server"),
    "keys_unavailable": ("temporarily_unavailable", "server"),
}


def settings(**over: Any) -> dict[str, Any]:
    s: dict[str, Any] = {
        "issuer": g.AS,
        "token_endpoint": g.TOKEN_ENDPOINT,
        "trusted_identifiers": [],
        "allow_query": False,
        "auth_methods": ["private_key_jwt", "none"],
        "grant_types": ["authorization_code", "refresh_token", g.JWT_BEARER],
        "response_types": ["code"],
        "max_document_bytes": 5120,
        "min_cache_ttl": 300,
        "max_cache_ttl": 86400,
        "min_fetch_interval": 10,
        "max_entries": 10000,
        "max_jwks_bytes": 16384,
        "clock_skew": 30,
        "max_assertion_lifetime": 300,
        "allow_loopback": False,
    }
    for k, v in over.items():
        if v is None:
            s.pop(k, None)
        else:
            s[k] = v
    return s


# --------------------------------------------------------------------------- client_id URLs


def client_id_cases() -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []

    def c(url: str, expect: str, desc: str, **s_over: Any) -> None:
        e: dict[str, Any] = {"url": url, "description": desc, "expect": expect}
        if s_over:
            e["settings"] = settings(**s_over)
        out.append(e)

    c(CLIENT, "ok", "Typical client_id URL.")
    c("https://app.example.com/c", "ok", "Short path.")
    c("https://app.example.com:8443/client", "ok", "A port is allowed (§3).")
    c("https://app.example.com/a/b/client.json", "ok", "Deeper path.")
    c("https://xn--bcher-kva.example/client", "ok", "A punycode host.")
    c("https://app.example.com/client%20one", "ok", "Percent-encoding in the path.")
    c("http://app.example.com/client", "client_id_invalid", "http is refused.")
    c("HTTPS://app.example.com/client", "client_id_invalid", "The scheme must be literal lower-case https.")
    c("https://app.example.com", "client_id_invalid", "A path is required.")
    c("https://app.example.com/", "client_id_invalid", "A path of / is refused (§3).")
    c("https://user@app.example.com/client", "client_id_invalid", "No userinfo.")
    c("https://user:pw@app.example.com/client", "client_id_invalid", "No userinfo with a password.")
    c("https://app.example.com/a/./client", "client_id_invalid", "No single-dot segment.")
    c("https://app.example.com/a/../client", "client_id_invalid", "No double-dot segment.")
    c("https://app.example.com/a/%2e%2E/client", "client_id_invalid", "No percent-encoded dot segments.")
    c("https://app.example.com/a/%2E/client", "client_id_invalid", "No percent-encoded single dot.")
    c("https://app.example.com/..", "client_id_invalid", "A trailing double-dot segment.")
    c("https://app.example.com/a/..b/client", "ok", "'..b' is not a dot segment.")
    c("https://app.example.com/client#frag", "client_id_invalid", "No fragment.")
    c("https://app.example.com/client#", "client_id_invalid", "No empty fragment either.")
    c("https://app.example.com/client?x=1", "client_id_invalid", "A query is refused by default (§3 SHOULD NOT).")
    c("https://app.example.com/client?x=1", "ok", "allow_query permits a query.", allow_query=True)
    c("https://app.example.com:99999/client", "client_id_invalid", "Port out of range.")
    c("https:///client", "client_id_invalid", "No host.")
    c("https://localhost/client", "client_id_invalid", "localhost is refused.")
    c("https://api.localhost/client", "client_id_invalid", "*.localhost is refused.")
    c("https://127.0.0.1/client", "client_id_invalid", "A loopback IP literal.")
    c("https://10.1.2.3/client", "client_id_invalid", "A private IPv4 literal.")
    c("https://169.254.169.254/latest", "client_id_invalid", "Cloud metadata address.")
    c("https://[::1]/client", "client_id_invalid", "IPv6 loopback literal.")
    c("https://[fd00::1]/client", "client_id_invalid", "IPv6 unique-local literal.")
    c("https://[::ffff:10.0.0.1]/client", "client_id_invalid", "IPv4-mapped private address.")
    c("https://93.184.215.14/client", "ok", "A public IPv4 literal.")
    c("https://127.1/client", "client_id_invalid", "Short IPv4 spelling (127.0.0.1).")
    c("https://2130706433/client", "client_id_invalid", "Decimal IPv4 spelling.")
    c("https://0x7f.1/client", "client_id_invalid", "Hex IPv4 spelling.")
    c("https://0177.0.0.1/client", "client_id_invalid", "Octal IPv4 spelling.")
    c("https://010.0.0.1/client", "client_id_invalid", "A leading zero (parsed as octal by URL parsers).")
    c("https://8.8.8.08/client", "client_id_invalid", "A leading zero in the last part.")
    c("https://0/client", "client_id_invalid", "The number 0.")
    c("https://app.example.123/client", "client_id_invalid", "A numeric last label that is not a dotted quad.")
    c("https://8.8.8.8/client", "ok", "A canonical public dotted quad.")
    c("https://[2606:2800:21f:cb07:6820:80da:af6b:8b2c]/client", "ok", "A public IPv6 literal.")
    c("http://localhost:3000/client", "ok", "allow_loopback permits http on localhost (development only).",
      allow_loopback=True)
    c("http://127.0.0.1:3000/client", "ok", "allow_loopback permits http on 127.0.0.1.", allow_loopback=True)
    c("http://app.example.com/client", "client_id_invalid", "allow_loopback does not permit http elsewhere.",
      allow_loopback=True)
    c("https://10.0.0.1/client", "client_id_invalid", "allow_loopback does not permit private addresses.",
      allow_loopback=True)
    c("https://app.example.com/client", "ok", "Host on the allow-list.", allowed_hosts=["app.example.com"])
    c("https://evil.example.com/client", "client_host_not_allowed", "Host not on the allow-list.",
      allowed_hosts=["app.example.com"])
    c("https://a.b.example.org/client", "ok", "Wildcard covers any subdomain depth.",
      allowed_hosts=["*.example.org"])
    c("https://example.org/client", "client_host_not_allowed", "Wildcard does not cover the apex.",
      allowed_hosts=["*.example.org"])
    c("https://badexample.org/client", "client_host_not_allowed", "Wildcard matches on a label boundary.",
      allowed_hosts=["*.example.org"])
    c("https://App.Example.com/client", "ok", "Host comparison for the allow-list ignores case.",
      allowed_hosts=["app.example.com"])
    c(g.AS + "/client", "ok", "Same host as the AS is fine.")
    c(g.TOKEN_ENDPOINT, "client_id_confusable", "Equal to the AS's token endpoint (§10.1).")
    c("https://rs.example.com/api", "client_id_confusable", "Equal to a trusted resource server identifier (§10.1).",
      trusted_identifiers=["https://rs.example.com/api"])
    c("https://as.example.com/x", "client_id_confusable", "Equal to the AS issuer when the issuer has a path.",
      issuer="https://as.example.com/x")
    return out


# --------------------------------------------------------------------------- special-use addresses


def special_use_cases() -> list[dict[str, Any]]:
    special = ["0.0.0.0", "0.1.2.3", "10.0.0.1", "100.64.0.1", "100.127.255.255", "127.0.0.1", "127.255.255.254",
               "169.254.169.254", "172.16.0.1", "172.31.255.255", "192.0.0.8", "192.0.2.1", "192.88.99.1",
               "192.168.1.1", "198.18.0.1", "198.19.255.255", "198.51.100.7", "203.0.113.9", "224.0.0.1",
               "239.255.255.250", "240.0.0.1", "255.255.255.255",
               "::", "::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "64:ff9b::a00:1", "64:ff9b:1::1", "100::1",
               "::127.0.0.1", "::a00:1", "::ffff:0:7f00:1", "2001::1", "2001:1ff::1", "2001:db8::1", "2002::1", "3fff::1", "5f00::1", "fc00::1", "fdff::1",
               "fe80::1", "febf::1", "fec0::1", "feff::1", "ff02::1"]
    public = ["1.1.1.1", "8.8.8.8", "93.184.215.14", "100.63.255.255", "100.128.0.0", "172.15.255.255",
              "172.32.0.0", "192.0.1.1", "192.169.0.1", "198.17.255.255", "198.20.0.0", "223.255.255.255",
              "::ffff:8.8.8.8", "2001:200::1", "2001:4860:4860::8888", "2606:4700:4700::1111", "2a00:1450::1"]
    return [{"ip": ip, "special": True} for ip in special] + [{"ip": ip, "special": False} for ip in public]


# --------------------------------------------------------------------------- documents


def doc(**over: Any) -> dict[str, Any]:
    d: dict[str, Any] = {
        "client_id": CLIENT,
        "client_name": "Example App",
        "client_uri": "https://app.example.com",
        "redirect_uris": ["https://app.example.com/callback"],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_methods_supported": ["private_key_jwt"],
        "jwks": {"keys": [public_jwk(CK)]},
    }
    for k, v in over.items():
        if v is None:
            d.pop(k, None)
        else:
            d[k] = v
    return d


def document_cases() -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []

    def c(id: str, desc: str, body: Any, expect: dict[str, Any], *, client_id: str = CLIENT,
          **s_over: Any) -> None:
        text = body if isinstance(body, str) else json.dumps(body)
        e: dict[str, Any] = {"id": id, "description": desc, "client_id": client_id, "body": text, "expect": expect}
        if s_over:
            e["settings"] = settings(**s_over)
        out.append(e)

    def good(auth: str = "private_key_jwt", grants: list[str] | None = None, responses: list[str] | None = None,
             **extra: Any) -> dict[str, Any]:
        e: dict[str, Any] = {"ok": True, "client_id": CLIENT, "auth_method": auth,
                             "grant_types": grants if grants is not None else ["authorization_code", "refresh_token"],
                             "response_types": responses if responses is not None else ["code"]}
        e.update(extra)
        return e

    def bad(reason: str) -> dict[str, Any]:
        return {"ok": False, "reason": reason, "error": REASONS[reason][0]}

    c("doc-private-key-jwt", "A document with inline keys and private_key_jwt.", doc(),
      good(redirect_uris=["https://app.example.com/callback"]))
    c("doc-none", "A public client: none, no keys needed.",
      doc(token_endpoint_auth_methods_supported=["none"], jwks=None), good("none"))
    c("doc-default-none", "No auth method declared: none (§5-5), never client_secret_basic.",
      doc(token_endpoint_auth_methods_supported=None, jwks=None), good("none"))
    c("doc-singular-method", "Only the singular token_endpoint_auth_method (§5-3).",
      doc(token_endpoint_auth_methods_supported=None, token_endpoint_auth_method="private_key_jwt"), good())
    c("doc-both-methods", "Both present; the singular is in the array.",
      doc(token_endpoint_auth_methods_supported=["none", "private_key_jwt"], token_endpoint_auth_method="none"),
      good())
    c("doc-both-methods-inconsistent", "Both present; the singular is not in the array (§5-4).",
      doc(token_endpoint_auth_methods_supported=["private_key_jwt"], token_endpoint_auth_method="none"),
      bad("client_metadata_invalid"))
    c("doc-as-preference", "The AS's preference order picks among the client's methods.",
      doc(token_endpoint_auth_methods_supported=["none", "private_key_jwt"]), good("none"),
      auth_methods=["none", "private_key_jwt"])
    c("doc-unknown-method-ignored", "Unsupported methods are ignored when one is supported (§5-8).",
      doc(token_endpoint_auth_methods_supported=["tls_client_auth", "private_key_jwt"]), good())
    c("doc-no-common-method", "No method in common (§5-9).",
      doc(token_endpoint_auth_methods_supported=["tls_client_auth"]), bad("client_auth_method_unsupported"))
    c("doc-none-not-supported", "A public client at an AS that requires private_key_jwt.",
      doc(token_endpoint_auth_methods_supported=None, jwks=None), bad("client_auth_method_unsupported"),
      auth_methods=["private_key_jwt"])
    c("doc-jwks-uri", "Keys by jwks_uri.", doc(jwks=None, jwks_uri=CLIENT_JWKS), good(jwks_uri=CLIENT_JWKS))
    c("doc-redirect-loopback", "A loopback http redirect URI is fine.",
      doc(redirect_uris=["http://127.0.0.1/callback"]), good(redirect_uris=["http://127.0.0.1/callback"]))
    c("doc-grant-intersection", "Grant types are intersected with the AS's.",
      doc(grant_types=["authorization_code", "client_credentials", g.JWT_BEARER]),
      good(grants=["authorization_code", g.JWT_BEARER]))
    c("doc-grant-default", "Absent grant_types and response_types use RFC 7591 defaults.",
      doc(grant_types=None, response_types=None), good(grants=["authorization_code"]))
    c("doc-extra-members", "Unknown members are kept and ignored.", doc(software_id="x", contacts=["a@b.example"]),
      good())

    c("doc-not-json", "Not JSON.", "<html>", bad("client_metadata_invalid"))
    c("doc-array", "A JSON array, not an object.", "[]", bad("client_metadata_invalid"))
    c("doc-duplicate-member", "Duplicate member names are refused (D-C1).",
      json.dumps(doc())[:-1] + ', "client_id": "' + CLIENT + '"}', bad("client_metadata_invalid"))
    c("doc-bom", "A UTF-8 byte order mark is refused.", "﻿" + json.dumps(doc()), bad("client_metadata_invalid"))
    c("doc-too-large", "Over max_document_bytes.", doc(client_name="x" * 5200), bad("client_metadata_invalid"))
    c("doc-size-limit-raised", "A larger limit when configured.", doc(client_name="x" * 5200), good(),
      max_document_bytes=8192)
    c("doc-client-id-missing", "client_id is required.", doc(client_id=None), bad("client_id_mismatch"))
    c("doc-client-id-other", "client_id must equal the fetched URL.",
      doc(client_id="https://app.example.com/other.json"), bad("client_id_mismatch"))
    c("doc-client-id-trailing-slash", "Simple string comparison: no normalisation.",
      doc(client_id=CLIENT + "/"), bad("client_id_mismatch"))
    c("doc-client-id-default-port", "Simple string comparison: :443 differs (§3-4).",
      doc(client_id="https://app.example.com:443/oauth/client.json"), bad("client_id_mismatch"))
    c("doc-client-id-number", "client_id must be a string.", doc(client_id=1), bad("client_id_mismatch"))
    c("doc-client-secret", "client_secret is forbidden (§4.1).", doc(client_secret="s3cret"),
      bad("client_metadata_invalid"))
    c("doc-client-secret-expires", "client_secret_expires_at is forbidden.", doc(client_secret_expires_at=0),
      bad("client_metadata_invalid"))
    c("doc-secret-method", "A shared-secret auth method is forbidden even next to a valid one.",
      doc(token_endpoint_auth_methods_supported=["client_secret_basic", "private_key_jwt"]),
      bad("client_metadata_invalid"))
    c("doc-secret-method-singular", "client_secret_jwt as the singular method.",
      doc(token_endpoint_auth_methods_supported=None, token_endpoint_auth_method="client_secret_jwt"),
      bad("client_metadata_invalid"))
    c("doc-methods-string", "token_endpoint_auth_methods_supported must be an array.",
      doc(token_endpoint_auth_methods_supported="private_key_jwt"), bad("client_metadata_invalid"))
    c("doc-jwks-and-uri", "jwks and jwks_uri together (§4.1).", doc(jwks_uri=CLIENT_JWKS),
      bad("client_metadata_invalid"))
    c("doc-private-key", "Private key material in jwks (§4.1).", doc(jwks={"keys": [CK]}),
      bad("client_metadata_invalid"))
    c("doc-jwks-not-object", "jwks must be an object with keys.", doc(jwks=[public_jwk(CK)]),
      bad("client_metadata_invalid"))
    c("doc-jwks-uri-http", "jwks_uri must be https.", doc(jwks=None, jwks_uri="http://app.example.com/jwks"),
      bad("client_metadata_invalid"))
    c("doc-jwks-uri-private-ip", "jwks_uri on a special-use address.",
      doc(jwks=None, jwks_uri="https://10.0.0.5/jwks"), bad("client_metadata_invalid"))
    c("doc-jwks-uri-localhost", "jwks_uri on localhost.", doc(jwks=None, jwks_uri="https://localhost/jwks"),
      bad("client_metadata_invalid"))
    c("doc-jwks-uri-host-not-allowed", "allowed_hosts also restricts jwks_uri.",
      doc(jwks=None, jwks_uri="https://internal.corp.example/jwks"), bad("client_metadata_invalid"),
      allowed_hosts=["app.example.com"])
    c("doc-jwks-uri-host-allowed", "jwks_uri on an allowed host.", doc(jwks=None, jwks_uri=CLIENT_JWKS),
      good(jwks_uri=CLIENT_JWKS), allowed_hosts=["app.example.com"])
    c("doc-pkjwt-no-keys", "private_key_jwt without jwks or jwks_uri (§5-11).", doc(jwks=None),
      bad("client_metadata_invalid"))
    c("doc-redirect-uris-string", "redirect_uris must be an array.", doc(redirect_uris="https://app.example.com/cb"),
      bad("client_metadata_invalid"))
    c("doc-redirect-uri-fragment", "A redirect URI with a fragment.",
      doc(redirect_uris=["https://app.example.com/cb#x"]), bad("client_metadata_invalid"))
    c("doc-redirect-uri-relative", "A relative redirect URI.", doc(redirect_uris=["/cb"]),
      bad("client_metadata_invalid"))
    c("doc-redirect-javascript", "A javascript: redirect URI.", doc(redirect_uris=["javascript:alert(1)//"]),
      bad("client_metadata_invalid"))
    c("doc-redirect-data", "A data: redirect URI.", doc(redirect_uris=["data:text/html,x"]),
      bad("client_metadata_invalid"))
    c("doc-redirect-http-public", "http is only for loopback redirect URIs.",
      doc(redirect_uris=["http://app.example.com/cb"]), bad("client_metadata_invalid"))
    c("doc-redirect-private-scheme", "A private-use scheme for native apps (RFC 8252 §7.1).",
      doc(redirect_uris=["com.example.app:/oauth/cb"]), good(redirect_uris=["com.example.app:/oauth/cb"]))
    c("doc-redirect-localhost", "http on localhost is a loopback redirect URI.",
      doc(redirect_uris=["http://localhost:8080/cb"]), good(redirect_uris=["http://localhost:8080/cb"]))
    c("doc-grant-types-number", "grant_types must be an array of strings.", doc(grant_types=[1]),
      bad("client_metadata_invalid"))
    c("doc-no-common-grant", "No grant type in common (§6-2).", doc(grant_types=["client_credentials"]),
      bad("client_grant_types_unsupported"))
    c("doc-no-common-response", "No response type in common (§6-2).", doc(response_types=["token"]),
      bad("client_grant_types_unsupported"))
    return out


def redirect_cases() -> list[dict[str, Any]]:
    uris = ["https://app.example.com/callback", "http://127.0.0.1/cb", "http://[::1]/cb", "http://localhost:8080/cb"]
    out = []

    def r(uri: str, match: bool, desc: str) -> None:
        out.append({"redirect_uris": uris, "uri": uri, "match": match, "description": desc})

    r("https://app.example.com/callback", True, "Exact match.")
    r("https://app.example.com/callback/", False, "No trailing-slash normalisation.")
    r("https://APP.example.com/callback", False, "Simple string comparison.")
    r("https://app.example.com/callback?x=1", False, "No added query.")
    r("http://127.0.0.1:53121/cb", True, "Loopback IPv4: any port (RFC 9700 §4.1.3).")
    r("http://[::1]:4000/cb", True, "Loopback IPv6: any port.")
    r("http://127.0.0.1:53121/other", False, "Loopback: the path still matches exactly.")
    r("http://localhost:8080/cb", True, "localhost is not a loopback IP: exact match only.")
    r("http://localhost:9090/cb", False, "localhost on another port does not match.")
    r("https://127.0.0.1:53121/cb", False, "The port exception is for http loopback only.")
    return out


# --------------------------------------------------------------------------- caching


def cache_cases() -> list[dict[str, Any]]:
    out = []

    def c(headers: dict[str, str], ttl: int, desc: str) -> None:
        out.append({"headers": headers, "ttl": ttl, "description": desc})

    c({}, 300, "No Cache-Control: the minimum (§6.2).")
    c({"cache-control": "max-age=3600"}, 3600, "max-age within bounds.")
    c({"cache-control": "public, max-age=60"}, 300, "Below the minimum is raised.")
    c({"cache-control": "max-age=999999"}, 86400, "Above the maximum is lowered.")
    c({"cache-control": "no-store"}, 300, "no-store still gets the minimum (D-C3).")
    c({"cache-control": "no-cache, max-age=3600"}, 300, "no-cache wins over max-age.")
    c({"cache-control": "private, max-age=3600"}, 300, "private is treated like no-cache.")
    c({"cache-control": "max-age=0"}, 300, "max-age=0.")
    c({"cache-control": "Max-Age=7200"}, 7200, "Directive names are case-insensitive.")
    c({"cache-control": "max-age=\"7200\""}, 7200, "A quoted value.")
    c({"cache-control": "max-age=abc"}, 300, "An invalid value is ignored.")
    c({"cache-control": "s-maxage=7200"}, 300, "s-maxage is for shared caches and ignored.")
    c({"expires": "Thu, 01 Jan 2099 00:00:00 GMT"}, 300, "Expires is ignored (§6.2).")
    return out


# --------------------------------------------------------------------------- client authentication


def client_assertion_cases() -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    meta_pk = {"client_id": CLIENT, "auth_method": "private_key_jwt", "jwks": {"keys": [public_jwk(CK)]}}
    meta_none = {"client_id": CLIENT, "auth_method": "none"}
    meta_uri = {"client_id": CLIENT, "auth_method": "private_key_jwt", "jwks_uri": CLIENT_JWKS}

    def cl(**over: Any) -> dict[str, Any]:
        c: dict[str, Any] = {"iss": CLIENT, "sub": CLIENT, "aud": g.AS, "jti": "ca-1", "iat": g.NOW - 5,
                             "exp": g.NOW + 55}
        for k, v in over.items():
            if v is None:
                c.pop(k, None)
            else:
                c[k] = v
        return c

    def hdr(key: dict[str, Any] = CK, **over: Any) -> dict[str, Any]:
        h: dict[str, Any] = {"typ": "client-authentication+jwt", "alg": key["alg"], "kid": key["kid"]}
        for k, v in over.items():
            if v is None:
                h.pop(k, None)
            else:
                h[k] = v
        return h

    def a(c: dict[str, Any] | None = None, key: dict[str, Any] = CK, **h: Any) -> str:
        return compact(hdr(key, **h), c if c is not None else cl(), key)

    def form(assertion: str | None = None, **over: Any) -> dict[str, Any]:
        f: dict[str, Any] = {"client_id": CLIENT, "client_assertion_type": ASSERTION_TYPE,
                             "client_assertion": assertion if assertion is not None else a()}
        for k, v in over.items():
            if v is None:
                f.pop(k, None)
            else:
                f[k] = v
        return f

    def ok(authenticated: bool = True) -> dict[str, Any]:
        return {"ok": True, "client_id": CLIENT, "authenticated": authenticated}

    def bad(reason: str) -> dict[str, Any]:
        return {"ok": False, "reason": reason, "error": REASONS[reason][0]}

    def c(id: str, desc: str, steps: list[tuple[dict[str, Any], dict[str, Any]]], *,
          metadata: dict[str, Any] = meta_pk, http: dict[str, Any] | None = None, replay_store: str | None = None,
          **s_over: Any) -> None:
        e: dict[str, Any] = {"id": id, "description": desc, "settings": settings(**s_over), "metadata": metadata,
                             "http": http or {},
                             "steps": [{"now": g.NOW, "form": f, "expect": x} for f, x in steps]}
        if replay_store:
            e["replay_store"] = replay_store
        out.append(e)

    c("ca-ok", "A valid private_key_jwt assertion.", [(form(), ok())])
    c("ca-typ-jwt", "typ JWT is accepted for compatibility.", [(form(a(typ="JWT")), ok())])
    c("ca-typ-absent", "typ absent is accepted.", [(form(a(typ=None)), ok())])
    c("ca-aud-token-endpoint", "aud the token endpoint is refused (draft-ietf-oauth-rfc7523bis §4).",
      [(form(a(cl(aud=g.TOKEN_ENDPOINT))), bad("client_assertion_invalid"))])
    c("ca-aud-array", "aud as a one-element array holding the issuer (draft-ietf-oauth-rfc7523bis).",
      [(form(a(cl(aud=[g.AS]))), ok())])
    c("ca-aud-array-two", "aud with the issuer and another value.",
      [(form(a(cl(aud=[g.AS, "https://other.example"]))), bad("client_assertion_invalid"))])
    c("ca-aud-array-token-endpoint", "A one-element array holding the token endpoint.",
      [(form(a(cl(aud=[g.TOKEN_ENDPOINT]))), bad("client_assertion_invalid"))])
    c("ca-no-client-id-param", "The client_id form parameter is optional.", [(form(client_id=None), ok())])
    c("ca-no-iat", "iat is optional; exp within the lifetime bound.", [(form(a(cl(iat=None))), ok())])
    c("ca-jwks-uri", "Keys from the document's jwks_uri.", [(form(), ok())], metadata=meta_uri,
      http={CLIENT_JWKS: [g.resp({"keys": [public_jwk(CK)]})]})
    c("ca-replay", "A client assertion is single use.", [(form(), ok()), (form(), bad("client_assertion_replay"))])
    c("ca-replay-store-down", "Replay store failure fails closed.", [(form(), bad("replay_unavailable"))],
      replay_store="failing")
    c("ca-jwks-uri-down", "jwks_uri unreachable (5xx): transient.", [(form(), bad("keys_unavailable"))],
      metadata=meta_uri, http={CLIENT_JWKS: [{"status": 503}]})
    dup = {"keys": [public_jwk(CK), dict(public_jwk(CK2), kid=CK["kid"])]}
    c("ca-jwks-duplicate-kid", "Two keys with one kid: the set is invalid.", [(form(), bad("client_assertion_invalid"))],
      metadata=dict(meta_pk, jwks=dup))
    many = {"keys": [dict(public_jwk(CK2), kid=f"k{i}") for i in range(16)] + [public_jwk(CK)]}
    c("ca-jwks-too-many", "More than 16 keys: the set is invalid.", [(form(), bad("client_assertion_invalid"))],
      metadata=dict(meta_pk, jwks=many))
    c("ca-jwks-uri-duplicate-kid", "A fetched set with a duplicate kid: terminal.",
      [(form(), bad("client_assertion_invalid"))], metadata=meta_uri, http={CLIENT_JWKS: [g.resp(dup)]})
    c("ca-jwks-uri-404", "jwks_uri gone (404): terminal, the assertion is refused.",
      [(form(), bad("client_assertion_invalid"))], metadata=meta_uri, http={CLIENT_JWKS: [{"status": 404}]})
    c("ca-jwks-uri-empty", "An empty key set: no usable key, refused.",
      [(form(), bad("client_assertion_invalid"))], metadata=meta_uri, http={CLIENT_JWKS: [g.resp({"keys": []})]})

    c("ca-none-ok", "A public client sends no authentication: identified, but not authenticated.",
      [({"client_id": CLIENT}, ok(authenticated=False))], metadata=meta_none)
    c("ca-none-with-assertion", "A public client must not send a client assertion (§5-5).",
      [(form(), bad("client_auth_unexpected"))], metadata=meta_none)
    c("ca-none-with-secret", "A public client must not send a client secret.",
      [({"client_id": CLIENT, "client_secret": "x"}, bad("client_auth_unexpected"))], metadata=meta_none)
    c("ca-none-with-basic", "A public client must not send an Authorization header.",
      [({"client_id": CLIENT, "authorization": True}, bad("client_auth_unexpected"))], metadata=meta_none)
    c("ca-none-client-id-other", "The client_id parameter must be the document's.",
      [({"client_id": "https://other.example/c"}, bad("client_id_mismatch"))], metadata=meta_none)

    c("ca-missing", "private_key_jwt client without an assertion.",
      [({"client_id": CLIENT}, bad("client_assertion_invalid"))])
    c("ca-wrong-type", "Wrong client_assertion_type.",
      [(form(client_assertion_type="urn:ietf:params:oauth:client-assertion-type:saml2-bearer"),
        bad("client_assertion_invalid"))])
    c("ca-secret-too", "A client_secret next to the assertion.",
      [(form(client_secret="x"), bad("client_assertion_invalid"))])
    c("ca-malformed", "Not a JWS.", [(form("a.b.c"), bad("client_assertion_invalid"))])
    c("ca-typ-wag", "A WAG cannot be used as a client assertion.", [(form(a(typ="oauth-wag+jwt")),
                                                                      bad("client_assertion_invalid"))])
    c("ca-typ-idjag", "An ID-JAG cannot be used as a client assertion.", [(form(a(typ="oauth-id-jag+jwt")),
                                                                           bad("client_assertion_invalid"))])
    c("ca-typ-at", "An access token cannot be used as a client assertion.", [(form(a(typ="at+jwt")),
                                                                              bad("client_assertion_invalid"))])
    c("ca-alg-none", "alg none.", [(form(compact(hdr(alg="none"), cl(), CK, alg="ES256")),
                                    bad("client_assertion_invalid"))])
    c("ca-alg-hs256", "HMAC.", [(form(compact(hdr(alg="HS256"), cl(), CK, alg="ES256")),
                                 bad("client_assertion_invalid"))])
    c("ca-crit", "A crit header.", [(form(a(crit=["exp"])), bad("client_assertion_invalid"))])
    c("ca-jwk-header", "A jwk header (key from the assertion itself).",
      [(form(a(jwk=public_jwk(ATTACKER))), bad("client_assertion_invalid"))])
    c("ca-signature", "Signed by another key under the client's kid.",
      [(form(compact(hdr(), cl(), ATTACKER)), bad("client_assertion_invalid"))])
    c("ca-unknown-kid", "kid not in the document's keys.", [(form(a(kid="nope")), bad("client_assertion_invalid"))])
    c("ca-iss-other", "iss must be the client_id.", [(form(a(cl(iss="https://evil.example/c"))),
                                                      bad("client_assertion_invalid"))])
    c("ca-sub-other", "sub must be the client_id.", [(form(a(cl(sub="someone"))), bad("client_assertion_invalid"))])
    c("ca-client-id-param-other", "client_id parameter must equal the assertion's.",
      [(form(client_id="https://other.example/c"), bad("client_assertion_invalid"))])
    c("ca-aud-other", "aud another server.", [(form(a(cl(aud="https://other.example"))),
                                               bad("client_assertion_invalid"))])
    c("ca-aud-missing", "aud required.", [(form(a(cl(aud=None))), bad("client_assertion_invalid"))])
    c("ca-exp-missing", "exp required.", [(form(a(cl(exp=None))), bad("client_assertion_invalid"))])
    c("ca-expired", "Expired.", [(form(a(cl(iat=g.NOW - 200, exp=g.NOW - 60))), bad("client_assertion_invalid"))])
    c("ca-future-iat", "iat in the future.", [(form(a(cl(iat=g.NOW + 100, exp=g.NOW + 200))),
                                              bad("client_assertion_invalid"))])
    c("ca-nbf-future", "nbf in the future.", [(form(a(cl(nbf=g.NOW + 100))), bad("client_assertion_invalid"))])
    c("ca-lifetime", "Lifetime over 300 s.", [(form(a(cl(iat=g.NOW, exp=g.NOW + 301))),
                                               bad("client_assertion_invalid"))])
    c("ca-no-iat-far-exp", "Without iat, exp too far in the future.", [(form(a(cl(iat=None, exp=g.NOW + 400))),
                                                                         bad("client_assertion_invalid"))])
    c("ca-jti-missing", "jti required.", [(form(a(cl(jti=None))), bad("client_assertion_invalid"))])
    c("ca-jti-number", "jti must be a string.", [(form(a(cl(jti=7))), bad("client_assertion_invalid"))])
    return out


def assertion_replay_keys() -> list[dict[str, Any]]:
    import hashlib

    def n(s: str) -> bytes:
        b = s.encode()
        return str(len(b)).encode() + b":" + b + b","

    out = []
    for cid, jti in [(CLIENT, "ca-1"), ("https://a.example/c", "x:y"), ("https://a.example/é", "1")]:
        out.append({"client_id": cid, "jti": jti,
                    "key": "oauth-wag:client-assertion:" + hashlib.sha256(n(cid) + n(jti)).hexdigest()})
    return out


def render() -> dict[str, Any]:
    return {
        "format": g.FORMAT,
        "spec": SPEC,
        "generated_by": "spec/generator/generate.py (do not edit by hand)",
        "keys": "spec/keys/test-keys.json",
        "reasons": {k: {"error": e, "actor": a} for k, (e, a) in REASONS.items()},
        "default_settings": settings(),
        "client_id": client_id_cases(),
        "special_use": special_use_cases(),
        "documents": document_cases(),
        "redirect_uris": redirect_cases(),
        "cache": cache_cases(),
        "client_assertion": client_assertion_cases(),
        "client_assertion_replay_keys": assertion_replay_keys(),
    }
