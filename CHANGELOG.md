# Changelog

Each `## X.Y.Z` section is the top of that version's GitHub release notes: the release workflow puts it above GitHub's generated list of pull requests, and refuses to release a version without a section here. Collect changes under `## Unreleased

## Unreleased

## 0.3.1

**oauth-wag** verifies and signs Workload Authorization Grants (WAG), and accepts ID-JAG grants and CIMD clients, in Python, TypeScript, Rust and Go. 0.3.1 adds a development-only option for local test identity providers; nothing changes unless you turn it on.

| Language | Install |
|---|---|
| Python 3.10+ | `pip install oauth-wag==0.3.1` |
| TypeScript / JavaScript (Node, Deno, Bun, edge) | `npm install oauth-wag@0.3.1` |
| Rust | `cargo add oauth-wag@0.3.1` |
| Go 1.26+ | `go get github.com/cB-Sigma/oauth-wag/go@v0.3.1` |

New:

* ID-JAG: the verifier setting `allow_loopback` (**development only**, off by default; D-I7) admits mock IdPs at `http://localhost`, `http://127.0.0.1` or `http://[::1]` as registration issuers, `jwks_uri` and discovery, and lets the default key fetchers GET them over http (Python `allow_loopback`, TypeScript `allowLoopback`, Rust `IdJagVerifierConfig::allow_loopback` and `ReqwestFetcher::loopback`, Go `Options.AllowLoopbackHTTP` and `keys.RemoteOptions.AllowLoopbackHTTP`). Every other http URL is still refused; loopback requests never go through a proxy.

Fixed:

* Go: a flaky CIMD test (its fake server answered before reading the request).

Breaking (Rust only): `IdJagVerifierConfig` has a new public field, so struct literals need `..` or the field.

## 0.3.0

**oauth-wag** now accepts three ways for an authorization server to admit callers it has never registered: **WAG** (an agent as itself), **ID-JAG** (a client acting for a person, vouched for by the person's enterprise identity provider) and **CIMD** (a client identified by the URL of its metadata document). See [WAG, ID-JAG or CIMD?](https://cb-sigma.github.io/oauth-wag/guides/choosing/).

| Language | Install |
|---|---|
| Python 3.10+ | `pip install oauth-wag==0.3.0` |
| TypeScript / JavaScript (Node, Deno, Bun, edge) | `npm install oauth-wag@0.3.0` |
| Rust | `cargo add oauth-wag@0.3.0` |
| Go 1.26+ | `go get github.com/cB-Sigma/oauth-wag/go@v0.3.0` |

All four pass the same language-neutral [test vectors](https://github.com/cB-Sigma/oauth-wag/tree/v0.3.0/spec) for WAG, ID-JAG and CIMD.

New:

* **ID-JAG** (draft-ietf-oauth-identity-assertion-authz-grant-06, an OAuth WG draft): `oauth_wag.idjag`, `oauth-wag/idjag`, `oauth_wag::idjag`, `.../go/idjag`. Verify at a resource authorization server with `check` / `consume` / `verify`; client authentication is required and bound to the grant's `client_id`; tenant, resource and scope rules; a test signer; typ-only dispatch between WAG and ID-JAG; `authorization_grant_profiles_supported` metadata. Contract: [docs/design-idjag.md](https://github.com/cB-Sigma/oauth-wag/blob/v0.3.0/docs/design-idjag.md).
* **CIMD** (draft-ietf-oauth-client-id-metadata-document-03, an OAuth WG draft): `oauth_wag.cimd`, `oauth-wag/cimd`, `oauth_wag::cimd`, `.../go/cimd`. client_id URL checks; an SSRF-safe fetcher (every resolved address checked against RFC 6890 and pinned, no proxy, no redirects, no compression, byte cap, hard deadline; Node-only in TypeScript, behind the `reqwest` feature in Rust); document validation; bounded caching with single-flight fetches; `private_key_jwt` client authentication with key revocation, returning whether the client actually authenticated. Contract: [docs/design-cimd.md](https://github.com/cB-Sigma/oauth-wag/blob/v0.3.0/docs/design-cimd.md).
* Go: a `metadata` package.

Each new module had at least two independent security reviews; their findings are fixed and covered by vectors or regression tests.

Fixed:

* Go: keys carrying the registered `x5t#S256` member were skipped.
* Scope splitting is linear time in every language (a very long `scope` parameter was quadratic).
* TypeScript: the in-memory replay store no longer scans on every insert when full; key refreshes have a deadline for injected fetchers.
* Docs: WAG is described as an individual Internet-Draft at the IETF, not as being standardised.

Breaking:

* Rust: `Actor` is `#[non_exhaustive]` with a `Client` variant; `WagError` fields are private (use the accessors).
* TypeScript: `WagError.reason` covers WAG, ID-JAG and CIMD reasons.

## 0.2.0

**oauth-wag**: libraries to accept (verify) and issue (sign) Workload Authorization Grants (WAG), the OAuth jwt-bearer profile that gives each AI agent its own short-lived identity at your authorization server, with no per-agent client registration.

| Language | Install |
|---|---|
| Python 3.10+ | `pip install oauth-wag==0.2.0` |
| TypeScript / JavaScript (Node, Deno, Bun, edge) | `npm install oauth-wag@0.2.0` |
| Rust | `cargo add oauth-wag@0.2.0` |
| Go 1.26+ | `go get github.com/cB-Sigma/oauth-wag/go@v0.2.0` |

All four implement one contract and pass the same 298 language-neutral [test vectors](https://github.com/cB-Sigma/oauth-wag/tree/v0.2.0/spec), so they accept and refuse exactly the same grants, with the same reason codes.

Docs and quick starts: https://cb-sigma.github.io/oauth-wag/

Changes since 0.1.0: none to the libraries' behaviour or API. Release notes now come from this changelog.

## 0.1.0

First release: Python, TypeScript, Rust and Go libraries, the shared test vectors and the design contract.
