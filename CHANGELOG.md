# Changelog

Each `## X.Y.Z` section is the top of that version's GitHub release notes: the release workflow puts it above GitHub's generated list of pull requests, and refuses to release a version without a section here. Collect changes under `## Unreleased` and rename it when releasing.

## Unreleased

Go: a key carrying the registered `x5t#S256` member was skipped (the member list spelled it `x5t#s256`, so the exact-name check treated it as a case variant); such keys are usable again. `verifySignature` also checks that the key fits the algorithm.

Vectors: `key-with-x5t-s256` and `jwks-duplicate-member-last-wins` (300 cases). The Python test harness now serves raw `body` responses, which it had been ignoring.

Docs: WAG is described as an individual Internet-Draft at the IETF (draft-carleton-workload-authz-grant), not as being standardised; the draft itself says it has no formal standing.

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
