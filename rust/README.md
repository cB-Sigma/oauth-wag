# oauth-wag for Rust

Verify and sign **Workload Authorization Grants (WAG)**: the OAuth jwt-bearer
profile that gives each AI agent its own short-lived identity at your
authorization server, without registering each agent.

**Workload Authorization Grants are live in Claude today**
([announcement](https://claude.com/resources/articles/workload-authorization-grant)):
in public beta in
[Claude Tag](https://claude.com/docs/claude-tag/admins/federated-access/authorization-server),
and in private beta
([by request](https://claude.com/form/workload-authorization-grants)) in
[Claude Managed Agents](https://platform.claude.com/docs/en/managed-agents/accept-workload-authorization-grants),
hosted and self-hosted.
WAG is described in an individual Internet-Draft at the IETF,
[draft-carleton-workload-authz-grant](https://datatracker.ietf.org/doc/html/draft-carleton-workload-authz-grant),
co-authored by people from Anthropic, OpenAI, Okta, Ping Identity and Defakto.

- Crypto on [`ring`](https://crates.io/crates/ring); no `unsafe`.
- Same behaviour as the Python, TypeScript and Go libraries: every one passes the
  shared [test vectors](https://github.com/cB-Sigma/oauth-wag/tree/main/spec).
  Rules: [docs/design.md](https://github.com/cB-Sigma/oauth-wag/blob/main/docs/design.md).
- Runtime-agnostic async API. Optional features: `reqwest` (HTTPS key fetching,
  rustls) and `redis` (shared replay store).

```toml
[dependencies]
oauth-wag = { version = "0.1", features = ["reqwest", "redis"] }
```

## Accept grants

```rust,no_run
use oauth_wag::{KeySourceConfig, Policy, Registration, Verifier, VerifierConfig, VerifyRequest};

# async fn run(assertion: &str) -> Result<(), Box<dyn std::error::Error>> {
let verifier = Verifier::builder(VerifierConfig { require_resource: true, ..VerifierConfig::new("https://auth.example.com") })
    .registration(Registration::new(
        "acme-agents",
        "https://agents.acme.example",
        KeySourceConfig::DiscoveryOpenid,
        Policy {
            subject_prefix: Some("agent/".into()),
            scopes: Some(vec!["tickets:read".into()]),
            default_scope: Some("tickets:read".into()),
            ..Default::default()
        },
    ))
    .build()?;

match verifier.verify(assertion, VerifyRequest { resource: Some("https://mcp.example.com/mcp"), ..Default::default() }).await {
    Ok(grant) => println!("{:?} gets {}", grant.agent, grant.scope),
    Err(e) => println!("{} {}: {}", e.status_code(), e.error(), e.description()),
}
# Ok(()) }
```

`grant.agent` is `(issuer, tenant, subject)`: key agent records on it, never on
the subject alone. Every refusal is a `WagError` with a stable `reason`, the
OAuth `error` and the `actor` who has to fix it. Configuration problems come
back from `build()` as `ConfigError`.

Claude Tag (opt-in compatibility profile):
`Registration::claude_tag("org_01Hx7rQkPzT9sN3mVbJw2eYd", policy)`.

## Issue grants

```rust,no_run
use oauth_wag::{sign, SignOptions, SigningKey};

# fn run(private_jwk: &serde_json::Value) -> Result<(), Box<dyn std::error::Error>> {
let key = SigningKey::from_jwk(private_jwk, None)?;
let grant = sign(&key, &SignOptions {
    issuer: "https://agents.acme.example".into(),
    subject: "agent/7f3d9as3".into(),
    audience: "https://auth.example.com".into(),
    scope: Some("tickets:read".into()),
    ..Default::default()
})?;
# Ok(()) }
```

## Metadata

`authorization_server_metadata(issuer, token_endpoint, base)` and
`protected_resource_metadata(resource, servers, scopes, name)`.

## License

Apache-2.0.
