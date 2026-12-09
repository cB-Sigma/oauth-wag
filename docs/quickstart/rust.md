# Rust

```toml
[dependencies]
oauth-wag = { version = "0.1", features = ["reqwest", "redis"] }
```

Crypto on `ring`, no `unsafe`, runtime-agnostic async API. The `reqwest`
feature adds HTTPS key fetching (rustls; no redirects, 5 s timeout, 1 MiB cap);
`redis` adds a shared replay store.

## Verify grants

```rust
use oauth_wag::{KeySourceConfig, Policy, Registration, Verifier, VerifierConfig, VerifyRequest};

let verifier = Verifier::builder(VerifierConfig { require_resource: true, ..VerifierConfig::new("https://auth.example.com") })
    .registration(Registration::new(
        "acme-agents",
        "https://agents.acme.example",
        KeySourceConfig::DiscoveryOpenid,
        Policy { subject_prefix: Some("agent/".into()), scopes: Some(vec!["tickets:read".into()]), ..Default::default() },
    ))
    .replay_store(std::sync::Arc::new(oauth_wag::RedisReplayStore::new(redis_conn)))
    .build()?;

let grant = verifier.verify(assertion, VerifyRequest { resource: Some(resource), scope, ..Default::default() }).await?;
// grant.agent = AgentKey { issuer, tenant, subject }, grant.scope, grant.claims
```

Registrations can also be loaded from the JSON shape the test vectors use:
`.registration_json(&serde_json::json!({...}))` with `VerifierConfig::from_json(...)`.
Claude Tag: `Registration::claude_tag("org_...", policy)`.

## Issue grants

```rust
let key = oauth_wag::SigningKey::from_jwk(&private_jwk, None)?;
let grant = oauth_wag::sign(&key, &oauth_wag::SignOptions {
    issuer: "https://agents.acme.example".into(),
    subject: "agent/7f3d9as3".into(),
    audience: "https://auth.example.com".into(),
    ..Default::default()
})?;
```

`SigningKey::generate` creates ES256, ES384 and EdDSA keys; RSA keys can be
loaded from a JWK but not generated.
