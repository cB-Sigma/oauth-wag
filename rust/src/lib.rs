//! Verify and sign **Workload Authorization Grants (WAG)**: the OAuth jwt-bearer profile that
//! gives each AI agent its own short-lived identity at your authorization server. WAG is live in
//! Claude (public beta in Claude Tag, private beta in Claude Managed Agents) and is being standardised at the IETF as
//! [draft-carleton-workload-authz-grant](https://datatracker.ietf.org/doc/html/draft-carleton-workload-authz-grant).
//!
//! ```no_run
//! use oauth_wag::{KeySourceConfig, Policy, Registration, Verifier, VerifierConfig, VerifyRequest};
//!
//! # async fn run(assertion: &str) -> Result<(), Box<dyn std::error::Error>> {
//! let verifier = Verifier::builder(VerifierConfig::new("https://auth.example.com"))
//!     .registration(Registration::new(
//!         "acme-agents",
//!         "https://agents.acme.example",
//!         KeySourceConfig::DiscoveryOpenid,
//!         Policy { subject_prefix: Some("agent/".into()), scopes: Some(vec!["tickets:read".into()]), ..Default::default() },
//!     ))
//!     .build()?;
//! let grant = verifier.verify(assertion, VerifyRequest { resource: Some("https://mcp.example.com/mcp"), ..Default::default() }).await?;
//! println!("{:?} may use {}", grant.agent, grant.scope);
//! # Ok(()) }
//! ```
//!
//! Every oauth-wag language passes the same test vectors; the rules are in `docs/design.md`.
//! Enable the `reqwest` feature for HTTPS key fetching and `redis` for a shared replay store.

#![forbid(unsafe_code)]
#![warn(missing_debug_implementations)]

mod b64;
pub mod cimd;
mod config;
mod errors;
pub mod idjag;
mod jose;
mod json;
mod keys;
mod metadata;
mod replay;
mod sign;
mod verify;

pub use config::{
    policy_from_json, KeySourceConfig, Policy, PolicyCheck, Registration, TenantPin,
    CLAUDE_TAG_ISSUER, CLAUDE_TAG_JWKS_URI,
};
pub use errors::{Actor, ArgumentError, ConfigError, ConfigErrorCode, Profile, Reason, WagError};
pub use jose::{parse_jwks, PublicKey, SigningKey, SUPPORTED_ALGS};
#[cfg(feature = "reqwest")]
pub use keys::ReqwestFetcher;
pub use keys::{discovery_url, BoxFuture, Fetcher, HttpResponse, NoFetcher, MAX_DOCUMENT_BYTES};
pub use metadata::{
    authorization_server_metadata, authorization_server_metadata_for, protected_resource_metadata,
    IDJAG_GRANT_PROFILE, JWT_BEARER, WAG_GRANT_PROFILE, WAG_TOKEN_TYPE,
};
#[cfg(feature = "redis")]
pub use replay::RedisReplayStore;
pub use replay::{replay_key, MemoryReplayStore, ReplayStore};
pub use sign::{sign, SignOptions};
pub use verify::{
    AgentKey, VerifiedGrant, Verifier, VerifierBuilder, VerifierConfig, VerifyRequest,
};
