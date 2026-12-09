//! Identity Assertion JWT Authorization Grants (ID-JAG) at a resource authorization server.
//!
//! Implements `docs/design-idjag.md` (draft-ietf-oauth-identity-assertion-authz-grant-06, as
//! profiled by MCP Enterprise-Managed Authorization). An enterprise IdP signs an ID-JAG saying
//! "this client may act for this person at that authorization server"; the client presents it
//! at the token endpoint with client authentication:
//!
//! ```no_run
//! use oauth_wag::idjag::{IdJagRequest, IdJagVerifier, IdJagVerifierConfig};
//!
//! # async fn run(assertion: &str, authenticated_client: &str) -> Result<(), Box<dyn std::error::Error>> {
//! let verifier = IdJagVerifier::builder(IdJagVerifierConfig::new(
//!     "https://as.example.com",
//!     vec!["https://mcp.example.com/mcp".into()],
//! ))
//! .registration_json(&serde_json::json!({
//!     "id": "corp", "issuer": "https://idp.example.com", "discovery": "oauth", "policy": {}
//! }))
//! .build()?;
//! let grant = verifier
//!     .verify(assertion, &IdJagRequest { client_id: Some(authenticated_client), ..Default::default() })
//!     .await?;
//! println!("{:?} via {} for {:?}", grant.user, grant.client_id, grant.resources);
//! # Ok(()) }
//! ```
//!
//! The parser, key sources, clock rules, replay key and error model are WAG's; failures are
//! [`WagError`]s mapped with the ID-JAG reason table ([`Profile::IdJag`]). [`IdJagVerifier::check`]
//! verifies without spending the `jti`, [`IdJagVerifier::consume`] spends it, and
//! [`IdJagVerifier::verify`] does both.
//!
//! Development only: [`IdJagVerifierConfig::allow_loopback`] (JSON `allow_loopback`, off by
//! default, D-I7) admits mock IdPs at `http://localhost`, `http://127.0.0.1` or `http://[::1]`
//! (issuer, `jwks_uri` and discovery) and makes the default fetcher GET them over http. Every
//! other URL still needs https. Never enable it in production.

use crate::config::{
    algorithms_from_json, check_algorithms, check_issuer_url, check_key_source,
    check_unambiguous_pins, keys_from_json, str_list, KeySourceConfig, TenantPin,
};
use crate::errors::{ArgumentError, ConfigError, ConfigErrorCode as C, Profile, Reason, WagError};
use crate::jose::{encode_compact, is_supported_alg, parse_compact, PublicKey, SigningKey};
use crate::keys::{Fetcher, KeySource};
use crate::replay::{replay_key, MemoryReplayStore, ReplayStore};
use crate::verify::{
    check_aud_tenant, check_subject_policy, check_times, json_int, norm_typ, now_unix, num, req,
    req_num, req_str, split,
};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

pub use crate::metadata::IDJAG_GRANT_PROFILE;

/// The JWT `typ` of an ID-JAG.
pub const IDJAG_TYP: &str = "oauth-id-jag+jwt";
const WAG_TYP: &str = "oauth-wag+jwt";
const TENANT_CLAIM: &str = "tenant";
const DEFAULT_ALGORITHMS: &[&str] = &["RS256", "ES256"];
const DEFAULT_TTL: i64 = 300;

fn refuse(reason: Reason, detail: impl Into<String>) -> WagError {
    WagError::with_profile(Profile::IdJag, reason, detail)
}

/// Re-map an error from the shared WAG helpers to the ID-JAG table.
fn idjag(e: WagError) -> WagError {
    refuse(e.reason, e.detail)
}

// --------------------------------------------------------------------------- configuration

/// Which people and clients of a registration get which scopes.
///
/// Unlike WAG, an empty policy is valid: the IdP decided, the client is authenticated and the
/// person is named (design-idjag.md D-I4).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdJagPolicy {
    /// Allowed `client_id` values (exact); `None` = any authenticated client.
    pub clients: Option<Vec<String>>,
    /// Exact allow-list of `sub` values.
    pub subjects: Option<Vec<String>>,
    /// `sub` must start with this.
    pub subject_prefix: Option<String>,
    /// `{claim: allowed strings}`, as in WAG; no list may be empty. `email` needs
    /// `trust_email`, `aud_sub` needs `trust_aud_sub`; `email_verified` (a boolean) can never
    /// be named.
    pub claims: Option<BTreeMap<String, Vec<String>>>,
    /// Allowed scopes (not empty); granted scopes are intersected with it. `None` = no
    /// restriction.
    pub scopes: Option<Vec<String>>,
    /// Granted when the grant has no `scope` claim (must be within `scopes`).
    pub default_scope: Option<String>,
}

impl IdJagPolicy {
    /// Build from its JSON form (`policy_invalid` on unknown, `null` or mistyped fields).
    pub fn from_json(v: &Value) -> Result<IdJagPolicy, ConfigError> {
        let mut deferred = None;
        let p = Self::from_json_deferred(v, &mut deferred)?;
        match deferred {
            Some(e) => Err(e),
            None => Ok(p),
        }
    }

    /// Structural errors return at once; type errors are recorded in `deferred` so they are
    /// reported in contract order (after tenant_required ... policy_missing).
    fn from_json_deferred(
        v: &Value,
        deferred: &mut Option<ConfigError>,
    ) -> Result<IdJagPolicy, ConfigError> {
        let o = v
            .as_object()
            .ok_or_else(|| ConfigError::new(C::PolicyInvalid, "policy must be an object"))?;
        const KNOWN: &[&str] = &[
            "clients",
            "subjects",
            "subject_prefix",
            "claims",
            "scopes",
            "default_scope",
        ];
        if let Some(k) = o.keys().find(|k| !KNOWN.contains(&k.as_str())) {
            return Err(ConfigError::new(
                C::PolicyInvalid,
                format!("unknown policy field {k}"),
            ));
        }
        if o.values().any(Value::is_null) {
            return Err(ConfigError::new(
                C::PolicyInvalid,
                "policy fields must not be null",
            ));
        }
        let mut defer = |e: ConfigError| {
            if deferred.is_none() {
                *deferred = Some(e);
            }
        };
        let mut list = |k: &str| match o.get(k).map(|x| str_list(x, &format!("policy {k}"))) {
            None => None,
            Some(Ok(l)) => Some(l),
            Some(Err(e)) => {
                defer(e);
                None
            }
        };
        let clients = list("clients");
        let subjects = list("subjects");
        let scopes = list("scopes");
        let mut string = |k: &str| match o.get(k) {
            None => None,
            Some(Value::String(s)) => Some(s.clone()),
            Some(_) => {
                defer(ConfigError::new(
                    C::PolicyInvalid,
                    format!("policy {k} must be a string"),
                ));
                None
            }
        };
        let subject_prefix = string("subject_prefix");
        let default_scope = string("default_scope");
        let claims = match o.get("claims") {
            None => None,
            Some(Value::Object(m)) => {
                let mut out = BTreeMap::new();
                for (k, val) in m {
                    match str_list(val, &format!("policy claims[{k}]")) {
                        Ok(l) => {
                            out.insert(k.clone(), l);
                        }
                        Err(e) => defer(e),
                    }
                }
                Some(out)
            }
            Some(_) => {
                defer(ConfigError::new(
                    C::PolicyInvalid,
                    "policy claims must map claim names to lists of strings",
                ));
                None
            }
        };
        Ok(IdJagPolicy {
            clients,
            subjects,
            subject_prefix,
            claims,
            scopes,
            default_scope,
        })
    }

    fn validate(&self) -> Result<(), String> {
        if self.clients.as_ref().is_some_and(Vec::is_empty) {
            return Err("policy clients must not be empty (omit it instead)".into());
        }
        if self.subjects.as_ref().is_some_and(Vec::is_empty) {
            return Err("policy subjects must not be empty (omit it instead)".into());
        }
        if self.scopes.as_ref().is_some_and(Vec::is_empty) {
            return Err("policy scopes must not be empty (omit it instead)".into());
        }
        if let Some(c) = &self.claims {
            if c.contains_key("email_verified") {
                return Err(
                    "policy claims cannot name email_verified (claim values match strings only)"
                        .into(),
                );
            }
            if let Some((k, _)) = c.iter().find(|(_, v)| v.is_empty()) {
                return Err(format!("policy claims[{k}] must not be empty"));
            }
        }
        if let (Some(d), Some(scopes)) = (&self.default_scope, &self.scopes) {
            if split(Some(d)).iter().any(|s| !scopes.contains(s)) {
                return Err("policy default_scope must be within scopes".into());
            }
        }
        Ok(())
    }
}

/// A trusted enterprise IdP (or one tenant of a multi-tenant IdP).
///
/// Exactly one key source. A `multi_tenant` registration pins one `tenant` (the grant's `tenant`
/// claim must equal it); a single-tenant registration refuses grants that carry a `tenant` claim.
/// `email` and `aud_sub` are returned only with `trust_email` / `trust_aud_sub`.
#[derive(Clone, Debug)]
pub struct IdJagRegistration {
    /// Unique name.
    pub id: String,
    /// The IdP issuer identifier (https).
    pub issuer: String,
    /// Where keys come from; discovery `oauth` (RFC 8414) is the draft's SHOULD.
    pub keys: Option<KeySourceConfig>,
    /// Allowed algorithms; default `["RS256", "ES256"]`.
    pub algorithms: Vec<String>,
    /// The pinned tenant (only with `multi_tenant`).
    pub tenant: Option<String>,
    /// The issuer serves many tenants; `tenant` is then required.
    pub multi_tenant: bool,
    /// Accepted `aud_tenant` values (absent: the claim must be absent).
    pub aud_tenants: Option<Vec<String>>,
    /// Overrides the verifier's `max_lifetime`.
    pub max_lifetime: Option<i64>,
    /// Return `email` / `email_verified`.
    pub trust_email: bool,
    /// Return `aud_sub`.
    pub trust_aud_sub: bool,
    /// Required (it may be empty).
    pub policy: Option<IdJagPolicy>,
}

struct Raw {
    n_sources: usize,
    tenant_required: bool,
    deferred: Option<ConfigError>,
}

impl IdJagRegistration {
    /// A single-tenant registration with the default algorithms.
    pub fn new(
        id: impl Into<String>,
        issuer: impl Into<String>,
        keys: KeySourceConfig,
        policy: IdJagPolicy,
    ) -> Self {
        IdJagRegistration {
            id: id.into(),
            issuer: issuer.into(),
            keys: Some(keys),
            algorithms: DEFAULT_ALGORITHMS.iter().map(|s| s.to_string()).collect(),
            tenant: None,
            multi_tenant: false,
            aud_tenants: None,
            max_lifetime: None,
            trust_email: false,
            trust_aud_sub: false,
            policy: Some(policy),
        }
    }

    /// Make this a multi-tenant registration pinned to `tenant`.
    pub fn with_tenant(mut self, tenant: impl Into<String>) -> Self {
        self.multi_tenant = true;
        self.tenant = Some(tenant.into());
        self
    }

    /// Set the algorithm allow-list.
    pub fn with_algorithms(mut self, algs: &[&str]) -> Self {
        self.algorithms = algs.iter().map(|s| s.to_string()).collect();
        self
    }

    /// Return `email`/`email_verified` and `aud_sub` from verified grants.
    pub fn trusting(mut self, email: bool, aud_sub: bool) -> Self {
        self.trust_email = email;
        self.trust_aud_sub = aud_sub;
        self
    }

    /// Build from the JSON shape of the test vectors and config files, and validate (an http
    /// loopback issuer or `jwks_uri` needs [`IdJagVerifierBuilder::registration_json`] on a
    /// verifier with [`IdJagVerifierConfig::allow_loopback`]).
    pub fn from_json(v: &Value) -> Result<IdJagRegistration, ConfigError> {
        Self::from_json_with(v, false)
    }

    fn from_json_with(v: &Value, allow_loopback: bool) -> Result<IdJagRegistration, ConfigError> {
        let o = v
            .as_object()
            .ok_or_else(|| ConfigError::new(C::PolicyInvalid, "registration must be an object"))?;
        const KNOWN: &[&str] = &[
            "id",
            "issuer",
            "policy",
            "jwks",
            "jwks_uri",
            "discovery",
            "algorithms",
            "tenant",
            "multi_tenant",
            "aud_tenants",
            "max_lifetime",
            "trust_email",
            "trust_aud_sub",
        ];
        if let Some(k) = o.keys().find(|k| !KNOWN.contains(&k.as_str())) {
            return Err(ConfigError::new(
                C::PolicyInvalid,
                format!("unknown registration field {k}"),
            ));
        }
        if let Some((k, _)) = o
            .iter()
            .find(|(k, v)| v.is_null() && k.as_str() != "policy")
        {
            return Err(ConfigError::new(
                C::PolicyInvalid,
                format!("registration field {k} must not be null"),
            ));
        }
        let id = o
            .get("id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ConfigError::new(
                    C::PolicyInvalid,
                    "registration id must be a non-empty string",
                )
            })?
            .to_string();
        let mut deferred: Option<ConfigError> = None;
        let policy = match o.get("policy").filter(|p| !p.is_null()) {
            None => None,
            Some(p) => Some(IdJagPolicy::from_json_deferred(p, &mut deferred)?),
        };
        let mut defer = |m: String| {
            if deferred.is_none() {
                deferred = Some(ConfigError::new(
                    C::PolicyInvalid,
                    format!("registration {id}: {m}"),
                ));
            }
        };
        let mut boolean = |k: &str| match o.get(k) {
            None => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => {
                defer(format!("{k} must be a boolean"));
                false
            }
        };
        let multi_tenant = boolean("multi_tenant");
        let trust_email = boolean("trust_email");
        let trust_aud_sub = boolean("trust_aud_sub");
        let tenant = match o.get("tenant") {
            None => None,
            Some(Value::String(s)) => Some(s.clone()),
            Some(_) => {
                defer("tenant must be a string".into());
                None
            }
        };
        let aud_tenants = match o.get("aud_tenants") {
            None => None,
            Some(a) => match str_list(a, "aud_tenants") {
                Ok(l) => Some(l),
                Err(e) => {
                    defer(e.detail);
                    None
                }
            },
        };
        let max_lifetime = match o.get("max_lifetime") {
            None => None,
            Some(m) => match json_int(m) {
                Some(v) if v > 0 && !m.is_boolean() => Some(v),
                _ => {
                    defer("max_lifetime must be a positive integer".into());
                    None
                }
            },
        };
        let (keys, n_sources) = keys_from_json(o);
        let reg = IdJagRegistration {
            id: id.clone(),
            issuer: o
                .get("issuer")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            keys,
            algorithms: algorithms_from_json(o.get("algorithms"), DEFAULT_ALGORITHMS),
            tenant,
            multi_tenant,
            aud_tenants,
            max_lifetime,
            trust_email,
            trust_aud_sub,
            policy,
        };
        let tenant_required = o.get("multi_tenant") == Some(&Value::Bool(true))
            && !o
                .get("tenant")
                .and_then(Value::as_str)
                .is_some_and(|t| !t.is_empty());
        reg.validate_with(
            Some(Raw {
                n_sources,
                tenant_required,
                deferred,
            }),
            allow_loopback,
        )
    }

    fn tenant_pin(&self) -> Option<TenantPin> {
        match (&self.tenant, self.multi_tenant) {
            (Some(t), true) => Some(TenantPin {
                claim: TENANT_CLAIM.into(),
                value: t.clone(),
            }),
            _ => None,
        }
    }

    /// Validate in the documented order (design-idjag.md section 3).
    fn validate_with(
        self,
        raw: Option<Raw>,
        allow_loopback: bool,
    ) -> Result<IdJagRegistration, ConfigError> {
        let id = self.id.clone();
        let err = |c, m: String| Err(ConfigError::new(c, format!("registration {id}: {m}")));
        let tenant_required = match &raw {
            Some(r) => r.tenant_required,
            None => self.multi_tenant && self.tenant.as_ref().is_none_or(String::is_empty),
        };
        if tenant_required {
            return err(
                C::TenantRequired,
                "a multi_tenant registration needs a tenant".into(),
            );
        }
        if let Err(e) = check_issuer_url(&self.issuer, allow_loopback, false) {
            return err(C::IssuerInvalid, e);
        }
        let n = raw
            .as_ref()
            .map(|r| r.n_sources)
            .unwrap_or(self.keys.is_some() as usize);
        if let Err(e) = check_key_source(self.keys.as_ref(), n, allow_loopback) {
            return err(C::KeysMissing, e);
        }
        if let Err(e) = check_algorithms(&self.algorithms) {
            return err(C::AlgForbidden, e);
        }
        let Some(policy) = &self.policy else {
            return err(
                C::PolicyMissing,
                "a policy is required (it may be empty)".into(),
            );
        };
        if let Some(e) = raw.and_then(|r| r.deferred) {
            return Err(e);
        }
        if self.tenant.is_some() && !self.multi_tenant {
            return err(
                C::PolicyInvalid,
                "tenant is only for multi_tenant registrations".into(),
            );
        }
        if self.aud_tenants.as_ref().is_some_and(Vec::is_empty) {
            return err(
                C::PolicyInvalid,
                "aud_tenants must not be empty (omit it)".into(),
            );
        }
        if self.max_lifetime.is_some_and(|v| v <= 0) {
            return err(
                C::PolicyInvalid,
                "max_lifetime must be a positive integer".into(),
            );
        }
        if let Err(e) = policy.validate() {
            return err(C::PolicyInvalid, e);
        }
        for (claim, trusted, flag) in [
            ("email", self.trust_email, "trust_email"),
            ("aud_sub", self.trust_aud_sub, "trust_aud_sub"),
        ] {
            if !trusted
                && policy
                    .claims
                    .as_ref()
                    .is_some_and(|c| c.contains_key(claim))
            {
                return err(
                    C::PolicyInvalid,
                    format!("policy claims name {claim} without {flag}"),
                );
            }
        }
        Ok(self)
    }
}

/// ID-JAG verifier settings (design-idjag.md section 3).
#[derive(Clone, Debug)]
pub struct IdJagVerifierConfig {
    /// This authorization server's issuer identifier: the only accepted `aud`.
    pub issuer: String,
    /// Resource identifiers this server governs (exact strings, non-empty).
    pub resources: Vec<String>,
    /// Refuse grants without a `resource` claim.
    pub require_resource: bool,
    /// Accept each `jti` once (default on, D-I3).
    pub single_use: bool,
    pub clock_skew: i64,
    pub max_lifetime: i64,
    pub key_cache_ttl: i64,
    pub key_refetch_interval: i64,
    /// **Development only** (D-I7, default false). Registration issuers and their `jwks_uri` /
    /// discovery-derived key URLs may also be `http://localhost`, `http://127.0.0.1` or
    /// `http://[::1]` (local test IdPs), and the default fetcher
    /// (`ReqwestFetcher::loopback` with the `reqwest` feature) GETs those over http. Any other
    /// http URL is still refused. Never enable it in production.
    pub allow_loopback: bool,
}

impl IdJagVerifierConfig {
    /// Defaults: single use, 30 s skew, 300 s max lifetime, 300 s key cache, 30 s refetch interval.
    pub fn new(issuer: impl Into<String>, resources: Vec<String>) -> Self {
        IdJagVerifierConfig {
            issuer: issuer.into(),
            resources,
            require_resource: false,
            single_use: true,
            clock_skew: 30,
            max_lifetime: 300,
            key_cache_ttl: 300,
            key_refetch_interval: 30,
            allow_loopback: false,
        }
    }

    /// Build from the JSON shape of the test vectors. Unknown or `null` fields are
    /// `verifier_invalid` (`token_endpoint` is not an ID-JAG setting).
    pub fn from_json(v: &Value) -> Result<Self, ConfigError> {
        let o = v
            .as_object()
            .ok_or_else(|| ConfigError::new(C::VerifierInvalid, "verifier must be an object"))?;
        const KNOWN: &[&str] = &[
            "issuer",
            "resources",
            "require_resource",
            "single_use",
            "clock_skew",
            "max_lifetime",
            "key_cache_ttl",
            "key_refetch_interval",
            "allow_loopback",
        ];
        if let Some(k) = o.keys().find(|k| !KNOWN.contains(&k.as_str())) {
            return Err(ConfigError::new(
                C::VerifierInvalid,
                format!("unknown verifier field {k}"),
            ));
        }
        if let Some((k, _)) = o.iter().find(|(_, v)| v.is_null()) {
            return Err(ConfigError::new(
                C::VerifierInvalid,
                format!("{k} must not be null"),
            ));
        }
        let issuer = o
            .get("issuer")
            .and_then(Value::as_str)
            .ok_or_else(|| ConfigError::new(C::IssuerInvalid, "issuer is required"))?;
        // Invalid resources become an empty list, refused (verifier_invalid) by build() after
        // the issuer check, in contract order.
        let resources = o
            .get("resources")
            .and_then(Value::as_array)
            .and_then(|a| {
                a.iter()
                    .map(|x| x.as_str().map(str::to_string))
                    .collect::<Option<Vec<_>>>()
            })
            .unwrap_or_default();
        let mut c = IdJagVerifierConfig::new(issuer, resources);
        let int = |k: &str, d: i64| -> Result<i64, ConfigError> {
            match o.get(k) {
                None => Ok(d),
                Some(x) if x.is_boolean() => Err(ConfigError::new(
                    C::VerifierInvalid,
                    format!("{k} must be an integer"),
                )),
                Some(x) => json_int(x).ok_or_else(|| {
                    ConfigError::new(C::VerifierInvalid, format!("{k} must be an integer"))
                }),
            }
        };
        c.clock_skew = int("clock_skew", 30)?;
        c.max_lifetime = int("max_lifetime", 300)?;
        c.key_cache_ttl = int("key_cache_ttl", 300)?;
        c.key_refetch_interval = int("key_refetch_interval", 30)?;
        let boolean = |k: &str, d: bool| match o.get(k) {
            None => Ok(d),
            Some(Value::Bool(b)) => Ok(*b),
            Some(_) => Err(ConfigError::new(
                C::VerifierInvalid,
                format!("{k} must be a boolean"),
            )),
        };
        c.require_resource = boolean("require_resource", false)?;
        c.single_use = boolean("single_use", true)?;
        c.allow_loopback = boolean("allow_loopback", false)?;
        Ok(c)
    }
}

// --------------------------------------------------------------------------- results

/// The stable key for the person: issuer + tenant + subject (never `subject` alone).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct UserKey {
    pub issuer: String,
    /// The pinned tenant of a multi-tenant registration.
    pub tenant: Option<String>,
    pub subject: String,
}

/// An ID-JAG that passed every check.
///
/// `resources` is the granted audience: restrict the access token to it (or pick a default when
/// empty). `email`/`email_verified` and `aud_sub` are set only when the registration trusts them;
/// map people by email only when `email_verified` is `Some(true)`.
///
/// Only [`IdJagVerifier::check`] creates one: it fixes the replay key and expiry that
/// [`IdJagVerifier::consume`] uses, so changing the public fields changes nothing that is spent
/// or checked.
#[derive(Clone, Debug, PartialEq)]
pub struct IdJagGrant {
    pub user: UserKey,
    /// The authenticated client.
    pub client_id: String,
    /// Granted scope (space-separated; may be empty).
    pub scope: String,
    /// Granted audience.
    pub resources: Vec<String>,
    /// Id of the matched registration.
    pub registration: String,
    /// Every verified claim (`act`, `authorization_details`, ... passed through).
    pub claims: Map<String, Value>,
    pub jti: String,
    pub exp: f64,
    pub email: Option<String>,
    pub email_verified: Option<bool>,
    pub aud_sub: Option<String>,
    fixed: Fixed,
}

/// What `check` fixed for `consume`: the verifier that produced the grant, its replay key and
/// the instant (`exp + clock_skew`) from which it is expired.
#[derive(Clone, Debug, PartialEq)]
struct Fixed {
    owner: u64,
    key: String,
    until: f64,
}

/// Source of verifier ids (owners of the grants they produce).
static NEXT_VERIFIER_ID: AtomicU64 = AtomicU64::new(1);

impl IdJagGrant {
    /// The granted scopes as a list.
    pub fn scopes(&self) -> Vec<&str> {
        self.scope.split(' ').filter(|s| !s.is_empty()).collect()
    }
}

/// What the token endpoint saw (design-idjag.md section 4).
#[derive(Clone, Debug, Default)]
pub struct IdJagRequest<'a> {
    /// The **authenticated** client, or `None` without client authentication.
    pub client_id: Option<&'a str>,
    /// The RFC 8707 `resource` parameter.
    pub resource: Option<&'a str>,
    /// The `scope` parameter.
    pub scope: Option<&'a str>,
    /// An `actor_token` parameter was sent.
    pub actor_token: bool,
    /// A `DPoP` header was sent.
    pub dpop: bool,
    /// Override the clock (Unix seconds).
    pub now: Option<f64>,
}

/// The replay-store key of a grant: WAG's key over (iss, `"tenant"` or absent, tenant, jti), so
/// one store serves both.
pub fn idjag_replay_key(grant: &IdJagGrant) -> String {
    let tenant = grant.user.tenant.as_deref();
    replay_key(
        &grant.user.issuer,
        tenant.map(|_| TENANT_CLAIM),
        tenant,
        &grant.jti,
    )
}

// --------------------------------------------------------------------------- verifier

/// Verifies ID-JAGs presented at a resource authorization server's token endpoint.
pub struct IdJagVerifier {
    id: u64,
    cfg: IdJagVerifierConfig,
    regs: Vec<IdJagRegistration>,
    sources: Vec<KeySource>,
    replay: Arc<dyn ReplayStore>,
    fetcher: Arc<dyn Fetcher>,
}

impl std::fmt::Debug for IdJagVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdJagVerifier")
            .field("cfg", &self.cfg)
            .field("registrations", &self.regs)
            .finish_non_exhaustive()
    }
}

/// Builds an [`IdJagVerifier`].
#[allow(missing_debug_implementations)]
pub struct IdJagVerifierBuilder {
    cfg: IdJagVerifierConfig,
    regs: Vec<Result<IdJagRegistration, ConfigError>>,
    replay: Option<Arc<dyn ReplayStore>>,
    fetcher: Option<Arc<dyn Fetcher>>,
}

impl IdJagVerifierBuilder {
    pub fn registration(mut self, r: IdJagRegistration) -> Self {
        self.regs.push(Ok(r));
        self
    }
    /// Add a registration from its JSON form (errors surface in [`IdJagVerifierBuilder::build`]).
    pub fn registration_json(mut self, v: &Value) -> Self {
        self.regs.push(IdJagRegistration::from_json_with(
            v,
            self.cfg.allow_loopback,
        ));
        self
    }
    /// The single-use store (in-memory by default: one process only).
    pub fn replay_store(mut self, s: Arc<dyn ReplayStore>) -> Self {
        self.replay = Some(s);
        self
    }
    /// The key fetcher (the `reqwest` fetcher when that feature is on; with
    /// [`IdJagVerifierConfig::allow_loopback`], its loopback variant).
    pub fn fetcher(mut self, f: Arc<dyn Fetcher>) -> Self {
        self.fetcher = Some(f);
        self
    }

    /// Validate everything and build the verifier.
    pub fn build(self) -> Result<IdJagVerifier, ConfigError> {
        let c = &self.cfg;
        check_issuer_url(&c.issuer, true, false)
            .map_err(|e| ConfigError::new(C::IssuerInvalid, format!("issuer {e}")))?;
        if c.resources.is_empty() || c.resources.iter().any(String::is_empty) {
            return Err(ConfigError::new(
                C::VerifierInvalid,
                "resources must be a non-empty list of resource identifiers",
            ));
        }
        if !(0..=60).contains(&c.clock_skew) {
            return Err(ConfigError::new(
                C::VerifierInvalid,
                "clock_skew must be between 0 and 60",
            ));
        }
        if c.max_lifetime < 1 {
            return Err(ConfigError::new(
                C::VerifierInvalid,
                "max_lifetime must be positive",
            ));
        }
        if c.key_cache_ttl < 1 || c.key_refetch_interval < 1 {
            return Err(ConfigError::new(
                C::VerifierInvalid,
                "key_cache_ttl and key_refetch_interval must be at least 1",
            ));
        }
        let mut regs = Vec::new();
        for r in self.regs {
            regs.push(r?.validate_with(None, c.allow_loopback)?);
        }
        let pins: Vec<Option<TenantPin>> = regs.iter().map(|r| r.tenant_pin()).collect();
        let entries: Vec<(&str, &str, Option<&TenantPin>)> = regs
            .iter()
            .zip(&pins)
            .map(|(r, p)| (r.id.as_str(), r.issuer.as_str(), p.as_ref()))
            .collect();
        check_unambiguous_pins(&entries)?;
        let sources = regs
            .iter()
            .map(|r| {
                KeySource::from_parts(
                    &r.issuer,
                    r.keys.as_ref(),
                    c.key_cache_ttl as f64,
                    c.key_refetch_interval as f64,
                )
                .allowing_loopback(c.allow_loopback)
            })
            .collect();
        let loopback = c.allow_loopback;
        Ok(IdJagVerifier {
            id: NEXT_VERIFIER_ID.fetch_add(1, Ordering::Relaxed),
            cfg: self.cfg,
            regs,
            sources,
            replay: self
                .replay
                .unwrap_or_else(|| Arc::new(MemoryReplayStore::default())),
            fetcher: self.fetcher.unwrap_or_else(if loopback {
                crate::verify::default_loopback_fetcher
            } else {
                crate::verify::default_fetcher
            }),
        })
    }
}

impl IdJagVerifier {
    /// Start building a verifier.
    pub fn builder(cfg: IdJagVerifierConfig) -> IdJagVerifierBuilder {
        IdJagVerifierBuilder {
            cfg,
            regs: Vec::new(),
            replay: None,
            fetcher: None,
        }
    }

    /// The settings.
    pub fn config(&self) -> &IdJagVerifierConfig {
        &self.cfg
    }

    /// Run every check except spending the `jti` (steps 0-18). Call [`IdJagVerifier::consume`]
    /// once the request is otherwise accepted.
    pub async fn check(
        &self,
        assertion: &str,
        request: &IdJagRequest<'_>,
    ) -> Result<IdJagGrant, WagError> {
        let now = request.now.unwrap_or_else(now_unix);
        self.check_inner(assertion, request, now)
            .await
            .map_err(|e| {
                // Shared WAG helpers map with the WAG table; scope_not_allowed is only raised
                // here, with its per-case error.
                if e.reason == Reason::ScopeNotAllowed {
                    e
                } else {
                    idjag(e)
                }
            })
    }

    /// Step 19: re-check the time (`now >= exp + clock_skew` is `expired`), then spend the
    /// grant's `jti` (no-op without `single_use`). `now` defaults to the system clock.
    ///
    /// Uses the replay key and expiry fixed when [`IdJagVerifier::check`] produced the grant;
    /// changing the grant's public fields does not change them.
    ///
    /// # Panics
    ///
    /// If `grant` was produced by another verifier (a programming error, not a refusal).
    pub async fn consume(&self, grant: &IdJagGrant, now: Option<f64>) -> Result<(), WagError> {
        let Fixed { owner, key, until } = &grant.fixed;
        assert!(
            *owner == self.id,
            "IdJagVerifier::consume called with a grant that this verifier's check did not return"
        );
        let now = now.unwrap_or_else(now_unix);
        if now >= *until {
            return Err(refuse(Reason::Expired, "the grant has expired"));
        }
        if !self.cfg.single_use {
            return Ok(());
        }
        let ttl = (*until - now).ceil().max(1.0) as u64;
        match self.replay.insert_if_absent(key, ttl).await {
            Ok(true) => Ok(()),
            Ok(false) => Err(refuse(Reason::Replay, "this grant's jti was already used")),
            Err(_) => Err(refuse(Reason::ReplayUnavailable, "replay store failed")),
        }
    }

    /// [`IdJagVerifier::check`] then [`IdJagVerifier::consume`].
    pub async fn verify(
        &self,
        assertion: &str,
        request: &IdJagRequest<'_>,
    ) -> Result<IdJagGrant, WagError> {
        let now = request.now.unwrap_or_else(now_unix);
        let req = IdJagRequest {
            now: Some(now),
            ..request.clone()
        };
        let grant = self.check(assertion, &req).await?;
        self.consume(&grant, Some(now)).await?;
        Ok(grant)
    }

    async fn check_inner(
        &self,
        assertion: &str,
        r: &IdJagRequest<'_>,
        now: f64,
    ) -> Result<IdJagGrant, WagError> {
        // 0 request checks, before the assertion is read (D-I1)
        if r.actor_token {
            return Err(refuse(
                Reason::ActorTokenUnsupported,
                "the actor_token parameter is not supported",
            ));
        }
        if r.dpop {
            return Err(refuse(
                Reason::DpopUnsupported,
                "DPoP is not supported for this grant yet",
            ));
        }
        let client_id = match r.client_id {
            Some(c) if !c.is_empty() => c,
            _ => {
                return Err(refuse(
                    Reason::ClientAuthRequired,
                    "client authentication is required for this grant",
                ))
            }
        };
        // 1
        let p = parse_compact(assertion).map_err(|e| refuse(Reason::Malformed, e))?;
        let (h, c) = (&p.header, &p.payload);
        // 2
        let typ_ok = h
            .get("typ")
            .is_some_and(|t| norm_typ(t).is_ok_and(|t| t == IDJAG_TYP));
        if !typ_ok {
            return Err(refuse(
                Reason::TypInvalid,
                format!("typ must be {IDJAG_TYP:?}"),
            ));
        }
        // 3
        let alg = match h.get("alg").and_then(Value::as_str) {
            Some(a) if is_supported_alg(a) => a,
            _ => {
                return Err(refuse(
                    Reason::AlgNotAllowed,
                    "alg is missing, none, HMAC or unsupported",
                ))
            }
        };
        // 4
        if h.contains_key("crit") {
            return Err(refuse(
                Reason::CritUnsupported,
                "crit header parameters are not supported",
            ));
        }
        // 5
        let iss = req_str(c, "iss")?;
        // 6: a single-tenant registration matches only without a tenant claim
        let same: Vec<usize> = (0..self.regs.len())
            .filter(|&i| self.regs[i].issuer == iss)
            .collect();
        if same.is_empty() {
            return Err(refuse(
                Reason::IssuerUnknown,
                "the issuer is not registered at this authorization server",
            ));
        }
        let hits: Vec<usize> = same
            .into_iter()
            .filter(|&i| match self.regs[i].tenant_pin() {
                None => !c.contains_key(TENANT_CLAIM),
                Some(pin) => c.get(TENANT_CLAIM).and_then(Value::as_str) == Some(&pin.value),
            })
            .collect();
        let ri = match hits.as_slice() {
            [] => {
                return Err(refuse(
                    Reason::TenantUnknown,
                    "the issuer is registered, but not for this tenant",
                ))
            }
            [i] => *i,
            _ => {
                return Err(refuse(
                    Reason::IssuerAmbiguous,
                    "the grant matches more than one registration",
                ))
            }
        };
        let reg = &self.regs[ri];
        // 7
        if !reg.algorithms.iter().any(|a| a == alg) {
            return Err(refuse(
                Reason::AlgNotAllowed,
                format!("alg {alg} is not allowed for this issuer"),
            ));
        }
        // 8
        let kid = match h.get("kid") {
            None => None,
            Some(Value::String(s)) if !s.is_empty() => Some(s.as_str()),
            Some(_) => {
                return Err(refuse(
                    Reason::KeyNotFound,
                    "kid must be a non-empty string",
                ))
            }
        };
        let keys: Vec<PublicKey> = self.sources[ri]
            .keys_for(kid, alg, now, self.fetcher.as_ref())
            .await?;
        // 9
        if !keys
            .iter()
            .any(|k| k.verify(alg, &p.signing_input, &p.signature))
        {
            return Err(refuse(
                Reason::SignatureInvalid,
                "signature does not verify",
            ));
        }
        // 10 claim types
        let sub = req_str(c, "sub")?;
        let aud: Vec<&str> = match req(c, "aud")? {
            Value::String(s) => vec![s.as_str()],
            Value::Array(a) if !a.is_empty() && a.iter().all(Value::is_string) => {
                a.iter().filter_map(Value::as_str).collect()
            }
            _ => {
                return Err(refuse(
                    Reason::ClaimInvalid,
                    "aud must be a string or a non-empty array of strings",
                ))
            }
        };
        let grant_client = req_str(c, "client_id")?;
        let exp = req_num(c, "exp")?;
        let iat = req_num(c, "iat")?;
        let jti = req_str(c, "jti")?;
        let invalid = |m: &str| Err(refuse(Reason::ClaimInvalid, m));
        if exp <= iat {
            return invalid("exp must be later than iat");
        }
        let nbf = match c.get("nbf") {
            None => None,
            Some(v) => match num(v) {
                Some(n) => Some(n),
                None => return invalid("nbf must be a number"),
            },
        };
        let grant_scope = match c.get("scope") {
            None => None,
            Some(Value::String(s)) => Some(s.as_str()),
            Some(_) => return invalid("scope must be a string"),
        };
        let grant_resources = resources_claim(c)?;
        for name in ["tenant", "aud_tenant", "aud_sub", "email"] {
            if c.get(name).is_some_and(|v| !v.is_string()) {
                return invalid(&format!("{name} must be a string"));
            }
        }
        if c.get("email_verified").is_some_and(|v| !v.is_boolean()) {
            return invalid("email_verified must be a boolean");
        }
        if c.get("act").is_some_and(|v| !v.is_object()) {
            return invalid("act must be an object");
        }
        if c.get("authorization_details")
            .is_some_and(|v| !v.is_array())
        {
            return invalid("authorization_details must be an array");
        }
        if c.get("sub_id").is_some_and(|v| !v.is_object()) {
            return invalid("sub_id must be an object");
        }
        // 11
        if c.contains_key("cnf") {
            return Err(refuse(
                Reason::CnfUnsupported,
                "cnf (sender-constrained grants) is not supported",
            ));
        }
        // 12
        if aud.len() != 1 || aud[0] != self.cfg.issuer {
            return Err(refuse(
                Reason::AudMismatch,
                "aud must be exactly this authorization server's issuer",
            ));
        }
        // 13
        let max_life = reg.max_lifetime.unwrap_or(self.cfg.max_lifetime) as f64;
        check_times(exp, iat, nbf, now, self.cfg.clock_skew as f64, max_life)?;
        // 14
        check_aud_tenant(c, reg.aud_tenants.as_deref())?;
        // 15
        if grant_client != client_id {
            return Err(refuse(
                Reason::ClientMismatch,
                "the grant was issued to another client",
            ));
        }
        // 16
        let pol = reg
            .policy
            .as_ref()
            .ok_or_else(|| refuse(Reason::AgentNotAllowed, "no policy"))?;
        if pol
            .clients
            .as_ref()
            .is_some_and(|l| !l.iter().any(|x| x == client_id))
        {
            return Err(refuse(
                Reason::ClientNotAllowed,
                "this client is not allowed for this identity provider",
            ));
        }
        check_subject_policy(
            sub,
            c,
            pol.subjects.as_deref(),
            pol.subject_prefix.as_deref(),
            pol.claims.as_ref(),
            "user",
        )?;
        // 17
        if grant_resources
            .iter()
            .any(|g| !self.cfg.resources.contains(g))
        {
            return Err(refuse(
                Reason::ResourceNotAllowed,
                "the grant names a resource this server does not govern",
            ));
        }
        if grant_resources.is_empty() && self.cfg.require_resource {
            return Err(refuse(
                Reason::ResourceMissing,
                "the grant has no resource claim",
            ));
        }
        let resources = match r.resource.filter(|x| !x.is_empty()) {
            Some(res) => {
                let covered = if grant_resources.is_empty() {
                    &self.cfg.resources
                } else {
                    &grant_resources
                };
                if !covered.iter().any(|x| x == res) {
                    return Err(refuse(
                        Reason::ResourceMismatch,
                        "the requested resource is not covered by the grant",
                    ));
                }
                vec![res.to_string()]
            }
            None => grant_resources,
        };
        // 18
        let scope = grant_scope_of(r.scope, grant_scope, pol)?;
        let tenant = reg.tenant_pin().map(|p| p.value);
        let mut grant = IdJagGrant {
            user: UserKey {
                issuer: iss.to_string(),
                tenant,
                subject: sub.to_string(),
            },
            client_id: client_id.to_string(),
            scope,
            resources,
            registration: reg.id.clone(),
            claims: c.clone(),
            jti: jti.to_string(),
            exp,
            email: if reg.trust_email {
                c.get("email").and_then(Value::as_str).map(str::to_string)
            } else {
                None
            },
            email_verified: reg.trust_email.then(|| {
                c.get("email_verified")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
            }),
            aud_sub: if reg.trust_aud_sub {
                c.get("aud_sub").and_then(Value::as_str).map(str::to_string)
            } else {
                None
            },
            fixed: Fixed {
                owner: self.id,
                key: String::new(),
                until: exp + self.cfg.clock_skew as f64,
            },
        };
        grant.fixed.key = idjag_replay_key(&grant);
        Ok(grant)
    }
}

fn resources_claim(c: &Map<String, Value>) -> Result<Vec<String>, WagError> {
    let bad = || {
        Err(refuse(
            Reason::ClaimInvalid,
            "resource must be a non-empty string or an array of unique non-empty strings",
        ))
    };
    match c.get("resource") {
        None => Ok(Vec::new()),
        Some(Value::String(s)) if !s.is_empty() => Ok(vec![s.clone()]),
        Some(Value::Array(a)) if !a.is_empty() => {
            let mut seen = HashSet::new();
            let mut out = Vec::new();
            for x in a {
                match x.as_str() {
                    Some(s) if !s.is_empty() && seen.insert(s) => out.push(s.to_string()),
                    _ => return bad(),
                }
            }
            Ok(out)
        }
        Some(_) => bad(),
    }
}

/// Step 18: as WAG step 17, with policy `scopes` absent meaning no restriction.
fn grant_scope_of(
    request_scope: Option<&str>,
    grant_scope: Option<&str>,
    pol: &IdJagPolicy,
) -> Result<String, WagError> {
    let requested = split(request_scope);
    let asserted = split(grant_scope);
    let allowed = pol
        .scopes
        .as_ref()
        .map(|s| s.iter().collect::<HashSet<_>>());
    let is_allowed = |s: &String| allowed.as_ref().is_none_or(|a| a.contains(s));
    if !requested.is_empty() {
        // Unlike WAG: without a scope claim the IdP authorized nothing beyond default_scope.
        let authorized: HashSet<String> = if asserted.is_empty() {
            split(pol.default_scope.as_deref()).into_iter().collect()
        } else {
            asserted.into_iter().collect()
        };
        if requested.iter().any(|s| !authorized.contains(s)) {
            return Err(refuse(
                Reason::ScopeNotAllowed,
                "requested scope exceeds the grant's scope",
            ));
        }
        if !requested.iter().all(is_allowed) {
            return Err(refuse(
                Reason::ScopeNotAllowed,
                "a requested scope is not allowed here",
            ));
        }
        return Ok(requested.join(" "));
    }
    if !asserted.is_empty() {
        let granted: Vec<String> = asserted.into_iter().filter(|s| is_allowed(s)).collect();
        if granted.is_empty() {
            return Err(refuse(
                Reason::ScopeNotAllowed,
                "none of the grant's scopes is allowed here",
            )
            .with_error("access_denied"));
        }
        return Ok(granted.join(" "));
    }
    Ok(split(pol.default_scope.as_deref()).join(" "))
}

// --------------------------------------------------------------------------- dispatch

/// Which verifier handles a jwt-bearer assertion, decided only on `typ`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Dispatch {
    /// `oauth-wag+jwt`, `JWT` or absent: the WAG verifier (which decides whether the Claude
    /// Tag profile allows the latter two).
    Wag,
    /// `oauth-id-jag+jwt`.
    IdJag,
    /// Any other type, or a malformed assertion: refuse it (the WAG verifier reports
    /// `malformed`/`typ_invalid`).
    None,
}

/// Which verifier handles a jwt-bearer assertion (design-idjag.md section 2).
pub fn dispatch(assertion: &str) -> Dispatch {
    let Ok(p) = parse_compact(assertion) else {
        return Dispatch::None;
    };
    match p.header.get("typ") {
        None => Dispatch::Wag,
        Some(t) => match norm_typ(t).as_deref() {
            Ok(IDJAG_TYP) => Dispatch::IdJag,
            Ok(WAG_TYP) | Ok("jwt") => Dispatch::Wag,
            _ => Dispatch::None,
        },
    }
}

// --------------------------------------------------------------------------- signer

const NAMED_CLAIMS: &[&str] = &[
    "iss",
    "sub",
    "aud",
    "client_id",
    "iat",
    "exp",
    "nbf",
    "jti",
    "cnf",
    "scope",
    "resource",
    "tenant",
    "aud_tenant",
    "email",
];

/// Inputs to [`sign_idjag`].
#[derive(Clone, Debug, Default)]
pub struct IdJagSignOptions {
    /// The IdP's issuer identifier (https).
    pub issuer: String,
    /// The person.
    pub subject: String,
    /// The resource authorization server's issuer identifier.
    pub audience: String,
    /// Put the audience in a one-element array.
    pub audience_as_array: bool,
    /// The client the grant is issued to.
    pub client_id: String,
    /// Lifetime in seconds, 1..=3600 (default 300).
    pub ttl: Option<i64>,
    /// Issue time (Unix seconds); defaults to now.
    pub now: Option<i64>,
    /// Unique grant id; 128 random bits by default.
    pub jti: Option<String>,
    pub scope: Option<String>,
    /// `resource`: empty = absent, one value = a string, several = an array (unique).
    pub resource: Vec<String>,
    pub tenant: Option<String>,
    pub aud_tenant: Option<String>,
    pub email: Option<String>,
    /// Further claims; may not set a named claim or `cnf`.
    pub claims: Map<String, Value>,
}

/// Sign an ID-JAG (`typ: oauth-id-jag+jwt`), for tests and mock IdPs (design-idjag.md section 7).
pub fn sign_idjag(key: &SigningKey, o: &IdJagSignOptions) -> Result<String, ArgumentError> {
    let bad = |m: &str| Err(ArgumentError(m.to_string()));
    if check_issuer_url(&o.issuer, false, false).is_err() {
        return bad("issuer must be an https URL without query or fragment");
    }
    if o.subject.is_empty() {
        return bad("subject must be a non-empty string");
    }
    if o.client_id.is_empty() {
        return bad("client_id must be a non-empty string");
    }
    if o.audience.is_empty() {
        return bad("audience must be non-empty");
    }
    let ttl = o.ttl.unwrap_or(DEFAULT_TTL);
    if !(1..=3600).contains(&ttl) {
        return bad("ttl must be between 1 and 3600 seconds");
    }
    if o.jti.as_ref().is_some_and(String::is_empty) {
        return bad("jti must be a non-empty string");
    }
    let mut seen = HashSet::new();
    if o.resource
        .iter()
        .any(|r| r.is_empty() || !seen.insert(r.as_str()))
    {
        return bad("resource values must be unique non-empty strings");
    }
    if let Some(k) = o.claims.keys().find(|k| NAMED_CLAIMS.contains(&k.as_str())) {
        return Err(ArgumentError(format!(
            "claims cannot set {k} (pass named claims as arguments)"
        )));
    }
    let iat = o.now.unwrap_or_else(|| now_unix() as i64);
    let jti = match &o.jti {
        Some(j) => j.clone(),
        None => {
            let mut b = [0u8; 16];
            ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut b)
                .map_err(|_| ArgumentError("rng failure".into()))?;
            crate::b64::encode(&b)
        }
    };
    let mut payload = Map::new();
    payload.insert("iss".into(), o.issuer.clone().into());
    payload.insert("sub".into(), o.subject.clone().into());
    payload.insert(
        "aud".into(),
        if o.audience_as_array {
            Value::Array(vec![o.audience.clone().into()])
        } else {
            o.audience.clone().into()
        },
    );
    payload.insert("client_id".into(), o.client_id.clone().into());
    payload.insert("jti".into(), jti.into());
    payload.insert("iat".into(), iat.into());
    payload.insert("exp".into(), (iat + ttl).into());
    if let Some(s) = &o.scope {
        payload.insert("scope".into(), s.clone().into());
    }
    match o.resource.as_slice() {
        [] => {}
        [one] => {
            payload.insert("resource".into(), one.clone().into());
        }
        many => {
            payload.insert(
                "resource".into(),
                many.iter().map(|s| Value::from(s.as_str())).collect(),
            );
        }
    }
    for (k, v) in [
        ("tenant", &o.tenant),
        ("aud_tenant", &o.aud_tenant),
        ("email", &o.email),
    ] {
        if let Some(v) = v {
            payload.insert(k.into(), v.clone().into());
        }
    }
    for (k, v) in &o.claims {
        payload.insert(k.clone(), v.clone());
    }
    let mut header = Map::new();
    header.insert("typ".into(), IDJAG_TYP.into());
    header.insert("alg".into(), key.alg().into());
    if let Some(k) = key.kid() {
        header.insert("kid".into(), k.into());
    }
    encode_compact(&Value::Object(header), &Value::Object(payload), key).map_err(ArgumentError)
}
