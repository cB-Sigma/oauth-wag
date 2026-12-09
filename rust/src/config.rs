//! Registrations, policies and configuration validation (docs/design.md section 3).

use crate::errors::{ConfigError, ConfigErrorCode as C};
use crate::jose::{is_supported_alg, parse_jwks};
use crate::verify::VerifiedGrant;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

/// Issuer of the Claude Tag compatibility profile.
pub const CLAUDE_TAG_ISSUER: &str = "https://identity.anthropic.com/agents";
/// JWK Set of the Claude Tag compatibility profile.
pub const CLAUDE_TAG_JWKS_URI: &str = "https://identity.anthropic.com/agents/jwks.json";

/// Pins a registration to one partition of a shared issuer: `claim` must equal `value`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TenantPin {
    pub claim: String,
    pub value: String,
}

/// Where a registration's keys come from. Keys never come from the grant.
#[derive(Clone, Debug)]
pub enum KeySourceConfig {
    /// An inline JWK Set.
    Jwks(Value),
    /// A JWK Set URL (https).
    JwksUri(String),
    /// OpenID Connect discovery under the issuer.
    DiscoveryOpenid,
    /// RFC 8414 discovery under the issuer.
    DiscoveryOauth,
}

/// Extra policy callback, run after the declarative rules.
pub type PolicyCheck = Arc<dyn Fn(&VerifiedGrant) -> bool + Send + Sync>;

/// Which agents of a registration get which scopes and resources. All set constraints must hold.
#[derive(Clone, Default)]
pub struct Policy {
    /// Exact, case-sensitive allow-list of `sub` values.
    pub subjects: Option<Vec<String>>,
    /// `sub` must start with this (non-empty).
    pub subject_prefix: Option<String>,
    /// `{claim: allowed strings}`; an array claim matches if any element is allowed.
    pub claims: Option<BTreeMap<String, Vec<String>>>,
    /// Scopes that may be granted (none if omitted).
    pub scopes: Option<Vec<String>>,
    /// Granted when neither request nor grant names a scope.
    pub default_scope: Option<String>,
    /// If set, a requested `resource` must be one of these.
    pub resources: Option<Vec<String>>,
    /// Optional extra check.
    pub check: Option<PolicyCheck>,
}

impl fmt::Debug for Policy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Policy")
            .field("subjects", &self.subjects)
            .field("subject_prefix", &self.subject_prefix)
            .field("claims", &self.claims)
            .field("scopes", &self.scopes)
            .field("default_scope", &self.default_scope)
            .field("resources", &self.resources)
            .field("check", &self.check.as_ref().map(|_| "<fn>"))
            .finish()
    }
}

/// A trusted Workload Identity Provider (or one partition of a shared issuer).
#[derive(Clone, Debug)]
pub struct Registration {
    pub id: String,
    pub issuer: String,
    pub keys: Option<KeySourceConfig>,
    pub tenant: Option<TenantPin>,
    pub aud_tenants: Option<Vec<String>>,
    /// Default `["ES256"]`.
    pub algorithms: Vec<String>,
    pub max_lifetime: Option<i64>,
    pub policy: Option<Policy>,
    /// The Claude Tag compatibility profile (off unless set with [`Registration::claude_tag`]).
    pub claude_tag: bool,
    pub(crate) subject_prefix_rule: Option<String>,
    pub(crate) extra_typs: bool,
    pub(crate) validated: bool,
}

impl Registration {
    /// A registration with the given id, issuer, key source and policy.
    pub fn new(
        id: impl Into<String>,
        issuer: impl Into<String>,
        keys: KeySourceConfig,
        policy: Policy,
    ) -> Self {
        Registration {
            id: id.into(),
            issuer: issuer.into(),
            keys: Some(keys),
            tenant: None,
            aud_tenants: None,
            algorithms: vec!["ES256".into()],
            max_lifetime: None,
            policy: Some(policy),
            claude_tag: false,
            subject_prefix_rule: None,
            extra_typs: false,
            validated: false,
        }
    }

    /// Pin a tenant claim value.
    pub fn with_tenant(mut self, claim: impl Into<String>, value: impl Into<String>) -> Self {
        self.tenant = Some(TenantPin {
            claim: claim.into(),
            value: value.into(),
        });
        self
    }

    /// Set the algorithm allow-list.
    pub fn with_algorithms(mut self, algs: &[&str]) -> Self {
        self.algorithms = algs.iter().map(|s| s.to_string()).collect();
        self
    }

    /// Accepted `aud_tenant` values.
    pub fn with_aud_tenants(mut self, values: &[&str]) -> Self {
        self.aud_tenants = Some(values.iter().map(|s| s.to_string()).collect());
        self
    }

    /// The Claude Tag compatibility profile for one Claude organization (`org_...`).
    pub fn claude_tag(org: impl Into<String>, policy: Policy) -> Self {
        Registration {
            id: "claude-tag".into(),
            issuer: String::new(),
            keys: None,
            tenant: Some(TenantPin {
                claim: "tenant".into(),
                value: org.into(),
            }),
            aud_tenants: None,
            algorithms: vec!["ES256".into()],
            max_lifetime: None,
            policy: Some(policy),
            claude_tag: true,
            subject_prefix_rule: None,
            extra_typs: false,
            validated: false,
        }
    }

    /// Build from the JSON shape of the test vectors and config files.
    pub fn from_json(v: &Value) -> Result<Registration, ConfigError> {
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
            "tenant",
            "aud_tenants",
            "algorithms",
            "max_lifetime",
            "profile",
        ];
        if let Some(k) = o.keys().find(|k| !KNOWN.contains(&k.as_str())) {
            return Err(ConfigError::new(
                C::PolicyInvalid,
                format!("unknown registration field {k}"),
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
        let profile = o.get("profile");
        let claude_tag = match profile {
            None => false,
            Some(p) if p == "claude_tag" => true,
            Some(_) => {
                return Err(ConfigError::new(
                    C::PolicyInvalid,
                    format!("registration {id}: unknown profile"),
                ))
            }
        };
        let tenant = match o.get("tenant") {
            None => None,
            Some(Value::Object(t)) => Some(TenantPin {
                claim: t
                    .get("claim")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                value: t
                    .get("value")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            }),
            Some(_) => {
                return Err(ConfigError::new(
                    C::PolicyInvalid,
                    "tenant must be an object",
                ))
            }
        };
        // Key sources: record how many were given so "exactly one" can be checked in order.
        let mut sources = Vec::new();
        if let Some(j) = o.get("jwks") {
            sources.push(KeySourceConfig::Jwks(j.clone()));
        }
        if let Some(u) = o.get("jwks_uri") {
            sources.push(KeySourceConfig::JwksUri(
                u.as_str().unwrap_or("").to_string(),
            ));
        }
        if let Some(d) = o.get("discovery") {
            sources.push(match d.as_str() {
                Some("openid") => KeySourceConfig::DiscoveryOpenid,
                Some("oauth") => KeySourceConfig::DiscoveryOauth,
                _ => {
                    return Err(ConfigError::new(
                        C::KeysMissing,
                        format!("registration {id}: bad discovery value"),
                    ))
                }
            });
        }
        let algorithms = match o.get("algorithms") {
            None => vec!["ES256".to_string()],
            Some(Value::Array(a)) => a
                .iter()
                .map(|x| x.as_str().unwrap_or("").to_string())
                .collect(),
            Some(_) => {
                return Err(ConfigError::new(
                    C::AlgForbidden,
                    format!("registration {id}: algorithms must be a list"),
                ))
            }
        };
        let reg = Registration {
            id: id.clone(),
            issuer: o
                .get("issuer")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            keys: if sources.len() == 1 {
                sources.pop()
            } else {
                None
            },
            tenant,
            aud_tenants: None,
            algorithms,
            max_lifetime: None,
            policy: None,
            claude_tag,
            subject_prefix_rule: None,
            extra_typs: false,
            validated: false,
        };
        let raw = RawExtras {
            n_sources: if o.contains_key("jwks") as u8
                + o.contains_key("jwks_uri") as u8
                + o.contains_key("discovery") as u8
                == 1
            {
                1
            } else {
                (o.contains_key("jwks") as u8
                    + o.contains_key("jwks_uri") as u8
                    + o.contains_key("discovery") as u8) as usize
            },
            issuer_given: o.contains_key("issuer"),
            policy: o.get("policy").cloned(),
            aud_tenants: o.get("aud_tenants").cloned(),
            max_lifetime: o.get("max_lifetime").cloned(),
        };
        reg.resolve_with(Some(raw))
    }

    /// Apply the profile and validate in the documented order.
    pub(crate) fn resolve(self) -> Result<Registration, ConfigError> {
        self.resolve_with(None)
    }

    fn resolve_with(mut self, raw: Option<RawExtras>) -> Result<Registration, ConfigError> {
        if self.validated {
            return Ok(self);
        }
        let id = self.id.clone();
        let err = |c, m: String| Err(ConfigError::new(c, format!("registration {id}: {m}")));
        let n_sources = raw
            .as_ref()
            .map(|r| r.n_sources)
            .unwrap_or(self.keys.is_some() as usize);
        if self.claude_tag {
            let org = self
                .tenant
                .as_ref()
                .map(|t| t.value.clone())
                .unwrap_or_default();
            if org.is_empty() {
                return err(
                    C::TenantRequired,
                    "the Claude Tag profile needs the org".into(),
                );
            }
            let issuer_conflict =
                if raw.as_ref().is_some_and(|r| r.issuer_given) || !self.issuer.is_empty() {
                    self.issuer != CLAUDE_TAG_ISSUER
                } else {
                    false
                };
            let lifetime_given = self.max_lifetime.is_some()
                || raw.as_ref().is_some_and(|r| r.max_lifetime.is_some());
            if issuer_conflict
                || n_sources != 0
                || self.algorithms != ["ES256"]
                || lifetime_given
                || self.tenant.as_ref().map(|t| t.claim.as_str()) != Some("tenant")
            {
                return err(
                    C::PolicyInvalid,
                    "the Claude Tag profile sets the issuer, keys, algorithms, lifetime and tenant claim itself".into(),
                );
            }
            self.issuer = CLAUDE_TAG_ISSUER.into();
            self.keys = Some(KeySourceConfig::JwksUri(CLAUDE_TAG_JWKS_URI.into()));
            self.max_lifetime = Some(600);
            self.subject_prefix_rule =
                Some(format!("wimse://identity.anthropic.com/org/{org}/agent/"));
            self.extra_typs = true;
        }
        // issuer_invalid
        if let Err(e) = check_issuer_url(&self.issuer, false, false) {
            return err(C::IssuerInvalid, e);
        }
        // keys_missing
        let n = if self.claude_tag { 1 } else { n_sources };
        match (&self.keys, n) {
            (Some(KeySourceConfig::Jwks(j)), 1) => match parse_jwks(j) {
                Ok(keys) if !keys.is_empty() => {}
                Ok(_) => return err(C::KeysMissing, "the JWK Set has no usable key".into()),
                Err(e) => return err(C::KeysMissing, e),
            },
            (Some(KeySourceConfig::JwksUri(u)), 1) => {
                if let Err(e) = check_issuer_url(u, false, true) {
                    return err(C::KeysMissing, format!("jwks_uri: {e}"));
                }
            }
            (Some(_), 1) => {}
            _ => {
                return err(
                    C::KeysMissing,
                    "set exactly one of jwks, jwks_uri, discovery".into(),
                )
            }
        }
        // alg_forbidden
        if self.algorithms.is_empty() {
            return err(C::AlgForbidden, "empty algorithm allow-list".into());
        }
        if let Some(a) = self.algorithms.iter().find(|a| !is_supported_alg(a)) {
            return err(C::AlgForbidden, format!("algorithm {a:?} is not allowed"));
        }
        // policy_missing / policy_invalid
        if let Some(r) = &raw {
            match &r.policy {
                None => return err(C::PolicyMissing, "a policy is required".into()),
                Some(p) => self.policy = Some(policy_from_json(p)?),
            }
            if let Some(at) = &r.aud_tenants {
                self.aud_tenants = Some(str_list(at, "aud_tenants")?);
            }
            if let Some(ml) = &r.max_lifetime {
                match ml.as_i64() {
                    Some(v) if v > 0 && ml.is_i64() => self.max_lifetime = Some(v),
                    _ => {
                        return err(
                            C::PolicyInvalid,
                            "max_lifetime must be a positive integer".into(),
                        )
                    }
                }
            }
        }
        let Some(policy) = &self.policy else {
            return err(C::PolicyMissing, "a policy is required".into());
        };
        if let Some(t) = &self.tenant {
            if t.claim.is_empty() || t.value.is_empty() {
                return err(
                    C::PolicyInvalid,
                    "a tenant pin needs a claim and a non-empty value".into(),
                );
            }
        }
        if self.aud_tenants.as_ref().is_some_and(Vec::is_empty) {
            return err(
                C::PolicyInvalid,
                "aud_tenants must not be empty (omit it)".into(),
            );
        }
        if self.max_lifetime.is_some_and(|v| v <= 0) {
            return err(C::PolicyInvalid, "max_lifetime must be positive".into());
        }
        validate_policy(policy)?;
        // policy_issuer_only
        let tenant_claim = self.tenant.as_ref().map(|t| t.claim.as_str());
        if !constrains_agents(policy, tenant_claim) && self.subject_prefix_rule.is_none() {
            return err(
                C::PolicyIssuerOnly,
                "the policy must restrict agents (subjects, subject_prefix or claims), not only the issuer".into(),
            );
        }
        self.validated = true;
        Ok(self)
    }
}

struct RawExtras {
    n_sources: usize,
    issuer_given: bool,
    policy: Option<Value>,
    aud_tenants: Option<Value>,
    max_lifetime: Option<Value>,
}

fn str_list(v: &Value, what: &str) -> Result<Vec<String>, ConfigError> {
    v.as_array()
        .and_then(|a| {
            a.iter()
                .map(|x| x.as_str().map(str::to_string))
                .collect::<Option<Vec<_>>>()
        })
        .ok_or_else(|| {
            ConfigError::new(
                C::PolicyInvalid,
                format!("{what} must be a list of strings"),
            )
        })
}

/// Build a [`Policy`] from its JSON form.
pub fn policy_from_json(v: &Value) -> Result<Policy, ConfigError> {
    let o = v
        .as_object()
        .ok_or_else(|| ConfigError::new(C::PolicyInvalid, "policy must be an object"))?;
    const KNOWN: &[&str] = &[
        "subjects",
        "subject_prefix",
        "claims",
        "scopes",
        "default_scope",
        "resources",
    ];
    if let Some(k) = o.keys().find(|k| !KNOWN.contains(&k.as_str())) {
        return Err(ConfigError::new(
            C::PolicyInvalid,
            format!("unknown policy field {k}"),
        ));
    }
    let opt_list = |k: &str| {
        o.get(k)
            .map(|x| str_list(x, &format!("policy {k}")))
            .transpose()
    };
    let opt_str = |k: &str| -> Result<Option<String>, ConfigError> {
        match o.get(k) {
            None => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(_) => Err(ConfigError::new(
                C::PolicyInvalid,
                format!("policy {k} must be a string"),
            )),
        }
    };
    let claims = match o.get("claims") {
        None => None,
        Some(Value::Object(m)) => {
            let mut out = BTreeMap::new();
            for (k, val) in m {
                out.insert(k.clone(), str_list(val, &format!("policy claims[{k}]"))?);
            }
            Some(out)
        }
        Some(_) => {
            return Err(ConfigError::new(
                C::PolicyInvalid,
                "policy claims must be an object",
            ))
        }
    };
    Ok(Policy {
        subjects: opt_list("subjects")?,
        subject_prefix: opt_str("subject_prefix")?,
        claims,
        scopes: opt_list("scopes")?,
        default_scope: opt_str("default_scope")?,
        resources: opt_list("resources")?,
        check: None,
    })
}

fn validate_policy(p: &Policy) -> Result<(), ConfigError> {
    if p.subjects.as_ref().is_some_and(Vec::is_empty) {
        return Err(ConfigError::new(
            C::PolicyInvalid,
            "policy subjects must not be empty (omit it instead)",
        ));
    }
    if let Some(c) = &p.claims {
        if c.contains_key("nickname") {
            return Err(ConfigError::new(
                C::PolicyInvalid,
                "policy cannot authorize on nickname",
            ));
        }
    }
    if let Some(d) = &p.default_scope {
        let allowed = p.scopes.clone().unwrap_or_default();
        if d.split(' ')
            .any(|s| !s.is_empty() && !allowed.iter().any(|a| a == s))
        {
            return Err(ConfigError::new(
                C::PolicyInvalid,
                "policy default_scope must be within scopes",
            ));
        }
    }
    Ok(())
}

fn constrains_agents(p: &Policy, tenant_claim: Option<&str>) -> bool {
    p.subjects.as_ref().is_some_and(|s| !s.is_empty())
        || p.subject_prefix.as_ref().is_some_and(|s| !s.is_empty())
        || p.claims.as_ref().is_some_and(|c| {
            c.iter().any(|(k, v)| {
                k != "iss" && k != "aud" && Some(k.as_str()) != tenant_claim && !v.is_empty()
            })
        })
}

/// https URL with a host, no userinfo and no `?` (unless `allow_query`) or `#`.
/// `allow_loopback_http` admits http://localhost, 127.0.0.1 and [::1] (authorization server only).
pub(crate) fn check_issuer_url(
    value: &str,
    allow_loopback_http: bool,
    allow_query: bool,
) -> Result<(), String> {
    let bad = || {
        Err(format!(
            "must be an https URL without query or fragment: {:?}",
            value.chars().take(80).collect::<String>()
        ))
    };
    let rest = if let Some(r) = value.strip_prefix("https://") {
        r
    } else if let Some(r) = value
        .strip_prefix("http://")
        .filter(|_| allow_loopback_http)
    {
        let host = authority(r);
        let hostname = if host.starts_with('[') {
            host.split(']')
                .next()
                .map(|h| format!("{h}]"))
                .unwrap_or_default()
        } else {
            host.split(':').next().unwrap_or("").to_string()
        };
        if !["localhost", "127.0.0.1", "[::1]"].contains(&hostname.as_str()) {
            return bad();
        }
        r
    } else {
        return bad();
    };
    let auth = authority(rest);
    if auth.is_empty()
        || auth.contains('@')
        || value.contains('#')
        || (value.contains('?') && !allow_query)
    {
        return bad();
    }
    if auth.chars().any(|c| c.is_whitespace() || c.is_control())
        || value.chars().any(char::is_control)
    {
        return bad();
    }
    let host = if auth.starts_with('[') {
        auth.split(']').next().unwrap_or("")
    } else {
        auth.split(':').next().unwrap_or("")
    };
    if host.is_empty() || host == "[" {
        return bad();
    }
    Ok(())
}

fn authority(rest: &str) -> &str {
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    &rest[..end]
}

pub(crate) fn check_unambiguous(regs: &[Registration]) -> Result<(), ConfigError> {
    for (i, a) in regs.iter().enumerate() {
        for b in &regs[i + 1..] {
            if a.id == b.id {
                return Err(ConfigError::new(
                    C::IssuerAmbiguous,
                    format!("duplicate registration id {}", a.id),
                ));
            }
            if a.issuer != b.issuer {
                continue;
            }
            let ok = matches!((&a.tenant, &b.tenant), (Some(x), Some(y)) if x.claim == y.claim && x.value != y.value);
            if !ok {
                return Err(ConfigError::new(
                    C::IssuerAmbiguous,
                    format!(
                        "registrations {} and {} for {} could match the same grant",
                        a.id, b.id, a.issuer
                    ),
                ));
            }
        }
    }
    Ok(())
}
