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
        if let Some(k) = o
            .iter()
            .find(|(k, v)| v.is_null() && k.as_str() != "policy")
            .map(|(k, _)| k)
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
        let (keys, n_sources) = keys_from_json(o);
        let algorithms = algorithms_from_json(o.get("algorithms"), &["ES256"]);
        let reg = Registration {
            id: id.clone(),
            issuer: o
                .get("issuer")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            keys,
            tenant,
            aud_tenants: None,
            algorithms,
            max_lifetime: None,
            policy: None,
            claude_tag,
            subject_prefix_rule: None,
            extra_typs: false,
        };
        let raw = RawExtras {
            n_sources,
            issuer_given: o.contains_key("issuer"),
            policy: o.get("policy").filter(|p| !p.is_null()).cloned(),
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
        let id = self.id.clone();
        if self.claude_tag && self.subject_prefix_rule.is_some() {
            // Already expanded by an earlier validation: undo the expansion if it is intact,
            // then validate everything again (fields are public and may have been changed).
            let intact = self.issuer == CLAUDE_TAG_ISSUER
                && matches!(&self.keys, Some(KeySourceConfig::JwksUri(u)) if u == CLAUDE_TAG_JWKS_URI)
                && self.max_lifetime == Some(600);
            if !intact {
                return Err(ConfigError::new(
                    C::PolicyInvalid,
                    format!("registration {id}: the Claude Tag profile sets the issuer, keys and lifetime itself"),
                ));
            }
            self.issuer = String::new();
            self.keys = None;
            self.max_lifetime = None;
            self.subject_prefix_rule = None;
            self.extra_typs = false;
        }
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
        if let Err(e) = check_key_source(self.keys.as_ref(), n, false) {
            return err(C::KeysMissing, e);
        }
        // alg_forbidden
        if let Err(e) = check_algorithms(&self.algorithms) {
            return err(C::AlgForbidden, e);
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
                match crate::verify::json_int(ml) {
                    Some(v) if v > 0 => self.max_lifetime = Some(v),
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
        Ok(self)
    }
}

/// `keys_missing`: exactly one key source (`n` given), and a usable one.
/// Exactly one usable key source; `allow_loopback` (ID-JAG development option) admits an http
/// loopback `jwks_uri`.
pub(crate) fn check_key_source(
    keys: Option<&KeySourceConfig>,
    n: usize,
    allow_loopback: bool,
) -> Result<(), String> {
    match (keys, n) {
        (Some(KeySourceConfig::Jwks(j)), 1) => match parse_jwks(j) {
            Ok(keys) if !keys.is_empty() => Ok(()),
            Ok(_) => Err("the JWK Set has no usable key".into()),
            Err(e) => Err(e),
        },
        (Some(KeySourceConfig::JwksUri(u)), 1) => {
            check_issuer_url(u, allow_loopback, true).map_err(|e| format!("jwks_uri: {e}"))
        }
        (Some(_), 1) => Ok(()),
        _ => Err("set exactly one of jwks, jwks_uri, discovery".into()),
    }
}

/// `alg_forbidden`: a non-empty list of supported algorithms.
pub(crate) fn check_algorithms(algorithms: &[String]) -> Result<(), String> {
    if algorithms.is_empty() {
        return Err("empty algorithm allow-list".into());
    }
    match algorithms.iter().find(|a| !is_supported_alg(a)) {
        Some(a) => Err(format!("algorithm {a:?} is not allowed")),
        None => Ok(()),
    }
}

/// Key sources of a JSON registration: the configured source when exactly one valid one is
/// given, and how many were given (so `keys_missing` is reported in contract order).
pub(crate) fn keys_from_json(
    o: &serde_json::Map<String, Value>,
) -> (Option<KeySourceConfig>, usize) {
    let mut sources = Vec::new();
    if let Some(j) = o.get("jwks") {
        sources.push(KeySourceConfig::Jwks(j.clone()));
    }
    if let Some(u) = o.get("jwks_uri") {
        sources.push(KeySourceConfig::JwksUri(
            u.as_str().unwrap_or("").to_string(),
        ));
    }
    let mut bad_discovery = false;
    if let Some(d) = o.get("discovery") {
        match d.as_str() {
            Some("openid") => sources.push(KeySourceConfig::DiscoveryOpenid),
            Some("oauth") => sources.push(KeySourceConfig::DiscoveryOauth),
            // Counted as a key source so that keys_missing is reported in contract order.
            _ => bad_discovery = true,
        }
    }
    let n = ["jwks", "jwks_uri", "discovery"]
        .iter()
        .filter(|k| o.contains_key(**k))
        .count();
    let keys = if sources.len() == 1 && !bad_discovery {
        sources.pop()
    } else {
        None
    };
    (keys, n)
}

/// Algorithms of a JSON registration; a non-list is kept as an impossible algorithm so
/// `alg_forbidden` is reported in order.
pub(crate) fn algorithms_from_json(v: Option<&Value>, default: &[&str]) -> Vec<String> {
    match v {
        None => default.iter().map(|s| s.to_string()).collect(),
        Some(Value::Array(a)) => a
            .iter()
            .map(|x| x.as_str().unwrap_or("").to_string())
            .collect(),
        Some(_) => vec![String::new()],
    }
}

struct RawExtras {
    n_sources: usize,
    issuer_given: bool,
    policy: Option<Value>,
    aud_tenants: Option<Value>,
    max_lifetime: Option<Value>,
}

pub(crate) fn str_list(v: &Value, what: &str) -> Result<Vec<String>, ConfigError> {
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

/// The URL grammar of docs/design.md section 3, identical in every oauth-wag language: a literal
/// lower-case `https://`, a DNS name or bracketed IPv6 host, an optional port up to 65535, an
/// RFC 3986 path, no userinfo or fragment, and a query only if `allow_query`.
/// `allow_loopback_http` admits `http://localhost`, `http://127.0.0.1` and `http://[::1]`.
pub(crate) fn check_issuer_url(
    value: &str,
    allow_loopback_http: bool,
    allow_query: bool,
) -> Result<(), String> {
    let ok = if let Some(rest) = value.strip_prefix("https://") {
        let (host_len, rest) = host(rest);
        host_len > 0 && tail(rest, allow_query)
    } else if let Some(rest) = value
        .strip_prefix("http://")
        .filter(|_| allow_loopback_http)
    {
        ["localhost", "127.0.0.1", "[::1]"]
            .iter()
            .any(|h| rest.strip_prefix(h).is_some_and(|r| tail(r, false)))
    } else {
        false
    };
    if ok {
        Ok(())
    } else {
        Err(format!(
            "must be an https URL without userinfo, query or fragment: {:?}",
            value.chars().take(80).collect::<String>()
        ))
    }
}

/// Length of a valid host at the start of `s` (0 if none), and the rest.
pub(crate) fn host(s: &str) -> (usize, &str) {
    let b = s.as_bytes();
    if b.first() == Some(&b'[') {
        let end = b.iter().position(|&c| c == b']');
        return match end {
            Some(e)
                if e > 1
                    && b[1..e]
                        .iter()
                        .all(|c| c.is_ascii_hexdigit() || *c == b':' || *c == b'.') =>
            {
                (e + 1, &s[e + 1..])
            }
            _ => (0, s),
        };
    }
    let end = b
        .iter()
        .position(|c| !(c.is_ascii_alphanumeric() || *c == b'-' || *c == b'.'))
        .unwrap_or(b.len());
    let h = &s[..end];
    let labels_ok = !h.is_empty()
        && h.split('.').all(|l| {
            !l.is_empty()
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        });
    if labels_ok {
        (end, &s[end..])
    } else {
        (0, s)
    }
}

fn pchar_run(s: &[u8], extra: &[u8]) -> usize {
    let mut i = 0;
    while i < s.len() {
        let c = s[i];
        if c.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@".contains(&c) || extra.contains(&c) {
            i += 1;
        } else if c == b'%'
            && s.len() > i + 2
            && s[i + 1].is_ascii_hexdigit()
            && s[i + 2].is_ascii_hexdigit()
        {
            i += 3;
        } else {
            break;
        }
    }
    i
}

/// `[ ":" port ] path [ query ]` must consume everything.
pub(crate) fn tail(s: &str, allow_query: bool) -> bool {
    let mut b = s.as_bytes();
    if b.first() == Some(&b':') {
        let digits = b[1..].iter().take_while(|c| c.is_ascii_digit()).count();
        if digits == 0 || digits > 5 {
            return false;
        }
        let port: u32 = s[1..1 + digits].parse().unwrap_or(u32::MAX);
        if port > 65535 {
            return false;
        }
        b = &b[1 + digits..];
    }
    while b.first() == Some(&b'/') {
        b = &b[1 + pchar_run(&b[1..], b"")..];
    }
    if allow_query && b.first() == Some(&b'?') {
        b = &b[1 + pchar_run(&b[1..], b"/?")..];
    }
    b.is_empty()
}

pub(crate) fn check_unambiguous(regs: &[Registration]) -> Result<(), ConfigError> {
    let entries: Vec<(&str, &str, Option<&TenantPin>)> = regs
        .iter()
        .map(|r| (r.id.as_str(), r.issuer.as_str(), r.tenant.as_ref()))
        .collect();
    check_unambiguous_pins(&entries)
}

/// `issuer_ambiguous`: duplicate ids, or two `(id, issuer, pin)` entries one grant could match.
pub(crate) fn check_unambiguous_pins(
    entries: &[(&str, &str, Option<&TenantPin>)],
) -> Result<(), ConfigError> {
    for (i, (a_id, a_iss, a_pin)) in entries.iter().enumerate() {
        for (b_id, b_iss, b_pin) in &entries[i + 1..] {
            if a_id == b_id {
                return Err(ConfigError::new(
                    C::IssuerAmbiguous,
                    format!("duplicate registration id {a_id}"),
                ));
            }
            if a_iss != b_iss {
                continue;
            }
            let ok = matches!((a_pin, b_pin), (Some(x), Some(y)) if x.claim == y.claim && x.value != y.value);
            if !ok {
                return Err(ConfigError::new(
                    C::IssuerAmbiguous,
                    format!(
                        "registrations {a_id} and {b_id} for {a_iss} could match the same grant"
                    ),
                ));
            }
        }
    }
    Ok(())
}
