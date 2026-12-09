//! The Workload Authorization Grant verifier (docs/design.md section 4).

use crate::config::{check_issuer_url, check_unambiguous, Registration};
use crate::errors::{ConfigError, ConfigErrorCode as C, Reason, WagError};
use crate::jose::{is_supported_alg, parse_compact, PublicKey};
use crate::keys::{Fetcher, KeySource, NoFetcher};
use crate::replay::{replay_key, MemoryReplayStore, ReplayStore};
use serde_json::{Map, Value};
use std::sync::Arc;

const WAG_TYP: &str = "oauth-wag+jwt";

/// The identity to key agent records on: never `subject` alone.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AgentKey {
    pub issuer: String,
    pub tenant: Option<String>,
    pub subject: String,
}

/// A Workload Authorization Grant that passed every check.
#[derive(Clone, Debug)]
pub struct VerifiedGrant {
    pub agent: AgentKey,
    /// Granted scope (space-separated; may be empty).
    pub scope: String,
    /// Every claim (nickname is display-only).
    pub claims: Map<String, Value>,
    /// Id of the matched registration.
    pub registration: String,
    pub jti: String,
    pub expires_at: f64,
    pub resource: Option<String>,
}

impl VerifiedGrant {
    /// The granted scopes as a list.
    pub fn scopes(&self) -> Vec<&str> {
        self.scope.split(' ').filter(|s| !s.is_empty()).collect()
    }
    /// The display nickname, if any.
    pub fn nickname(&self) -> Option<&str> {
        self.claims.get("nickname").and_then(Value::as_str)
    }
}

/// Request parameters for [`Verifier::verify`].
#[derive(Clone, Debug, Default)]
pub struct VerifyRequest<'a> {
    pub resource: Option<&'a str>,
    pub scope: Option<&'a str>,
    /// Override the clock (Unix seconds).
    pub now: Option<f64>,
}

/// Verifier settings (docs/design.md section 3).
#[derive(Clone, Debug)]
pub struct VerifierConfig {
    /// This authorization server's issuer identifier: the accepted `aud`.
    pub issuer: String,
    /// Also accepted as `aud` if set.
    pub token_endpoint: Option<String>,
    pub clock_skew: i64,
    pub max_lifetime: i64,
    pub require_resource: bool,
    pub key_cache_ttl: i64,
    pub key_refetch_interval: i64,
}

impl VerifierConfig {
    /// Defaults: 30 s skew, 300 s max lifetime, 300 s key cache, 30 s refetch interval.
    pub fn new(issuer: impl Into<String>) -> Self {
        VerifierConfig {
            issuer: issuer.into(),
            token_endpoint: None,
            clock_skew: 30,
            max_lifetime: 300,
            require_resource: false,
            key_cache_ttl: 300,
            key_refetch_interval: 30,
        }
    }

    /// Build from the JSON shape of the test vectors.
    pub fn from_json(v: &Value) -> Result<Self, ConfigError> {
        let o = v
            .as_object()
            .ok_or_else(|| ConfigError::new(C::VerifierInvalid, "verifier must be an object"))?;
        const KNOWN: &[&str] = &[
            "issuer",
            "token_endpoint",
            "clock_skew",
            "max_lifetime",
            "require_resource",
            "key_cache_ttl",
            "key_refetch_interval",
        ];
        if let Some(k) = o.keys().find(|k| !KNOWN.contains(&k.as_str())) {
            return Err(ConfigError::new(
                C::VerifierInvalid,
                format!("unknown verifier field {k}"),
            ));
        }
        if let Some(k) = o
            .iter()
            .find(|(k, v)| v.is_null() && k.as_str() != "token_endpoint")
            .map(|(k, _)| k)
        {
            return Err(ConfigError::new(
                C::VerifierInvalid,
                format!("{k} must not be null"),
            ));
        }
        let issuer = v
            .get("issuer")
            .and_then(Value::as_str)
            .ok_or_else(|| ConfigError::new(C::IssuerInvalid, "issuer is required"))?;
        let mut c = VerifierConfig::new(issuer);
        c.token_endpoint = match v.get("token_endpoint") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(s.clone()),
            Some(_) => {
                return Err(ConfigError::new(
                    C::IssuerInvalid,
                    "token_endpoint must be a string",
                ))
            }
        };
        let int = |k: &str, d: i64| -> Result<i64, ConfigError> {
            match v.get(k) {
                None => Ok(d),
                Some(x) => json_int(x).ok_or_else(|| {
                    ConfigError::new(C::VerifierInvalid, format!("{k} must be an integer"))
                }),
            }
        };
        c.clock_skew = int("clock_skew", 30)?;
        c.max_lifetime = int("max_lifetime", 300)?;
        c.key_cache_ttl = int("key_cache_ttl", 300)?;
        c.key_refetch_interval = int("key_refetch_interval", 30)?;
        c.require_resource = match v.get("require_resource") {
            None => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => {
                return Err(ConfigError::new(
                    C::VerifierInvalid,
                    "require_resource must be a boolean",
                ))
            }
        };
        Ok(c)
    }
}

/// Verifies Workload Authorization Grants presented at a token endpoint. Immutable once built.
pub struct Verifier {
    cfg: VerifierConfig,
    regs: Vec<Registration>,
    sources: Vec<KeySource>,
    replay: Arc<dyn ReplayStore>,
    fetcher: Arc<dyn Fetcher>,
}

impl std::fmt::Debug for Verifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Verifier")
            .field("cfg", &self.cfg)
            .field("registrations", &self.regs)
            .finish_non_exhaustive()
    }
}

/// Builds a [`Verifier`].
#[allow(missing_debug_implementations)]
pub struct VerifierBuilder {
    cfg: VerifierConfig,
    regs: Vec<Result<Registration, ConfigError>>,
    replay: Option<Arc<dyn ReplayStore>>,
    fetcher: Option<Arc<dyn Fetcher>>,
}

impl VerifierBuilder {
    pub fn registration(mut self, r: Registration) -> Self {
        self.regs.push(Ok(r));
        self
    }
    /// Add a registration from its JSON form (errors surface in [`VerifierBuilder::build`]).
    pub fn registration_json(mut self, v: &Value) -> Self {
        self.regs.push(Registration::from_json(v));
        self
    }
    pub fn replay_store(mut self, s: Arc<dyn ReplayStore>) -> Self {
        self.replay = Some(s);
        self
    }
    pub fn fetcher(mut self, f: Arc<dyn Fetcher>) -> Self {
        self.fetcher = Some(f);
        self
    }

    /// Validate everything and build the verifier.
    pub fn build(self) -> Result<Verifier, ConfigError> {
        let c = &self.cfg;
        check_issuer_url(&c.issuer, true, false)
            .map_err(|e| ConfigError::new(C::IssuerInvalid, format!("issuer {e}")))?;
        if let Some(t) = &c.token_endpoint {
            check_issuer_url(t, true, false)
                .map_err(|e| ConfigError::new(C::IssuerInvalid, format!("token_endpoint {e}")))?;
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
            regs.push(r?.resolve()?);
        }
        check_unambiguous(&regs)?;
        let sources = regs
            .iter()
            .map(|r| KeySource::new(r, c.key_cache_ttl as f64, c.key_refetch_interval as f64))
            .collect();
        Ok(Verifier {
            cfg: self.cfg,
            regs,
            sources,
            replay: self
                .replay
                .unwrap_or_else(|| Arc::new(MemoryReplayStore::default())),
            fetcher: self.fetcher.unwrap_or_else(default_fetcher),
        })
    }
}

#[cfg(feature = "reqwest")]
pub(crate) fn default_fetcher() -> Arc<dyn Fetcher> {
    match crate::keys::ReqwestFetcher::new() {
        Ok(f) => Arc::new(f),
        Err(_) => Arc::new(NoFetcher),
    }
}

#[cfg(not(feature = "reqwest"))]
pub(crate) fn default_fetcher() -> Arc<dyn Fetcher> {
    Arc::new(NoFetcher)
}

/// The default fetcher of an ID-JAG verifier with `allow_loopback` (development only).
#[cfg(feature = "reqwest")]
pub(crate) fn default_loopback_fetcher() -> Arc<dyn Fetcher> {
    match crate::keys::ReqwestFetcher::loopback() {
        Ok(f) => Arc::new(f),
        Err(_) => Arc::new(NoFetcher),
    }
}

#[cfg(not(feature = "reqwest"))]
pub(crate) fn default_loopback_fetcher() -> Arc<dyn Fetcher> {
    Arc::new(NoFetcher)
}

/// An integer setting: JSON integers and integral floats (30 and 30.0 are the same JSON number).
pub(crate) fn json_int(v: &Value) -> Option<i64> {
    v.as_i64().or_else(|| {
        v.as_f64()
            .filter(|f| f.fract() == 0.0 && f.abs() < 9.0e15)
            .map(|f| f as i64)
    })
}

pub(crate) fn fail<T>(reason: Reason, detail: impl Into<String>) -> Result<T, WagError> {
    Err(WagError::new(reason, detail))
}

pub(crate) fn now_unix() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

pub(crate) fn norm_typ(v: &Value) -> Result<String, ()> {
    let s = v.as_str().ok_or(())?;
    let lower = s.to_ascii_lowercase();
    Ok(lower
        .strip_prefix("application/")
        .map(str::to_string)
        .unwrap_or(lower))
}

pub(crate) fn req<'a>(c: &'a Map<String, Value>, name: &str) -> Result<&'a Value, WagError> {
    c.get(name)
        .ok_or_else(|| WagError::new(Reason::ClaimMissing, format!("{name} is required")))
}

pub(crate) fn req_str<'a>(c: &'a Map<String, Value>, name: &str) -> Result<&'a str, WagError> {
    match req(c, name)? {
        Value::String(s) if !s.is_empty() => Ok(s),
        _ => fail(
            Reason::ClaimInvalid,
            format!("{name} must be a non-empty string"),
        ),
    }
}

pub(crate) fn num(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64().filter(|f| f.is_finite()),
        _ => None,
    }
}

pub(crate) fn req_num(c: &Map<String, Value>, name: &str) -> Result<f64, WagError> {
    num(req(c, name)?)
        .ok_or_else(|| WagError::new(Reason::ClaimInvalid, format!("{name} must be a number")))
}

pub(crate) fn split(scope: Option<&str>) -> Vec<String> {
    // Linear time: a huge scope parameter must not cost quadratic work.
    let mut seen = std::collections::HashSet::new();
    let mut out: Vec<String> = Vec::new();
    for s in scope.unwrap_or("").split(' ') {
        if !s.is_empty() && seen.insert(s) {
            out.push(s.to_string());
        }
    }
    out
}

/// Step 13: expired, not_yet_valid, lifetime_exceeded.
pub(crate) fn check_times(
    exp: f64,
    iat: f64,
    nbf: Option<f64>,
    now: f64,
    skew: f64,
    max_life: f64,
) -> Result<(), WagError> {
    if now >= exp + skew {
        return fail(Reason::Expired, "the grant has expired");
    }
    if nbf.is_some_and(|n| n > now + skew) || iat > now + skew {
        return fail(
            Reason::NotYetValid,
            "the grant is not valid yet (nbf/iat in the future)",
        );
    }
    if exp - iat > max_life {
        return fail(
            Reason::LifetimeExceeded,
            format!("exp - iat exceeds {max_life} seconds"),
        );
    }
    Ok(())
}

/// Step 14: `aud_tenant` against the registration's list.
pub(crate) fn check_aud_tenant(
    c: &Map<String, Value>,
    aud_tenants: Option<&[String]>,
) -> Result<(), WagError> {
    match aud_tenants {
        Some(list) => {
            let ok = c
                .get("aud_tenant")
                .and_then(Value::as_str)
                .is_some_and(|t| list.iter().any(|x| x == t));
            if !ok {
                return fail(
                    Reason::AudTenantInvalid,
                    "aud_tenant is missing or not configured for this registration",
                );
            }
        }
        None => {
            if c.contains_key("aud_tenant") {
                return fail(
                    Reason::AudTenantInvalid,
                    "aud_tenant is present but this registration configures none",
                );
            }
        }
    }
    Ok(())
}

/// Policy `subjects`, `subject_prefix` and `claims` (agent_not_allowed).
pub(crate) fn check_subject_policy(
    sub: &str,
    c: &Map<String, Value>,
    subjects: Option<&[String]>,
    prefix: Option<&str>,
    claims: Option<&std::collections::BTreeMap<String, Vec<String>>>,
    who: &str,
) -> Result<(), WagError> {
    if subjects.is_some_and(|l| !l.iter().any(|x| x == sub)) {
        return fail(
            Reason::AgentNotAllowed,
            format!("this {who} is not allowed"),
        );
    }
    if prefix.is_some_and(|p| !sub.starts_with(p)) {
        return fail(
            Reason::AgentNotAllowed,
            format!("this {who} is not allowed"),
        );
    }
    for (name, allowed) in claims.into_iter().flatten() {
        if !claim_matches(c.get(name), allowed) {
            return fail(
                Reason::AgentNotAllowed,
                format!("claim {name} does not match the policy"),
            );
        }
    }
    Ok(())
}

pub(crate) fn claim_matches(value: Option<&Value>, allowed: &[String]) -> bool {
    match value {
        Some(Value::String(s)) => allowed.iter().any(|a| a == s),
        Some(Value::Array(a)) => a
            .iter()
            .any(|v| v.as_str().is_some_and(|s| allowed.iter().any(|x| x == s))),
        _ => false,
    }
}

impl Verifier {
    /// Start building a verifier for the authorization server `issuer`.
    pub fn builder(cfg: VerifierConfig) -> VerifierBuilder {
        VerifierBuilder {
            cfg,
            regs: Vec::new(),
            replay: None,
            fetcher: None,
        }
    }

    /// The settings.
    pub fn config(&self) -> &VerifierConfig {
        &self.cfg
    }

    /// Verify a grant from a token request.
    pub async fn verify(
        &self,
        assertion: &str,
        req_: VerifyRequest<'_>,
    ) -> Result<VerifiedGrant, WagError> {
        let now = req_.now.unwrap_or_else(now_unix);
        // 1
        let p = parse_compact(assertion).map_err(|e| WagError::new(Reason::Malformed, e))?;
        let (h, c) = (&p.header, &p.payload);
        // 2
        let typ = match h.get("typ") {
            None => None,
            Some(v) => Some(
                norm_typ(v)
                    .map_err(|_| WagError::new(Reason::TypInvalid, "typ must be a string"))?,
            ),
        };
        let typ_ok = typ.as_deref() == Some(WAG_TYP);
        if !typ_ok && typ.as_deref().is_some_and(|t| t != "jwt") {
            return fail(Reason::TypInvalid, format!("typ must be {WAG_TYP:?}"));
        }
        // 3
        let alg = match h.get("alg").and_then(Value::as_str) {
            Some(a) if is_supported_alg(a) => a,
            _ => {
                return fail(
                    Reason::AlgNotAllowed,
                    "alg is missing, none, HMAC or unsupported",
                )
            }
        };
        // 4
        if h.contains_key("crit") {
            return fail(
                Reason::CritUnsupported,
                "crit header parameters are not supported",
            );
        }
        // 5
        let iss = req_str(c, "iss")?;
        // 6
        let same: Vec<usize> = (0..self.regs.len())
            .filter(|&i| self.regs[i].issuer == iss)
            .collect();
        if same.is_empty() {
            return fail(
                Reason::IssuerUnknown,
                "the issuer is not registered at this authorization server",
            );
        }
        let hits: Vec<usize> = same
            .into_iter()
            .filter(|&i| match &self.regs[i].tenant {
                None => true,
                Some(t) => c.get(&t.claim).and_then(Value::as_str) == Some(t.value.as_str()),
            })
            .collect();
        let ri = match hits.as_slice() {
            [] => {
                return fail(
                    Reason::TenantUnknown,
                    "the issuer is registered, but not for this tenant",
                )
            }
            [i] => *i,
            _ => {
                return fail(
                    Reason::IssuerAmbiguous,
                    "the grant matches more than one registration",
                )
            }
        };
        let reg = &self.regs[ri];
        // 6b
        if !typ_ok && !reg.extra_typs {
            return fail(Reason::TypInvalid, format!("typ must be {WAG_TYP:?}"));
        }
        // 7
        if !reg.algorithms.iter().any(|a| a == alg) {
            return fail(
                Reason::AlgNotAllowed,
                format!("alg {alg} is not allowed for this issuer"),
            );
        }
        // 8
        let kid = match h.get("kid") {
            None => None,
            Some(Value::String(s)) if !s.is_empty() => Some(s.as_str()),
            Some(_) => return fail(Reason::KeyNotFound, "kid must be a non-empty string"),
        };
        let keys: Vec<PublicKey> = self.sources[ri]
            .keys_for(kid, alg, now, self.fetcher.as_ref())
            .await?;
        // 9
        if !keys
            .iter()
            .any(|k| k.verify(alg, &p.signing_input, &p.signature))
        {
            return fail(Reason::SignatureInvalid, "signature does not verify");
        }
        // 10
        let sub = req_str(c, "sub")?;
        let aud: Vec<&str> = match req(c, "aud")? {
            Value::String(s) => vec![s.as_str()],
            Value::Array(a) if !a.is_empty() && a.iter().all(Value::is_string) => {
                a.iter().filter_map(Value::as_str).collect()
            }
            _ => {
                return fail(
                    Reason::ClaimInvalid,
                    "aud must be a string or a non-empty array of strings",
                )
            }
        };
        let exp = req_num(c, "exp")?;
        let iat = req_num(c, "iat")?;
        let jti = req_str(c, "jti")?;
        if exp <= iat {
            return fail(Reason::ClaimInvalid, "exp must be later than iat");
        }
        let nbf = match c.get("nbf") {
            None => None,
            Some(v) => Some(
                num(v)
                    .ok_or_else(|| WagError::new(Reason::ClaimInvalid, "nbf must be a number"))?,
            ),
        };
        let grant_scope = match c.get("scope") {
            None => None,
            Some(Value::String(s)) => Some(s.as_str()),
            Some(_) => return fail(Reason::ClaimInvalid, "scope must be a string"),
        };
        if c.get("nickname").is_some_and(|n| !n.is_string()) {
            return fail(Reason::ClaimInvalid, "nickname must be a string");
        }
        // 11
        if c.contains_key("cnf") {
            return fail(
                Reason::CnfUnsupported,
                "cnf (proof of possession) is not supported",
            );
        }
        // 12
        let accepted =
            |a: &str| a == self.cfg.issuer || self.cfg.token_endpoint.as_deref() == Some(a);
        if aud.len() != 1 || !accepted(aud[0]) {
            return fail(
                Reason::AudMismatch,
                "aud must be exactly this authorization server's issuer",
            );
        }
        // 13
        let s = self.cfg.clock_skew as f64;
        let max_life = reg.max_lifetime.unwrap_or(self.cfg.max_lifetime) as f64;
        check_times(exp, iat, nbf, now, s, max_life)?;
        // 14
        check_aud_tenant(c, reg.aud_tenants.as_deref())?;
        // 15
        let pol = reg
            .policy
            .as_ref()
            .ok_or_else(|| WagError::new(Reason::AgentNotAllowed, "no policy"))?;
        if let Some(prefix) = &reg.subject_prefix_rule {
            let id = sub.strip_prefix(prefix.as_str());
            if !id.is_some_and(|id| {
                !id.is_empty()
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            }) {
                return fail(
                    Reason::AgentNotAllowed,
                    "sub does not belong to the pinned organization",
                );
            }
        }
        check_subject_policy(
            sub,
            c,
            pol.subjects.as_deref(),
            pol.subject_prefix.as_deref(),
            pol.claims.as_ref(),
            "agent",
        )?;
        // 16
        let resource = req_.resource.filter(|r| !r.is_empty());
        match resource {
            None if self.cfg.require_resource => {
                return fail(
                    Reason::ResourceMissing,
                    "the resource parameter is required",
                )
            }
            Some(r)
                if pol
                    .resources
                    .as_ref()
                    .is_some_and(|l| !l.iter().any(|x| x == r)) =>
            {
                return fail(Reason::ResourceNotAllowed, "this resource is not allowed")
            }
            _ => {}
        }
        // 17
        let requested = split(req_.scope);
        let asserted = split(grant_scope);
        let allowed: &[String] = pol.scopes.as_deref().unwrap_or(&[]);
        let granted = if !requested.is_empty() {
            if !asserted.is_empty() && requested.iter().any(|r| !asserted.contains(r)) {
                return fail(
                    Reason::ScopeNotAllowed,
                    "requested scope exceeds the grant's scope",
                );
            }
            if requested.iter().any(|r| !allowed.contains(r)) {
                return fail(
                    Reason::ScopeNotAllowed,
                    "a requested scope is not allowed for this agent",
                );
            }
            requested.join(" ")
        } else if !asserted.is_empty() {
            let g: Vec<String> = asserted
                .into_iter()
                .filter(|a| allowed.contains(a))
                .collect();
            if g.is_empty() {
                return fail(
                    Reason::ScopeNotAllowed,
                    "none of the grant's scopes is allowed for this agent",
                );
            }
            g.join(" ")
        } else {
            split(pol.default_scope.as_deref()).join(" ")
        };
        let tenant = reg.tenant.as_ref().map(|t| t.value.clone());
        let grant = VerifiedGrant {
            agent: AgentKey {
                issuer: iss.to_string(),
                tenant: tenant.clone(),
                subject: sub.to_string(),
            },
            scope: granted,
            claims: c.clone(),
            registration: reg.id.clone(),
            jti: jti.to_string(),
            expires_at: exp,
            resource: resource.map(str::to_string),
        };
        if let Some(check) = &pol.check {
            if !check(&grant) {
                return fail(Reason::AgentNotAllowed, "this agent is not allowed");
            }
        }
        // 18
        let ttl = (exp + s - now).ceil().max(1.0) as u64;
        let key = replay_key(
            &reg.issuer,
            reg.tenant.as_ref().map(|t| t.claim.as_str()),
            tenant.as_deref(),
            jti,
        );
        match self.replay.insert_if_absent(&key, ttl).await {
            Ok(true) => Ok(grant),
            Ok(false) => fail(Reason::Replay, "this grant's jti was already used"),
            Err(_) => fail(Reason::ReplayUnavailable, "replay store failed"),
        }
    }
}
