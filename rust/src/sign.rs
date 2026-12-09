//! Issuing Workload Authorization Grants (the Workload Identity Provider side).

use crate::config::check_issuer_url;
use crate::errors::ArgumentError;
use crate::jose::{encode_compact, SigningKey};
use serde_json::{Map, Value};

const RESERVED: &[&str] = &[
    "iss", "sub", "aud", "iat", "exp", "nbf", "jti", "cnf", "scope", "nickname",
];

/// Inputs to [`sign`].
#[derive(Clone, Debug, Default)]
pub struct SignOptions {
    /// The Workload Identity Provider's issuer identifier (https).
    pub issuer: String,
    /// The agent identifier: opaque, unique, never reassigned.
    pub subject: String,
    /// The authorization server's issuer identifier.
    pub audience: String,
    /// Put the audience in a one-element array (as Anthropic does).
    pub audience_as_array: bool,
    /// Lifetime in seconds, 1..=3600 (default 60).
    pub ttl: Option<i64>,
    /// Issue time (Unix seconds); defaults to now.
    pub now: Option<i64>,
    /// Unique grant id; 128 random bits by default.
    pub jti: Option<String>,
    pub scope: Option<String>,
    /// Display name (at most 64 code points; never used for authorization).
    pub nickname: Option<String>,
    /// Further claims (e.g. a tenant claim).
    pub claims: Map<String, Value>,
}

/// Sign a Workload Authorization Grant (`typ: oauth-wag+jwt`).
pub fn sign(key: &SigningKey, o: &SignOptions) -> Result<String, ArgumentError> {
    let bad = |m: &str| Err(ArgumentError(m.to_string()));
    if check_issuer_url(&o.issuer, false, false).is_err() {
        return bad("issuer must be an https URL without query or fragment");
    }
    if o.subject.is_empty() {
        return bad("subject must be a non-empty string");
    }
    if o.audience.is_empty() {
        return bad("audience must be non-empty");
    }
    let ttl = o.ttl.unwrap_or(60);
    if !(1..=3600).contains(&ttl) {
        return bad("ttl must be between 1 and 3600 seconds");
    }
    if o.nickname.as_ref().is_some_and(|n| n.chars().count() > 64) {
        return bad("nickname must be at most 64 characters");
    }
    if o.jti.as_ref().is_some_and(String::is_empty) {
        return bad("jti must be a non-empty string");
    }
    if let Some(k) = o.claims.keys().find(|k| RESERVED.contains(&k.as_str())) {
        return Err(ArgumentError(format!("claims cannot set {k}")));
    }
    let iat = o.now.unwrap_or_else(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    });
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
    payload.insert("iat".into(), iat.into());
    payload.insert("exp".into(), (iat + ttl).into());
    payload.insert("jti".into(), jti.into());
    if let Some(s) = &o.scope {
        payload.insert("scope".into(), s.clone().into());
    }
    if let Some(n) = &o.nickname {
        payload.insert("nickname".into(), n.clone().into());
    }
    for (k, v) in &o.claims {
        payload.insert(k.clone(), v.clone());
    }
    let mut header = Map::new();
    header.insert("typ".into(), "oauth-wag+jwt".into());
    header.insert("alg".into(), key.alg().into());
    if let Some(k) = key.kid() {
        header.insert("kid".into(), k.into());
    }
    encode_compact(&Value::Object(header), &Value::Object(payload), key).map_err(ArgumentError)
}
