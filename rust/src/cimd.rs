//! Client ID Metadata Documents (CIMD): URL `client_id`s and their `private_key_jwt` keys.
//!
//! Implements `docs/design-cimd.md` (draft-ietf-oauth-client-id-metadata-document-03). A client
//! whose `client_id` is an https URL publishes its metadata there; the authorization server
//! fetches it (with an SSRF guard), validates it, caches it, and authenticates the client with the
//! document's keys:
//!
//! ```no_run
//! # #[cfg(feature = "reqwest")]
//! # async fn run(form: oauth_wag::cimd::ClientAuthForm<'_>) -> Result<(), Box<dyn std::error::Error>> {
//! use oauth_wag::cimd::{CimdSettings, ClientAuthenticator, Resolver, SafeFetcher};
//! use oauth_wag::MemoryReplayStore;
//! use std::sync::Arc;
//!
//! let mut settings = CimdSettings::new("https://as.example.com");
//! settings.token_endpoint = Some("https://as.example.com/token".into());
//! let resolver = Resolver::new(settings.clone(), Arc::new(SafeFetcher::for_documents(&settings)?))?;
//! let clients = ClientAuthenticator::new(
//!     settings.clone(),
//!     Arc::new(SafeFetcher::for_keys(&settings)?),
//!     Arc::new(MemoryReplayStore::default()),
//! )?;
//! let metadata = resolver.resolve(form.client_id.unwrap_or(""), None).await?;
//! let client_id = clients.authenticate(&form, &metadata, None).await?; // then an ID-JAG verifier
//! # let _ = client_id; Ok(()) }
//! ```
//!
//! Failures are [`WagError`]s mapped with the CIMD reason table ([`Profile::Cimd`]):
//! `invalid_client`, with `client_metadata_unavailable` as HTTP 503.

use crate::config::KeySourceConfig;
use crate::config::{check_issuer_url, host as url_host, tail as url_tail};
use crate::errors::{ConfigError, ConfigErrorCode as C, Profile, Reason, WagError};
use crate::jose::{is_supported_alg, parse_compact, PublicKey, PRIVATE_MEMBERS};
use crate::keys::{BoxFuture, Fetcher, KeySource};
use crate::replay::ReplayStore;
use crate::verify::{json_int, norm_typ, now_unix, num};
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};

/// The `client_assertion_type` of `private_key_jwt` (RFC 7523 section 2.2).
pub const CLIENT_ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const JWT_BEARER: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const AUTH_METHODS: &[&str] = &["private_key_jwt", "none"];
const ASSERTION_TYPS: &[&str] = &["client-authentication+jwt", "jwt"];

fn refuse(reason: Reason, detail: impl Into<String>) -> WagError {
    WagError::with_profile(Profile::Cimd, reason, detail)
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

// --------------------------------------------------------------------------- settings

/// How this authorization server accepts CIMD clients (design-cimd.md section 2).
///
/// Validated by [`CimdSettings::from_json`], [`Resolver::new`] and [`ClientAuthenticator::new`]
/// (`issuer_invalid` for `issuer` and `token_endpoint`, `verifier_invalid` otherwise).
#[derive(Clone, Debug, PartialEq)]
pub struct CimdSettings {
    /// This AS's issuer identifier (client-assertion `aud`).
    pub issuer: String,
    /// Also accepted as client-assertion `aud`.
    pub token_endpoint: Option<String>,
    /// Other identifiers this AS trusts; a `client_id` equal to one is refused.
    pub trusted_identifiers: Vec<String>,
    /// If set, only these hosts (exact names, or `*.example.com` for any subdomain).
    pub allowed_hosts: Option<Vec<String>>,
    /// Allow a query component in `client_id`.
    pub allow_query: bool,
    /// Supported methods in preference order: `private_key_jwt` and/or `none`.
    pub auth_methods: Vec<String>,
    pub grant_types: Vec<String>,
    pub response_types: Vec<String>,
    pub max_document_bytes: i64,
    /// Hard deadline for one fetch, in seconds (0, 60].
    pub fetch_timeout: f64,
    pub min_cache_ttl: i64,
    pub max_cache_ttl: i64,
    /// Seconds before a `client_id` whose fetch failed is fetched again [0, 86400].
    pub min_fetch_interval: f64,
    /// Bound on cached documents and on remembered failures (oldest evicted first).
    pub max_entries: i64,
    /// Read limit for a document's `jwks_uri` key set, in bytes.
    pub max_jwks_bytes: i64,
    pub clock_skew: i64,
    pub max_assertion_lifetime: i64,
    /// Development only: `localhost`/loopback hosts and addresses, and `http` for them.
    pub allow_loopback: bool,
}

impl CimdSettings {
    /// The defaults of design-cimd.md section 2 (not validated until used).
    pub fn new(issuer: impl Into<String>) -> Self {
        CimdSettings {
            issuer: issuer.into(),
            token_endpoint: None,
            trusted_identifiers: Vec::new(),
            allowed_hosts: None,
            allow_query: false,
            auth_methods: AUTH_METHODS.iter().map(|s| s.to_string()).collect(),
            grant_types: vec![
                "authorization_code".into(),
                "refresh_token".into(),
                JWT_BEARER.into(),
            ],
            response_types: vec!["code".into()],
            max_document_bytes: 5120,
            fetch_timeout: 5.0,
            min_cache_ttl: 300,
            max_cache_ttl: 86400,
            min_fetch_interval: 10.0,
            max_entries: 10000,
            max_jwks_bytes: 16384,
            clock_skew: 30,
            max_assertion_lifetime: 300,
            allow_loopback: false,
        }
    }

    /// Build from the JSON shape of `default_settings` in `spec/vectors/cimd.json`, and validate.
    /// Unknown or `null` members are `verifier_invalid` (a `null` `token_endpoint` or
    /// `allowed_hosts` means unset).
    pub fn from_json(v: &Value) -> Result<CimdSettings, ConfigError> {
        let o = v
            .as_object()
            .ok_or_else(|| ConfigError::new(C::VerifierInvalid, "settings must be an object"))?;
        const KNOWN: &[&str] = &[
            "issuer",
            "token_endpoint",
            "trusted_identifiers",
            "allowed_hosts",
            "allow_query",
            "auth_methods",
            "grant_types",
            "response_types",
            "max_document_bytes",
            "fetch_timeout",
            "min_cache_ttl",
            "max_cache_ttl",
            "min_fetch_interval",
            "max_entries",
            "max_jwks_bytes",
            "clock_skew",
            "max_assertion_lifetime",
            "allow_loopback",
        ];
        if let Some(k) = o.keys().find(|k| !KNOWN.contains(&k.as_str())) {
            return Err(ConfigError::new(
                C::VerifierInvalid,
                format!("unknown setting {k}"),
            ));
        }
        if let Some((k, _)) = o.iter().find(|(k, v)| {
            v.is_null() && !["token_endpoint", "allowed_hosts"].contains(&k.as_str())
        }) {
            return Err(ConfigError::new(
                C::VerifierInvalid,
                format!("{k} must not be null"),
            ));
        }
        let issuer = o
            .get("issuer")
            .and_then(Value::as_str)
            .ok_or_else(|| ConfigError::new(C::IssuerInvalid, "issuer is required"))?;
        let mut s = CimdSettings::new(issuer);
        // Type errors are reported after the issuer checks, in contract order.
        let mut deferred: Option<String> = None;
        let mut bad = |m: String| {
            if deferred.is_none() {
                deferred = Some(m);
            }
        };
        match o.get("token_endpoint") {
            None | Some(Value::Null) => {}
            Some(Value::String(t)) => s.token_endpoint = Some(t.clone()),
            Some(_) => {
                return Err(ConfigError::new(
                    C::IssuerInvalid,
                    "token_endpoint must be a string",
                ))
            }
        }
        let mut list = |k: &str, target: &mut Vec<String>| {
            if let Some(v) = o.get(k) {
                match v.as_array().and_then(|a| {
                    a.iter()
                        .map(|x| x.as_str().map(str::to_string))
                        .collect::<Option<Vec<_>>>()
                }) {
                    Some(l) => *target = l,
                    None => bad(format!("{k} must be a list of strings")),
                }
            }
        };
        list("trusted_identifiers", &mut s.trusted_identifiers);
        list("auth_methods", &mut s.auth_methods);
        list("grant_types", &mut s.grant_types);
        list("response_types", &mut s.response_types);
        if let Some(v) = o.get("allowed_hosts").filter(|v| !v.is_null()) {
            let mut hosts = Vec::new();
            list("allowed_hosts", &mut hosts);
            if v.is_array() {
                s.allowed_hosts = Some(hosts);
            }
        }
        let mut boolean = |k: &str, target: &mut bool| match o.get(k) {
            None => {}
            Some(Value::Bool(b)) => *target = *b,
            Some(_) => bad(format!("{k} must be a boolean")),
        };
        boolean("allow_query", &mut s.allow_query);
        boolean("allow_loopback", &mut s.allow_loopback);
        let mut int = |k: &str, target: &mut i64| match o.get(k) {
            None => {}
            Some(v) => match json_int(v).filter(|_| !v.is_boolean()) {
                Some(i) => *target = i,
                None => bad(format!("{k} must be an integer")),
            },
        };
        int("max_document_bytes", &mut s.max_document_bytes);
        int("min_cache_ttl", &mut s.min_cache_ttl);
        int("max_cache_ttl", &mut s.max_cache_ttl);
        int("max_entries", &mut s.max_entries);
        int("max_jwks_bytes", &mut s.max_jwks_bytes);
        int("clock_skew", &mut s.clock_skew);
        int("max_assertion_lifetime", &mut s.max_assertion_lifetime);
        let mut float = |k: &str, target: &mut f64| match o.get(k) {
            None => {}
            Some(v) => match num(v) {
                Some(f) => *target = f,
                None => bad(format!("{k} must be a number")),
            },
        };
        float("fetch_timeout", &mut s.fetch_timeout);
        float("min_fetch_interval", &mut s.min_fetch_interval);
        s.validate_with(deferred)?;
        Ok(s)
    }

    /// Check the settings (design-cimd.md section 2).
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.validate_with(None)
    }

    fn validate_with(&self, deferred: Option<String>) -> Result<(), ConfigError> {
        check_issuer_url(&self.issuer, true, false)
            .map_err(|e| ConfigError::new(C::IssuerInvalid, format!("issuer {e}")))?;
        if let Some(t) = &self.token_endpoint {
            check_issuer_url(t, true, false)
                .map_err(|e| ConfigError::new(C::IssuerInvalid, format!("token_endpoint {e}")))?;
        }
        let bad = |m: &str| Err(ConfigError::new(C::VerifierInvalid, m));
        if let Some(d) = deferred {
            return Err(ConfigError::new(C::VerifierInvalid, d));
        }
        if self.trusted_identifiers.iter().any(String::is_empty) {
            return bad("trusted_identifiers must be non-empty strings");
        }
        if let Some(hosts) = &self.allowed_hosts {
            let ok = |h: &str| {
                let h = h.strip_prefix("*.").unwrap_or(h);
                let (n, rest) = url_host(h);
                n > 0 && rest.is_empty()
            };
            if hosts.is_empty() || !hosts.iter().all(|h| ok(h)) {
                return bad("allowed_hosts entries must be host names or *.domain");
            }
        }
        if self.auth_methods.is_empty()
            || self
                .auth_methods
                .iter()
                .any(|m| !AUTH_METHODS.contains(&m.as_str()))
        {
            return bad("auth_methods may only list private_key_jwt and none");
        }
        if self.auth_methods.len() == 2 && self.auth_methods[0] == self.auth_methods[1] {
            return bad("auth_methods has duplicates");
        }
        for (name, l) in [
            ("grant_types", &self.grant_types),
            ("response_types", &self.response_types),
        ] {
            if l.is_empty() || l.iter().any(String::is_empty) {
                return Err(ConfigError::new(
                    C::VerifierInvalid,
                    format!("{name} must be a non-empty list of strings"),
                ));
            }
        }
        if self.max_document_bytes < 1
            || self.min_cache_ttl < 1
            || self.max_cache_ttl < 1
            || self.max_assertion_lifetime < 1
            || self.max_entries < 1
            || self.max_jwks_bytes < 1
        {
            return bad(
                "max_document_bytes, max_jwks_bytes, max_entries, cache TTLs and max_assertion_lifetime must be at least 1",
            );
        }
        if !(0.0..=86400.0).contains(&self.min_fetch_interval) {
            return bad("min_fetch_interval must be a number of seconds in [0, 86400]");
        }
        if self.min_cache_ttl > self.max_cache_ttl {
            return bad("min_cache_ttl must not exceed max_cache_ttl");
        }
        if !(0..=60).contains(&self.clock_skew) {
            return bad("clock_skew must be between 0 and 60");
        }
        if !(self.fetch_timeout > 0.0 && self.fetch_timeout <= 60.0) {
            return bad("fetch_timeout must be a number of seconds in (0, 60]");
        }
        Ok(())
    }
}

// --------------------------------------------------------------------------- addresses

fn in_v4(ip: Ipv4Addr, net: [u8; 4], len: u32) -> bool {
    let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
    u32::from(ip) & mask == u32::from(Ipv4Addr::from(net)) & mask
}

fn in_v6(ip: Ipv6Addr, net: Ipv6Addr, len: u32) -> bool {
    let mask = if len == 0 {
        0
    } else {
        u128::MAX << (128 - len)
    };
    u128::from(ip) & mask == u128::from(net) & mask
}

const SPECIAL_V4: &[([u8; 4], u32)] = &[
    ([0, 0, 0, 0], 8),
    ([10, 0, 0, 0], 8),
    ([100, 64, 0, 0], 10),
    ([127, 0, 0, 0], 8),
    ([169, 254, 0, 0], 16),
    ([172, 16, 0, 0], 12),
    ([192, 0, 0, 0], 24),
    ([192, 0, 2, 0], 24),
    ([192, 88, 99, 0], 24),
    ([192, 168, 0, 0], 16),
    ([198, 18, 0, 0], 15),
    ([198, 51, 100, 0], 24),
    ([203, 0, 113, 0], 24),
    ([224, 0, 0, 0], 4),
    ([240, 0, 0, 0], 4),
];

const SPECIAL_V6: &[([u16; 8], u32)] = &[
    ([0, 0, 0, 0, 0, 0, 0, 0], 96), // ::, ::1 and IPv4-compatible ::a.b.c.d
    ([0, 0, 0, 0, 0xffff, 0, 0, 0], 96), // ::ffff:0:0:0/96
    ([0x64, 0xff9b, 0, 0, 0, 0, 0, 0], 96), // 64:ff9b::/96
    ([0x64, 0xff9b, 1, 0, 0, 0, 0, 0], 48), // 64:ff9b:1::/48
    ([0x100, 0, 0, 0, 0, 0, 0, 0], 64), // 100::/64
    ([0x2001, 0, 0, 0, 0, 0, 0, 0], 23), // 2001::/23
    ([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0], 32), // 2001:db8::/32
    ([0x2002, 0, 0, 0, 0, 0, 0, 0], 16), // 2002::/16
    ([0x3fff, 0, 0, 0, 0, 0, 0, 0], 20), // 3fff::/20
    ([0x5f00, 0, 0, 0, 0, 0, 0, 0], 16), // 5f00::/16
    ([0xfc00, 0, 0, 0, 0, 0, 0, 0], 7), // fc00::/7
    ([0xfe80, 0, 0, 0, 0, 0, 0, 0], 10), // fe80::/10
    ([0xfec0, 0, 0, 0, 0, 0, 0, 0], 10), // fec0::/10
    ([0xff00, 0, 0, 0, 0, 0, 0, 0], 8), // ff00::/8
];

/// IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) as their IPv4 address.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => ip,
        },
        v4 => v4,
    }
}

/// True if `ip` is in an RFC 6890 special-use range (design-cimd.md section 4). IPv4-mapped
/// IPv6 addresses are checked as the embedded IPv4 address.
pub fn is_special_use(ip: IpAddr) -> bool {
    match canonical(ip) {
        IpAddr::V4(v4) => SPECIAL_V4.iter().any(|(n, l)| in_v4(v4, *n, *l)),
        IpAddr::V6(v6) => SPECIAL_V6
            .iter()
            .any(|(n, l)| in_v6(v6, Ipv6Addr::from(*n), *l)),
    }
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    canonical(ip).is_loopback()
}

fn is_loopback_name(host: &str) -> bool {
    host == "localhost" || host.ends_with(".localhost")
}

/// A URL host (brackets removed) as an IP address, if it is one.
fn host_ip(host: &str) -> Option<IpAddr> {
    let h = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    h.parse().ok()
}

/// Section 3 step 5: a host whose last label is all digits or starts with `0x` must be a
/// canonical dotted-decimal IPv4 address (four parts 0-255, no leading zeros). URL parsers read
/// `127.1`, `2130706433`, `0x7f.1` or `0177.0.0.1` as other addresses.
fn numeric_host_ok(host: &str) -> bool {
    if host.starts_with('[') {
        return true;
    }
    let last = host.rsplit('.').next().unwrap_or("");
    let numeric = (!last.is_empty() && last.bytes().all(|b| b.is_ascii_digit()))
        || last.get(..2).is_some_and(|p| p.eq_ignore_ascii_case("0x"));
    if !numeric {
        return true;
    }
    let parts: Vec<&str> = host.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.len() <= 3
                && p.bytes().all(|b| b.is_ascii_digit())
                && (p.len() == 1 || !p.starts_with('0'))
                && p.parse::<u16>().is_ok_and(|n| n <= 255)
        })
}

/// localhost names and loopback IP literals (lower-case host).
fn is_loopback_host(host: &str) -> bool {
    is_loopback_name(host) || host_ip(host).is_some_and(is_loopback_ip)
}

/// Section 3 step 5: localhost names and special-use IP literals (loopback with allow_loopback).
fn host_refused(host: &str, allow_loopback: bool) -> bool {
    let host = host.to_ascii_lowercase();
    if allow_loopback && is_loopback_host(&host) {
        return false;
    }
    is_loopback_name(&host) || host_ip(&host).is_some_and(is_special_use)
}

fn host_allowed(host: &str, allowed: Option<&Vec<String>>) -> bool {
    let host = host_ip(host)
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| host.to_ascii_lowercase());
    allowed.is_none_or(|list| {
        list.iter().any(|p| {
            let p = p.to_ascii_lowercase();
            match p.strip_prefix('*') {
                Some(suffix) => host.ends_with(suffix),
                None => host == p,
            }
        })
    })
}

// --------------------------------------------------------------------------- client_id URLs

struct UrlParts<'a> {
    https: bool,
    host: &'a str,
    path: &'a str,
    query: Option<&'a str>,
}

/// `scheme://host[:port]path[?query]` per the shared grammar (no fragment, no userinfo).
fn split_url(url: &str) -> Option<UrlParts<'_>> {
    let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else {
        (false, url.strip_prefix("http://")?)
    };
    let (n, after) = url_host(rest);
    if n == 0 || !url_tail(after, true) {
        return None;
    }
    let mut a = after;
    if let Some(p) = a.strip_prefix(':') {
        a = p.trim_start_matches(|c: char| c.is_ascii_digit());
    }
    let (path, query) = match a.find('?') {
        Some(i) => (&a[..i], Some(&a[i + 1..])),
        None => (a, None),
    };
    Some(UrlParts {
        https,
        host: &rest[..n],
        path,
        query,
    })
}

/// Is `url` a Client Identifier URL this server will fetch? (design-cimd.md section 3)
///
/// Checked on the exact string, never normalised: `client_id_invalid`,
/// `client_host_not_allowed` or `client_id_confusable`.
pub fn check_client_id(url: &str, settings: &CimdSettings) -> Result<(), WagError> {
    let invalid = |m: &str| Err(refuse(Reason::ClientIdInvalid, m));
    if !url.starts_with("https://") && !(settings.allow_loopback && url.starts_with("http://")) {
        return invalid("client_id must be an https URL");
    }
    let without_fragment = url.split('#').next().unwrap_or("");
    let Some(u) = split_url(without_fragment) else {
        return invalid("client_id is not a valid URL (userinfo, host or port)");
    };
    let host = u.host.to_ascii_lowercase();
    if !numeric_host_ok(&host) {
        return invalid("a numeric client_id host must be a dotted-decimal IPv4 address");
    }
    if !u.https && !is_loopback_host(&host) {
        return invalid("http is only allowed for loopback hosts in development");
    }
    if u.path.is_empty() || u.path == "/" {
        return invalid("client_id must have a path other than /");
    }
    if u.path.split('/').any(|seg| {
        let s = seg.to_ascii_lowercase().replace("%2e", ".");
        s == "." || s == ".."
    }) {
        return invalid("client_id must not contain dot segments");
    }
    if url.contains('#') {
        return invalid("client_id must not have a fragment");
    }
    if u.query.is_some() && !settings.allow_query {
        return invalid("client_id must not have a query");
    }
    if host_refused(&host, settings.allow_loopback) {
        return invalid("client_id host is localhost or a special-use address");
    }
    if !host_allowed(&host, settings.allowed_hosts.as_ref()) {
        return Err(refuse(
            Reason::ClientHostNotAllowed,
            "this client_id host is not allowed here",
        ));
    }
    if url == settings.issuer
        || settings.token_endpoint.as_deref() == Some(url)
        || settings.trusted_identifiers.iter().any(|t| t == url)
    {
        return Err(refuse(
            Reason::ClientIdConfusable,
            "client_id equals an identifier this server trusts",
        ));
    }
    Ok(())
}

// --------------------------------------------------------------------------- documents

/// The client authentication method selected for a CIMD client.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ClientAuthMethod {
    /// RFC 7523 client assertions signed with the document's keys.
    PrivateKeyJwt,
    /// A public client: no client authentication.
    None,
}

impl ClientAuthMethod {
    /// `"private_key_jwt"` or `"none"`.
    pub fn as_str(self) -> &'static str {
        match self {
            ClientAuthMethod::PrivateKeyJwt => "private_key_jwt",
            ClientAuthMethod::None => "none",
        }
    }
    fn parse(s: &str) -> Option<Self> {
        match s {
            "private_key_jwt" => Some(ClientAuthMethod::PrivateKeyJwt),
            "none" => Some(ClientAuthMethod::None),
            _ => None,
        }
    }
}

/// A validated Client ID Metadata Document (design-cimd.md section 6).
#[derive(Clone, Debug, PartialEq)]
pub struct ClientMetadata {
    pub client_id: String,
    /// The method selected for this client.
    pub auth_method: ClientAuthMethod,
    /// The client's grant types within this server's.
    pub grant_types: Vec<String>,
    /// The client's response types within this server's.
    pub response_types: Vec<String>,
    pub redirect_uris: Vec<String>,
    pub jwks: Option<Value>,
    pub jwks_uri: Option<String>,
    pub client_name: Option<String>,
    pub client_uri: Option<String>,
    pub logo_uri: Option<String>,
    /// The raw parsed document.
    pub document: Map<String, Value>,
}

impl ClientMetadata {
    /// From `{client_id, auth_method, jwks | jwks_uri, ...}` (the client_assertion vectors' shape).
    /// This does not validate a document; use [`validate_document`] for fetched documents.
    pub fn from_json(v: &Value) -> Result<ClientMetadata, String> {
        let s = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_string);
        let list = |k: &str, d: &[&str]| -> Vec<String> {
            v.get(k)
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_else(|| d.iter().map(|x| x.to_string()).collect())
        };
        Ok(ClientMetadata {
            client_id: s("client_id").ok_or("client_id is required")?,
            auth_method: s("auth_method")
                .as_deref()
                .and_then(ClientAuthMethod::parse)
                .ok_or("auth_method must be private_key_jwt or none")?,
            grant_types: list("grant_types", &["authorization_code"]),
            response_types: list("response_types", &["code"]),
            redirect_uris: list("redirect_uris", &[]),
            jwks: v.get("jwks").cloned(),
            jwks_uri: s("jwks_uri"),
            client_name: s("client_name"),
            client_uri: s("client_uri"),
            logo_uri: s("logo_uri"),
            document: v.as_object().cloned().unwrap_or_default(),
        })
    }

    /// See [`matches_redirect_uri`].
    pub fn matches_redirect_uri(&self, uri: &str) -> bool {
        matches_redirect_uri(&self.redirect_uris, uri)
    }
}

fn str_array<'a>(
    doc: &'a Map<String, Value>,
    name: &str,
) -> Result<Option<Vec<&'a str>>, WagError> {
    match doc.get(name) {
        None => Ok(None),
        Some(Value::Array(a)) => a
            .iter()
            .map(Value::as_str)
            .collect::<Option<Vec<_>>>()
            .map(Some)
            .ok_or_else(|| {
                refuse(
                    Reason::ClientMetadataInvalid,
                    format!("{name} must be an array of strings"),
                )
            }),
        Some(_) => Err(refuse(
            Reason::ClientMetadataInvalid,
            format!("{name} must be an array of strings"),
        )),
    }
}

/// `scheme ":"` at the start of `uri` (RFC 3986), lower-cased.
fn uri_scheme(uri: &str) -> Option<String> {
    let i = uri.find(':')?;
    let s = &uri[..i];
    let mut chars = s.chars();
    let first_ok = chars.next().is_some_and(|c| c.is_ascii_alphabetic());
    (first_ok && chars.all(|c| c.is_ascii_alphanumeric() || "+.-".contains(c)))
        .then(|| s.to_ascii_lowercase())
}

/// Section 6 step 8: https; http on localhost/127.0.0.1/[::1]; or a private-use scheme with a dot.
fn redirect_uri_ok(uri: &str) -> bool {
    let Some(scheme) = uri_scheme(uri) else {
        return false;
    };
    if uri.contains('#') || uri.chars().any(|c| (c as u32) <= 0x20 || c == '\u{7f}') {
        return false;
    }
    let rest = &uri[scheme.len() + 1..];
    match scheme.as_str() {
        "https" => rest.strip_prefix("//").is_some_and(|r| {
            let n = r.find(['/', '?', '#']).unwrap_or(r.len());
            n > 0
        }),
        "http" => rest.strip_prefix("//").is_some_and(|r| {
            let lower = r.to_ascii_lowercase();
            ["localhost", "127.0.0.1", "[::1]"].iter().any(|h| {
                lower.strip_prefix(h).is_some_and(|after| {
                    let after = match after.strip_prefix(':') {
                        Some(p) => {
                            let d = p.bytes().take_while(u8::is_ascii_digit).count();
                            if d == 0 || d > 5 {
                                return false;
                            }
                            &p[d..]
                        }
                        None => after,
                    };
                    after.is_empty() || after.starts_with(['/', '?'])
                })
            })
        }),
        other => other.contains('.'),
    }
}

/// Parse and validate a fetched document for `client_id` (design-cimd.md section 6):
/// `client_metadata_invalid`, `client_id_mismatch`, `client_auth_method_unsupported` or
/// `client_grant_types_unsupported`.
pub fn validate_document(
    client_id: &str,
    body: &[u8],
    settings: &CimdSettings,
) -> Result<ClientMetadata, WagError> {
    let invalid = |m: &str| Err(refuse(Reason::ClientMetadataInvalid, m));
    // 1
    if body.len() as u64 > settings.max_document_bytes.max(0) as u64 {
        return invalid("the document is larger than max_document_bytes");
    }
    let doc = match std::str::from_utf8(body).ok().map(crate::json::parse) {
        Some(Ok(Value::Object(m))) => m,
        _ => return invalid("the document is not a UTF-8 I-JSON object"),
    };
    // 2
    if doc.get("client_id").and_then(Value::as_str) != Some(client_id) {
        return Err(refuse(
            Reason::ClientIdMismatch,
            "the document's client_id is not the URL it was fetched from",
        ));
    }
    // 3
    for name in ["client_secret", "client_secret_expires_at"] {
        if doc.contains_key(name) {
            return invalid(&format!(
                "{name} is not allowed in a client metadata document"
            ));
        }
    }
    // 4
    let jwks = doc.get("jwks");
    let jwks_uri = doc.get("jwks_uri");
    if jwks.is_some() && jwks_uri.is_some() {
        return invalid("jwks and jwks_uri are mutually exclusive");
    }
    if let Some(j) = jwks {
        let Some(keys) = j
            .get("keys")
            .and_then(Value::as_array)
            .filter(|_| j.is_object())
        else {
            return invalid("jwks must be a JWK Set object");
        };
        for k in keys {
            let Some(k) = k.as_object() else {
                return invalid("jwks keys must be objects");
            };
            if PRIVATE_MEMBERS.iter().any(|m| k.contains_key(*m)) {
                return invalid("jwks contains private key material");
            }
        }
    }
    let jwks_uri = match jwks_uri {
        None => None,
        Some(u) => {
            let Some(u) = u.as_str() else {
                return invalid("jwks_uri must be an https URL");
            };
            if check_issuer_url(u, settings.allow_loopback, true).is_err() {
                return invalid("jwks_uri must be an https URL");
            }
            let rest = u
                .strip_prefix("https://")
                .or_else(|| u.strip_prefix("http://"))
                .unwrap_or("");
            let host = &rest[..url_host(rest).0];
            if !numeric_host_ok(host) {
                return invalid("a numeric jwks_uri host must be a dotted-decimal IPv4 address");
            }
            if host_refused(host, settings.allow_loopback) {
                return invalid("jwks_uri host is localhost or a special-use address");
            }
            if !host_allowed(host, settings.allowed_hosts.as_ref()) {
                return invalid("jwks_uri host is not allowed here");
            }
            Some(u.to_string())
        }
    };
    // 5
    let methods = str_array(&doc, "token_endpoint_auth_methods_supported")?;
    let single = match doc.get("token_endpoint_auth_method") {
        None => None,
        Some(Value::String(s)) => Some(s.as_str()),
        Some(_) => return invalid("token_endpoint_auth_method must be a string"),
    };
    if methods
        .iter()
        .flatten()
        .chain(single.iter())
        .any(|m| m.starts_with("client_secret"))
    {
        return invalid("shared-secret authentication methods are not allowed");
    }
    if let (Some(ms), Some(s)) = (&methods, single) {
        if !ms.contains(&s) {
            return invalid(
                "token_endpoint_auth_method is not in token_endpoint_auth_methods_supported",
            );
        }
    }
    // 6
    let declared: Vec<&str> = match (&methods, single) {
        (Some(ms), _) => ms.clone(),
        (None, Some(s)) => vec![s],
        (None, None) => vec!["none"],
    };
    let Some(selected) = settings
        .auth_methods
        .iter()
        .find(|m| declared.contains(&m.as_str()))
        .and_then(|m| ClientAuthMethod::parse(m))
    else {
        return Err(refuse(
            Reason::ClientAuthMethodUnsupported,
            "no client authentication method in common",
        ));
    };
    // 7
    if selected == ClientAuthMethod::PrivateKeyJwt && jwks.is_none() && jwks_uri.is_none() {
        return invalid("private_key_jwt needs jwks or jwks_uri");
    }
    // 8
    let redirect_uris = str_array(&doc, "redirect_uris")?;
    let grants = str_array(&doc, "grant_types")?;
    let responses = str_array(&doc, "response_types")?;
    if redirect_uris.iter().flatten().any(|u| !redirect_uri_ok(u)) {
        return invalid(
            "redirect_uris must be https, http on a loopback host, or a private-use scheme, without fragments",
        );
    }
    // 9
    fn within(client: Option<Vec<&str>>, default: &str, ours: &[String]) -> Vec<String> {
        let mut seen = HashSet::new();
        client
            .unwrap_or_else(|| vec![default])
            .into_iter()
            .filter(|g| ours.iter().any(|o| o == g) && seen.insert(*g))
            .map(str::to_string)
            .collect()
    }
    let grant_types = within(grants, "authorization_code", &settings.grant_types);
    let response_types = within(responses, "code", &settings.response_types);
    if grant_types.is_empty() || response_types.is_empty() {
        return Err(refuse(
            Reason::ClientGrantTypesUnsupported,
            "no grant type or response type in common",
        ));
    }
    let opt = |k: &str| doc.get(k).and_then(Value::as_str).map(str::to_string);
    Ok(ClientMetadata {
        client_id: client_id.to_string(),
        auth_method: selected,
        grant_types,
        response_types,
        redirect_uris: redirect_uris
            .unwrap_or_default()
            .into_iter()
            .map(str::to_string)
            .collect(),
        jwks: jwks.cloned(),
        jwks_uri,
        client_name: opt("client_name"),
        client_uri: opt("client_uri"),
        logo_uri: opt("logo_uri"),
        document: doc,
    })
}

/// `http://127.0.0.1[:port]rest` or `http://[::1][:port]rest` without the port.
fn without_loopback_port(uri: &str) -> Option<String> {
    let rest = uri.strip_prefix("http://")?;
    let host = ["127.0.0.1", "[::1]"]
        .into_iter()
        .find(|h| rest.starts_with(h))?;
    let mut after = &rest[host.len()..];
    if let Some(p) = after.strip_prefix(':') {
        let d = p.bytes().take_while(u8::is_ascii_digit).count();
        if d == 0 {
            return None;
        }
        after = &p[d..];
    }
    (after.is_empty() || after.starts_with(['/', '?'])).then(|| format!("http://{host}{after}"))
}

/// Simple string comparison, except that `http` loopback IP redirect URIs (`127.0.0.1`,
/// `[::1]`) ignore the port (RFC 9700 section 4.1.3).
pub fn matches_redirect_uri<S: AsRef<str>>(redirect_uris: &[S], uri: &str) -> bool {
    if redirect_uris.iter().any(|r| r.as_ref() == uri) {
        return true;
    }
    let Some(loose) = without_loopback_port(uri) else {
        return false;
    };
    redirect_uris
        .iter()
        .any(|r| without_loopback_port(r.as_ref()).as_deref() == Some(loose.as_str()))
}

/// Seconds a valid document may be cached (design-cimd.md section 7).
///
/// `no-store`, `no-cache`, `private`, `max-age=0` or no `Cache-Control`: `min_cache_ttl`;
/// `max-age=N`: N clamped to the bounds. `Expires` is ignored. Header names are
/// case-insensitive; repeated `Cache-Control` headers are combined.
pub fn cache_ttl<I, K, V>(headers: I, settings: &CimdSettings) -> i64
where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<str>,
    V: AsRef<str>,
{
    let (lo, hi) = (settings.min_cache_ttl, settings.max_cache_ttl);
    let joined: Vec<String> = headers
        .into_iter()
        .filter(|(k, _)| k.as_ref().eq_ignore_ascii_case("cache-control"))
        .map(|(_, v)| v.as_ref().to_string())
        .collect();
    let joined = joined.join(",");
    let mut max_age: Option<u128> = None;
    for directive in joined.split(',') {
        let Some((name, value)) = parse_directive(directive) else {
            continue;
        };
        let name = name.to_ascii_lowercase();
        if ["no-store", "no-cache", "private"].contains(&name.as_str()) {
            return lo;
        }
        if name == "max-age" && max_age.is_none() {
            let v = value.unwrap_or("").trim_matches('"');
            if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) {
                max_age = Some(v.bytes().fold(0u128, |a, b| {
                    a.saturating_mul(10).saturating_add((b - b'0') as u128)
                }));
            }
        }
    }
    match max_age {
        None | Some(0) => lo,
        Some(n) => (n.min(i64::MAX as u128) as i64).clamp(lo, hi.max(lo)),
    }
}

/// `token [ "=" ( quoted-string | token-ish ) ]` with optional whitespace, all of `d`.
fn parse_directive(d: &str) -> Option<(&str, Option<&str>)> {
    const TCHAR: &str = "!#$%&'*+.^_`|~-";
    let d = d.trim();
    let n = d
        .find(|c: char| !(c.is_ascii_alphanumeric() || TCHAR.contains(c)))
        .unwrap_or(d.len());
    if n == 0 {
        return None;
    }
    let (name, rest) = d.split_at(n);
    let rest = rest.trim_start();
    if rest.is_empty() {
        return Some((name, None));
    }
    let value = rest.strip_prefix('=')?.trim_start();
    let ok = if let Some(inner) = value.strip_prefix('"') {
        // The only quote must be the closing one (`max-age="` has none).
        inner.find('"').is_some_and(|i| i + 1 == inner.len())
    } else {
        !value.contains(char::is_whitespace)
    };
    ok.then_some((name, Some(value)))
}

// --------------------------------------------------------------------------- client authentication

/// `"oauth-wag:client-assertion:" + hex(SHA-256(n(client_id) + n(jti)))`; same in every language.
pub fn client_assertion_replay_key(client_id: &str, jti: &str) -> String {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    for p in [client_id, jti] {
        ctx.update(format!("{}:", p.len()).as_bytes());
        ctx.update(p.as_bytes());
        ctx.update(b",");
    }
    let mut out = String::from("oauth-wag:client-assertion:");
    for b in ctx.finish().as_ref() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// The client-authentication parameters of a token request (decoded form values). A parameter
/// sent more than once must be refused by the caller before this point.
#[derive(Clone, Debug, Default)]
pub struct ClientAuthForm<'a> {
    pub client_id: Option<&'a str>,
    pub client_assertion_type: Option<&'a str>,
    pub client_assertion: Option<&'a str>,
    pub client_secret: Option<&'a str>,
    /// An `Authorization` header was sent.
    pub authorization: bool,
}

/// Authenticates CIMD clients (design-cimd.md section 8), caching `jwks_uri` key sets.
pub struct ClientAuthenticator {
    settings: CimdSettings,
    fetcher: Arc<dyn Fetcher>,
    replay: Arc<dyn ReplayStore>,
    sources: Mutex<HashMap<(String, String), Arc<KeySource>>>,
    key_cache_ttl: f64,
    key_refetch_interval: f64,
    max_clients: usize,
}

impl std::fmt::Debug for ClientAuthenticator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientAuthenticator")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

impl ClientAuthenticator {
    /// `fetcher` serves `jwks_uri` (use a [`SafeFetcher`] with the `reqwest` feature);
    /// `replay` keeps assertion `jti`s single use. Key sets are cached 300 s, refetched at most
    /// every 30 s, for up to 10000 clients.
    pub fn new(
        settings: CimdSettings,
        fetcher: Arc<dyn Fetcher>,
        replay: Arc<dyn ReplayStore>,
    ) -> Result<Self, ConfigError> {
        settings.validate()?;
        Ok(ClientAuthenticator {
            settings,
            fetcher,
            replay,
            sources: Mutex::new(HashMap::new()),
            key_cache_ttl: 300.0,
            key_refetch_interval: 30.0,
            max_clients: 10000,
        })
    }

    /// The settings.
    pub fn settings(&self) -> &CimdSettings {
        &self.settings
    }

    fn source(&self, metadata: &ClientMetadata) -> Arc<KeySource> {
        match &metadata.jwks_uri {
            None => Arc::new(inline_source(metadata)),
            Some(uri) => {
                let mut m = lock(&self.sources);
                let k = (metadata.client_id.clone(), uri.clone());
                if let Some(s) = m.get(&k) {
                    return s.clone();
                }
                if m.len() >= self.max_clients {
                    m.clear(); // simple bound: the cache refills on demand
                }
                let s = Arc::new(KeySource::from_parts(
                    &metadata.client_id,
                    Some(&KeySourceConfig::JwksUri(uri.clone())),
                    self.key_cache_ttl,
                    self.key_refetch_interval,
                ));
                m.insert(k, s.clone());
                s
            }
        }
    }

    /// Authenticate a token request's client; returns the authenticated `client_id`.
    pub async fn authenticate(
        &self,
        form: &ClientAuthForm<'_>,
        metadata: &ClientMetadata,
        now: Option<f64>,
    ) -> Result<String, WagError> {
        let source = match metadata.auth_method {
            ClientAuthMethod::PrivateKeyJwt => Some(self.source(metadata)),
            ClientAuthMethod::None => None,
        };
        authenticate_with(
            &self.settings,
            form,
            metadata,
            source.as_deref(),
            self.fetcher.as_ref(),
            self.replay.as_ref(),
            now.unwrap_or_else(now_unix),
        )
        .await
    }
}

fn inline_source(metadata: &ClientMetadata) -> KeySource {
    KeySource::from_parts(
        &metadata.client_id,
        Some(&KeySourceConfig::Jwks(
            metadata
                .jwks
                .clone()
                .unwrap_or_else(|| serde_json::json!({"keys": []})),
        )),
        1.0,
        1.0,
    )
}

/// One-off [`ClientAuthenticator::authenticate`] (no `jwks_uri` caching across calls). Pass a
/// shared `replay` store: assertions are single use only within it.
pub async fn authenticate_client(
    form: &ClientAuthForm<'_>,
    metadata: &ClientMetadata,
    settings: &CimdSettings,
    fetcher: &dyn Fetcher,
    replay: &dyn ReplayStore,
    now: Option<f64>,
) -> Result<String, WagError> {
    let source = match (&metadata.auth_method, &metadata.jwks_uri) {
        (ClientAuthMethod::None, _) => None,
        (_, None) => Some(inline_source(metadata)),
        (_, Some(uri)) => Some(KeySource::from_parts(
            &metadata.client_id,
            Some(&KeySourceConfig::JwksUri(uri.clone())),
            300.0,
            30.0,
        )),
    };
    authenticate_with(
        settings,
        form,
        metadata,
        source.as_ref(),
        fetcher,
        replay,
        now.unwrap_or_else(now_unix),
    )
    .await
}

async fn authenticate_with(
    settings: &CimdSettings,
    form: &ClientAuthForm<'_>,
    metadata: &ClientMetadata,
    source: Option<&KeySource>,
    fetcher: &dyn Fetcher,
    replay: &dyn ReplayStore,
    now: f64,
) -> Result<String, WagError> {
    let cid = metadata.client_id.as_str();
    let (source, method) = match (metadata.auth_method, source) {
        (ClientAuthMethod::None, _) => {
            if form.client_assertion.is_some()
                || form.client_assertion_type.is_some()
                || form.client_secret.is_some()
                || form.authorization
            {
                return Err(refuse(
                    Reason::ClientAuthUnexpected,
                    "this public client must not send client authentication",
                ));
            }
            if form.client_id.is_some_and(|c| c != cid) {
                return Err(refuse(
                    Reason::ClientIdMismatch,
                    "client_id is not the document's",
                ));
            }
            return Ok(cid.to_string());
        }
        (m, Some(s)) => (s, m),
        (_, None) => {
            return Err(refuse(
                Reason::ClientAssertionInvalid,
                "no keys for this client",
            ))
        }
    };
    debug_assert_eq!(method, ClientAuthMethod::PrivateKeyJwt);
    let invalid = |m: &str| Err(refuse(Reason::ClientAssertionInvalid, m));
    // 1
    let assertion = match (form.client_assertion_type, form.client_assertion) {
        (Some(CLIENT_ASSERTION_TYPE), Some(a)) if !a.is_empty() => a,
        _ => return invalid("a jwt-bearer client_assertion is required"),
    };
    if form.client_secret.is_some() || form.authorization {
        return invalid("use exactly one client authentication method");
    }
    // 2
    let Ok(p) = parse_compact(assertion) else {
        return invalid("the client assertion is not a valid compact JWS");
    };
    let (h, c) = (&p.header, &p.payload);
    // 3
    if let Some(t) = h.get("typ") {
        if !norm_typ(t).is_ok_and(|t| ASSERTION_TYPS.contains(&t.as_str())) {
            return invalid("typ must be client-authentication+jwt or JWT");
        }
    }
    // 4
    let alg = match h.get("alg").and_then(Value::as_str) {
        Some(a) if is_supported_alg(a) && !h.contains_key("crit") => a,
        _ => return invalid("alg is not allowed, or crit is present"),
    };
    let kid = match h.get("kid") {
        None => None,
        Some(Value::String(s)) if !s.is_empty() => Some(s.as_str()),
        Some(_) => return invalid("kid must be a non-empty string"),
    };
    // 5
    let keys: Vec<PublicKey> =
        source
            .keys_for(kid, alg, now, fetcher)
            .await
            .map_err(|e| match e.reason {
                Reason::KeysUnavailable => refuse(Reason::KeysUnavailable, e.detail),
                _ => refuse(Reason::ClientAssertionInvalid, e.detail),
            })?;
    if !keys
        .iter()
        .any(|k| k.verify(alg, &p.signing_input, &p.signature))
    {
        return invalid("the client assertion signature does not verify");
    }
    // 6
    if c.get("iss").and_then(Value::as_str) != Some(cid)
        || c.get("sub").and_then(Value::as_str) != Some(cid)
    {
        return invalid("iss and sub must both be the client_id");
    }
    if form.client_id.is_some_and(|f| f != cid) {
        return invalid("the client_id parameter does not match the assertion");
    }
    // 7: a single string (draft-ietf-oauth-rfc7523bis)
    let aud_ok = c
        .get("aud")
        .and_then(Value::as_str)
        .is_some_and(|a| a == settings.issuer || settings.token_endpoint.as_deref() == Some(a));
    if !aud_ok {
        return invalid("aud must be a single string naming this authorization server");
    }
    // 8
    let number = |k: &str| c.get(k).map(num);
    let exp = match number("exp") {
        Some(Some(e)) => e,
        _ => return invalid("exp is required and must be a number"),
    };
    let iat = match number("iat") {
        None => None,
        Some(Some(i)) => Some(i),
        Some(None) => return invalid("iat must be a number"),
    };
    let nbf = match number("nbf") {
        None => None,
        Some(Some(n)) => Some(n),
        Some(None) => return invalid("nbf must be a number"),
    };
    let s = settings.clock_skew as f64;
    let life = settings.max_assertion_lifetime as f64;
    if now >= exp + s {
        return invalid("the client assertion has expired");
    }
    if nbf.is_some_and(|n| n > now + s) || iat.is_some_and(|i| i > now + s) {
        return invalid("the client assertion is not valid yet");
    }
    match iat {
        Some(i) if exp <= i || exp - i > life => {
            return invalid("the client assertion lifetime exceeds max_assertion_lifetime")
        }
        None if exp - now > life + s => {
            return invalid("exp is further in the future than max_assertion_lifetime")
        }
        _ => {}
    }
    // 9
    let jti = match c.get("jti") {
        Some(Value::String(j)) if !j.is_empty() => j,
        _ => return invalid("jti must be a non-empty string"),
    };
    let ttl = (exp + s - now).ceil().max(1.0) as u64;
    match replay
        .insert_if_absent(&client_assertion_replay_key(cid, jti), ttl)
        .await
    {
        Ok(true) => Ok(cid.to_string()),
        Ok(false) => Err(refuse(
            Reason::ClientAssertionReplay,
            "this client assertion was already used",
        )),
        Err(_) => Err(refuse(Reason::ReplayUnavailable, "replay store failed")),
    }
}

// --------------------------------------------------------------------------- fetching

/// A fetched metadata document.
#[derive(Clone, Debug, Default)]
pub struct MetadataResponse {
    pub status: u16,
    /// Header names in lower case; values joined with `, ` when repeated.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Why a metadata fetch failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FetchError {
    /// Terminal: special-use address, scheme, size, malformed HTTP (`client_metadata_invalid`).
    Refused(String),
    /// Connection errors and timeouts (`client_metadata_unavailable`, HTTP 503).
    Transient(String),
}

impl std::fmt::Display for FetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FetchError::Refused(m) => write!(f, "refused: {m}"),
            FetchError::Transient(m) => write!(f, "failed: {m}"),
        }
    }
}

impl std::error::Error for FetchError {}

/// Fetches Client ID Metadata Documents. Implementations enforce design-cimd.md sections 4-5
/// (the [`SafeFetcher`] does).
pub trait MetadataFetcher: Send + Sync {
    fn fetch<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<MetadataResponse, FetchError>>;
}

// --------------------------------------------------------------------------- resolver

struct Entry {
    metadata: ClientMetadata,
    fetched_at: f64,
    fresh_until: f64,
}

struct Failure {
    at: f64,
    error: WagError,
    transient: bool,
}

#[derive(Default)]
struct Cache {
    entries: HashMap<String, Entry>,
    failures: HashMap<String, Failure>,
    flights: HashMap<String, Arc<async_lock::Mutex<()>>>,
}

/// Fetch, validate and cache Client ID Metadata Documents (design-cimd.md sections 3-7).
///
/// * `client_id` is checked ([`check_client_id`]) before any fetch;
/// * a valid document is cached for [`cache_ttl`] seconds; errors and invalid documents are never
///   cached as documents (a terminal failure also drops the cached document);
/// * after a failed fetch the `client_id` is not fetched again for `min_fetch_interval`:
///   requests in between fail with the same reason (or keep the stale document, below);
/// * a transient failure (network error, timeout, 5xx) keeps serving the cached document until
///   `max_cache_ttl` after it was fetched; otherwise it is `client_metadata_unavailable` (503);
/// * concurrent resolutions of one `client_id` share one fetch.
pub struct Resolver {
    settings: CimdSettings,
    fetcher: Arc<dyn MetadataFetcher>,
    max_entries: usize,
    cache: Mutex<Cache>,
}

impl std::fmt::Debug for Resolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Resolver")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

enum Lookup {
    Done(Result<ClientMetadata, WagError>),
    Fetch(Option<(ClientMetadata, f64)>),
}

impl Resolver {
    /// A resolver caching up to 10000 documents.
    pub fn new(
        settings: CimdSettings,
        fetcher: Arc<dyn MetadataFetcher>,
    ) -> Result<Self, ConfigError> {
        settings.validate()?;
        Ok(Resolver {
            settings,
            fetcher,
            max_entries: 10000,
            cache: Mutex::new(Cache::default()),
        })
    }

    /// The settings.
    pub fn settings(&self) -> &CimdSettings {
        &self.settings
    }

    /// Forget a cached document and any recorded fetch failure.
    pub fn invalidate(&self, client_id: &str) {
        let mut c = lock(&self.cache);
        c.entries.remove(client_id);
        c.failures.remove(client_id);
    }

    fn lookup(&self, client_id: &str, now: f64) -> Lookup {
        let c = lock(&self.cache);
        let entry = c.entries.get(client_id);
        if let Some(e) = entry.filter(|e| now < e.fresh_until) {
            return Lookup::Done(Ok(e.metadata.clone()));
        }
        let stale = entry
            .filter(|e| now < e.fetched_at + self.settings.max_cache_ttl as f64)
            .map(|e| (e.metadata.clone(), e.fetched_at));
        if let Some(f) = c.failures.get(client_id) {
            if now < f.at + self.settings.min_fetch_interval {
                return Lookup::Done(match (&stale, f.transient) {
                    (Some((m, _)), true) => Ok(m.clone()),
                    _ => Err(f.error.clone()),
                });
            }
        }
        Lookup::Fetch(stale)
    }

    /// The validated metadata for `client_id`. `now` defaults to the system clock.
    pub async fn resolve(
        &self,
        client_id: &str,
        now: Option<f64>,
    ) -> Result<ClientMetadata, WagError> {
        let now = now.unwrap_or_else(now_unix);
        check_client_id(client_id, &self.settings)?;
        if let Lookup::Done(r) = self.lookup(client_id, now) {
            return r;
        }
        // Single flight: one fetch per client_id; the others wait and read its outcome.
        let flight = lock(&self.cache)
            .flights
            .entry(client_id.to_string())
            .or_default()
            .clone();
        let guard = flight.lock().await;
        let result = match self.lookup(client_id, now) {
            Lookup::Done(r) => r,
            Lookup::Fetch(stale) => {
                let outcome = self.fetcher.fetch(client_id).await;
                self.settle(client_id, outcome, stale, now)
            }
        };
        drop(guard);
        let mut c = lock(&self.cache);
        if c.flights
            .get(client_id)
            .is_some_and(|f| Arc::ptr_eq(f, &flight) && Arc::strong_count(f) <= 2)
        {
            c.flights.remove(client_id);
        }
        result
    }

    fn fail(&self, client_id: &str, now: f64, error: &WagError, transient: bool) {
        let mut c = lock(&self.cache);
        if !transient {
            c.entries.remove(client_id);
        }
        if c.failures.len() >= self.max_entries {
            c.failures
                .retain(|_, f| now < f.at + self.settings.min_fetch_interval);
            if c.failures.len() >= self.max_entries {
                c.failures.clear();
            }
        }
        c.failures.insert(
            client_id.to_string(),
            Failure {
                at: now,
                error: error.clone(),
                transient,
            },
        );
    }

    fn settle(
        &self,
        client_id: &str,
        outcome: Result<MetadataResponse, FetchError>,
        stale: Option<(ClientMetadata, f64)>,
        now: f64,
    ) -> Result<ClientMetadata, WagError> {
        let terminal = |detail: String| {
            let e = refuse(Reason::ClientMetadataInvalid, detail);
            self.fail(client_id, now, &e, false);
            Err(e)
        };
        let transient = match &outcome {
            Err(FetchError::Refused(m)) => {
                return terminal(format!("the document cannot be fetched: {m}"))
            }
            Err(FetchError::Transient(m)) => Some(format!("fetching the document failed: {m}")),
            Ok(r) if r.status >= 500 => {
                Some(format!("the client's server returned HTTP {}", r.status))
            }
            Ok(_) => None,
        };
        if let Some(detail) = transient {
            let e = refuse(Reason::ClientMetadataUnavailable, detail);
            self.fail(client_id, now, &e, true);
            return match stale {
                Some((m, _)) => Ok(m),
                None => Err(e),
            };
        }
        let Ok(resp) = outcome else {
            unreachable!("errors are handled above")
        };
        if resp.status != 200 {
            return terminal(format!(
                "fetching the document returned HTTP {}",
                resp.status
            ));
        }
        let metadata = match validate_document(client_id, &resp.body, &self.settings) {
            Ok(m) => m,
            Err(e) => {
                self.fail(client_id, now, &e, false);
                return Err(e);
            }
        };
        let ttl = cache_ttl(
            resp.headers.iter().map(|(k, v)| (k.as_str(), v.as_str())),
            &self.settings,
        );
        let mut c = lock(&self.cache);
        c.failures.remove(client_id);
        if c.entries.len() >= self.max_entries && !c.entries.contains_key(client_id) {
            let oldest = c
                .entries
                .iter()
                .min_by(|a, b| a.1.fetched_at.total_cmp(&b.1.fetched_at))
                .map(|(k, _)| k.clone());
            if let Some(k) = oldest {
                c.entries.remove(&k);
            }
        }
        c.entries.insert(
            client_id.to_string(),
            Entry {
                metadata: metadata.clone(),
                fetched_at: now,
                fresh_until: now + ttl as f64,
            },
        );
        Ok(metadata)
    }
}

#[cfg(feature = "reqwest")]
pub use safe::{DnsLookup, SafeFetcher, SafeResolver};

#[cfg(feature = "reqwest")]
mod safe {
    use super::*;
    use crate::keys::HttpResponse;
    use std::future::Future;
    use std::net::{SocketAddr, ToSocketAddrs};
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};
    use std::time::{Duration, Instant};

    /// The address check refused a host (terminal).
    #[derive(Debug)]
    struct Refused(String);

    impl std::fmt::Display for Refused {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(&self.0)
        }
    }

    impl std::error::Error for Refused {}

    /// A host-name lookup returning every address (A and AAAA).
    pub type DnsLookup = Arc<dyn Fn(&str) -> std::io::Result<Vec<IpAddr>> + Send + Sync>;

    fn system_lookup(host: &str) -> std::io::Result<Vec<IpAddr>> {
        Ok((host, 0)
            .to_socket_addrs()?
            .map(|a| a.ip())
            .collect::<Vec<_>>())
    }

    /// A minimal one-shot channel, so a blocking lookup can run on its own thread.
    struct Slot<T> {
        value: Option<T>,
        waker: Option<Waker>,
    }

    struct Receive<T>(Arc<Mutex<Slot<T>>>);

    impl<T> Future for Receive<T> {
        type Output = T;
        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<T> {
            let mut s = lock(&self.0);
            match s.value.take() {
                Some(v) => Poll::Ready(v),
                None => {
                    s.waker = Some(cx.waker().clone());
                    Poll::Pending
                }
            }
        }
    }

    /// The SSRF guard's DNS resolver (design-cimd.md section 4), for `reqwest`.
    ///
    /// Resolves once and refuses the name if **any** address is special-use (loopback only with
    /// `allow_loopback`, and a `localhost` name must then resolve only to loopback addresses);
    /// otherwise returns exactly the checked addresses, so the connection goes to one of them
    /// (no second resolution, no DNS rebinding). IP-literal hosts never reach a resolver; the
    /// [`SafeFetcher`] checks those itself.
    #[derive(Clone)]
    pub struct SafeResolver {
        allow_loopback: bool,
        lookup: DnsLookup,
    }

    impl std::fmt::Debug for SafeResolver {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("SafeResolver")
                .field("allow_loopback", &self.allow_loopback)
                .finish_non_exhaustive()
        }
    }

    impl SafeResolver {
        /// The system resolver (`getaddrinfo`, on a separate thread).
        pub fn new(allow_loopback: bool) -> Self {
            Self::with_lookup(allow_loopback, Arc::new(system_lookup))
        }

        /// A custom lookup (tests, or another DNS client).
        pub fn with_lookup(allow_loopback: bool, lookup: DnsLookup) -> Self {
            SafeResolver {
                allow_loopback,
                lookup,
            }
        }

        /// The checked addresses of `host`. `Err` with a refusal for special-use addresses.
        pub(super) fn check(&self, host: &str, addrs: &[IpAddr]) -> Result<(), String> {
            if addrs.is_empty() {
                return Err(format!("{host} did not resolve"));
            }
            let loopback_name = is_loopback_name(&host.to_ascii_lowercase());
            for ip in addrs {
                if loopback_name && !is_loopback_ip(*ip) {
                    return Err("a localhost name must resolve only to loopback addresses".into());
                }
                if is_special_use(*ip) && !(self.allow_loopback && is_loopback_ip(*ip)) {
                    return Err("the host resolves to a special-use address".into());
                }
            }
            Ok(())
        }
    }

    impl reqwest::dns::Resolve for SafeResolver {
        fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
            let host = name.as_str().to_string();
            let this = self.clone();
            Box::pin(async move {
                let slot = Arc::new(Mutex::new(Slot {
                    value: None,
                    waker: None,
                }));
                let tx = slot.clone();
                let (lookup, h) = (this.lookup.clone(), host.clone());
                std::thread::Builder::new()
                    .name("oauth-wag-dns".into())
                    .spawn(move || {
                        let r = lookup(&h);
                        let mut s = lock(&tx);
                        s.value = Some(r);
                        if let Some(w) = s.waker.take() {
                            w.wake();
                        }
                    })?;
                let addrs = Receive(slot).await?;
                if is_loopback_name(&host.to_ascii_lowercase()) && !this.allow_loopback {
                    return Err(Box::new(Refused("localhost is never fetched".into()))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
                if addrs.is_empty() {
                    return Err(format!("{host} did not resolve").into());
                }
                this.check(&host, &addrs).map_err(|m| {
                    Box::new(Refused(m)) as Box<dyn std::error::Error + Send + Sync>
                })?;
                let out: Vec<SocketAddr> =
                    addrs.into_iter().map(|ip| SocketAddr::new(ip, 0)).collect();
                Ok(Box::new(out.into_iter()) as reqwest::dns::Addrs)
            })
        }
    }

    /// GET with the SSRF guard of design-cimd.md sections 4 and 5, on reqwest (rustls).
    ///
    /// https only (http for loopback hosts with `allow_loopback`), no userinfo or fragment,
    /// IP-literal hosts checked, names resolved by a [`SafeResolver`]; no proxy (a proxy would
    /// resolve the name itself), no redirects (the 3xx status is returned), no cookies,
    /// `Accept: application/json`, the body read up to `max_bytes` (more is refused, the stream
    /// is not read further), and `timeout` as a hard deadline for the whole exchange: reqwest's
    /// overall timeout runs from connecting until the body is read, and the body stream is also
    /// bounded by the deadline, so the connection is dropped when it passes.
    #[derive(Clone, Debug)]
    pub struct SafeFetcher {
        client: reqwest::Client,
        resolver: SafeResolver,
        max_bytes: usize,
        timeout: Duration,
        allow_loopback: bool,
    }

    impl SafeFetcher {
        /// For metadata documents: `max_document_bytes`, `fetch_timeout`, `allow_loopback`.
        pub fn for_documents(settings: &CimdSettings) -> Result<Self, String> {
            Self::with_resolver(
                settings.max_document_bytes.max(1) as usize,
                Duration::from_secs_f64(settings.fetch_timeout.clamp(0.001, 60.0)),
                settings.allow_loopback,
                SafeResolver::new(settings.allow_loopback),
            )
        }

        /// For `jwks_uri` key sets: up to 1 MiB, `fetch_timeout`, `allow_loopback`.
        pub fn for_keys(settings: &CimdSettings) -> Result<Self, String> {
            Self::with_resolver(
                crate::keys::MAX_DOCUMENT_BYTES,
                Duration::from_secs_f64(settings.fetch_timeout.clamp(0.001, 60.0)),
                settings.allow_loopback,
                SafeResolver::new(settings.allow_loopback),
            )
        }

        /// Explicit limits and resolver.
        pub fn with_resolver(
            max_bytes: usize,
            timeout: Duration,
            allow_loopback: bool,
            resolver: SafeResolver,
        ) -> Result<Self, String> {
            let client = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(timeout)
                .no_proxy()
                .https_only(!allow_loopback)
                .dns_resolver(Arc::new(resolver.clone()))
                .user_agent("oauth-wag")
                .build()
                .map_err(|e| e.to_string())?;
            Ok(SafeFetcher {
                client,
                resolver,
                max_bytes,
                timeout,
                allow_loopback,
            })
        }

        /// Refusals decided on the URL alone, before any network activity.
        fn precheck(&self, url: &str) -> Result<reqwest::Url, FetchError> {
            let refused = |m: &str| Err(FetchError::Refused(m.into()));
            let Ok(u) = reqwest::Url::parse(url) else {
                return refused("not a URL");
            };
            if !u.username().is_empty() || u.password().is_some() || u.fragment().is_some() {
                return refused("not a fetchable URL (userinfo or fragment)");
            }
            // The parsed host, as reqwest will connect to it (IPv6 in brackets).
            let host = match u.host_str() {
                Some(h) if !h.is_empty() => h.to_ascii_lowercase(),
                _ => return refused("no host"),
            };
            let loopback = is_loopback_host(&host);
            match u.scheme() {
                "https" => {}
                "http" if self.allow_loopback && loopback => {}
                _ => return refused("only https URLs are fetched"),
            }
            if is_loopback_name(&host) && !self.allow_loopback {
                return refused("localhost is never fetched");
            }
            if let Some(ip) = host_ip(&host) {
                if let Err(m) = self.resolver.check(&host, &[ip]) {
                    return Err(FetchError::Refused(m));
                }
            }
            Ok(u)
        }

        fn classify(e: reqwest::Error) -> FetchError {
            let mut src: Option<&(dyn std::error::Error + 'static)> = Some(&e);
            while let Some(s) = src {
                if let Some(r) = s.downcast_ref::<Refused>() {
                    return FetchError::Refused(r.0.clone());
                }
                src = s.source();
            }
            if e.is_timeout() || e.is_connect() || e.is_body() {
                FetchError::Transient(e.without_url().to_string())
            } else {
                // Malformed HTTP and other protocol errors are terminal.
                FetchError::Refused(format!("bad response: {}", e.without_url()))
            }
        }

        /// GET `url` under the guard.
        pub async fn get_document(&self, url: &str) -> Result<MetadataResponse, FetchError> {
            let deadline = Instant::now() + self.timeout;
            let u = self.precheck(url)?;
            let mut resp = self
                .client
                .get(u)
                .header(reqwest::header::ACCEPT, "application/json")
                .send()
                .await
                .map_err(Self::classify)?;
            let status = resp.status().as_u16();
            let mut headers: Vec<(String, String)> = Vec::new();
            for (k, v) in resp.headers() {
                let Ok(v) = v.to_str() else { continue };
                match headers.iter_mut().find(|(n, _)| n == k.as_str()) {
                    Some((_, existing)) => {
                        existing.push_str(", ");
                        existing.push_str(v);
                    }
                    None => headers.push((k.as_str().to_string(), v.to_string())),
                }
            }
            if status != 200 {
                return Ok(MetadataResponse {
                    status,
                    headers,
                    body: Vec::new(),
                });
            }
            if resp
                .content_length()
                .is_some_and(|n| n > self.max_bytes as u64)
            {
                return Err(FetchError::Refused(format!(
                    "the document is larger than {} bytes",
                    self.max_bytes
                )));
            }
            let mut body = Vec::new();
            while let Some(chunk) = resp.chunk().await.map_err(Self::classify)? {
                if Instant::now() >= deadline {
                    return Err(FetchError::Transient("fetch deadline exceeded".into()));
                }
                body.extend_from_slice(&chunk);
                if body.len() > self.max_bytes {
                    return Err(FetchError::Refused(format!(
                        "the document is larger than {} bytes",
                        self.max_bytes
                    )));
                }
            }
            Ok(MetadataResponse {
                status,
                headers,
                body,
            })
        }
    }

    impl MetadataFetcher for SafeFetcher {
        fn fetch<'a>(
            &'a self,
            url: &'a str,
        ) -> BoxFuture<'a, Result<MetadataResponse, FetchError>> {
            Box::pin(self.get_document(url))
        }
    }

    impl Fetcher for SafeFetcher {
        fn get<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<HttpResponse, String>> {
            Box::pin(async move {
                let r = self.get_document(url).await.map_err(|e| e.to_string())?;
                Ok(HttpResponse {
                    status: r.status,
                    body: r.body,
                })
            })
        }
    }
}
