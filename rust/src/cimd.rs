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
//! let client = clients.authenticate(&form, &metadata, None).await?;
//! // Only an authenticated (private_key_jwt) client goes to an ID-JAG verifier: a public
//! // (`none`) client gets `None`, so an ID-JAG it presents is client_auth_required.
//! let idjag_client: Option<&str> = client.idjag_client_id();
//! # let _ = idjag_client; Ok(()) }
//! ```
//!
//! Failures are [`WagError`]s mapped with the CIMD reason table ([`Profile::Cimd`]):
//! `invalid_client`, with `client_metadata_unavailable` as HTTP 503.

use crate::config::{check_issuer_url, host as url_host, tail as url_tail};
use crate::errors::{ConfigError, ConfigErrorCode as C, Profile, Reason, WagError};
use crate::jose::{is_supported_alg, parse_compact, PublicKey, PRIVATE_MEMBERS};
use crate::keys::{BoxFuture, KeySource};
use crate::replay::ReplayStore;
use crate::verify::{json_int, norm_typ, now_unix, num};
use serde_json::{Map, Value};
use std::borrow::Borrow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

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

/// For `http://127.0.0.1[:port]rest` or `http://[::1][:port]rest`: the host and the
/// rest without the port (compared as parts; no URL is rebuilt).
fn without_loopback_port(uri: &str) -> Option<(&'static str, &str)> {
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
    (after.is_empty() || after.starts_with(['/', '?'])).then_some((host, after))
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
        .any(|r| without_loopback_port(r.as_ref()) == Some(loose))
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

/// The outcome of client authentication (design-cimd.md section 8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientAuthResult {
    /// The client's `client_id` (the document URL).
    pub client_id: String,
    /// True only for `private_key_jwt`, where a credential was verified; false for a public
    /// (`none`) client. Pass `client_id` to an ID-JAG verifier only when this is true
    /// (see [`ClientAuthResult::idjag_client_id`]).
    pub authenticated: bool,
}

impl ClientAuthResult {
    /// The `client_id` to hand to an ID-JAG verifier: `Some` only for an authenticated client,
    /// so a public client presenting an ID-JAG is refused (`client_auth_required`).
    pub fn idjag_client_id(&self) -> Option<&str> {
        self.authenticated.then_some(self.client_id.as_str())
    }
}

/// Most keys a client key set may hold.
const MAX_CLIENT_KEYS: usize = 16;

/// A client key set (inline `jwks` or a fetched `jwks_uri`): a JWK Set of at most 16 keys with no
/// duplicate `kid`, holding at least one usable key. `Err` means the set is invalid (terminal).
fn client_key_set(set: &Value) -> Result<Vec<PublicKey>, String> {
    let Some(keys) = set
        .get("keys")
        .and_then(Value::as_array)
        .filter(|_| set.is_object())
    else {
        return Err("the key set is not a JWK Set".into());
    };
    if keys.len() > MAX_CLIENT_KEYS {
        return Err(format!(
            "the key set holds more than {MAX_CLIENT_KEYS} keys"
        ));
    }
    let mut kids = HashSet::new();
    for k in keys {
        if let Some(kid) = k.get("kid").and_then(Value::as_str) {
            if !kids.insert(kid) {
                return Err("the key set has two keys with the same kid".into());
            }
        }
    }
    let usable = crate::jose::parse_jwks(set)?;
    if usable.is_empty() {
        return Err("the key set has no usable key".into());
    }
    Ok(usable)
}

#[derive(Clone, Debug)]
enum KeyFailure {
    /// The keys were dropped (revocation): assertions fail with `client_assertion_invalid`.
    Terminal(String),
    /// Old keys are kept until `max_cache_ttl` after the last successful fetch.
    Transient(String),
}

#[derive(Default)]
struct KeyState {
    keys: Option<Arc<Vec<PublicKey>>>,
    /// Last successful fetch.
    fetched_at: f64,
    fresh_until: f64,
    /// Last attempt (rate limit).
    tried_at: Option<f64>,
    /// The last failure; `None` after a success.
    failure: Option<KeyFailure>,
}

/// Runs its closure when dropped during a panic: records a key fetch attempt whose fetcher
/// panicked, but not one that was cancelled.
pub(crate) struct PanicAttempt<F: FnMut()>(pub(crate) F);

impl<F: FnMut()> Drop for PanicAttempt<F> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            (self.0)();
        }
    }
}

/// One client's `jwks_uri` key set (design-cimd.md section 8 step 5), cached for [`cache_ttl`]
/// and refetched at most once per refetch interval when stale or for an unknown `kid`.
struct ClientKeys {
    uri: String,
    state: Mutex<KeyState>,
    refresh: async_lock::Mutex<()>,
}

impl ClientKeys {
    fn new(uri: &str) -> Self {
        ClientKeys {
            uri: uri.to_string(),
            state: Mutex::new(KeyState::default()),
            refresh: async_lock::Mutex::new(()),
        }
    }

    async fn fetch(
        &self,
        settings: &CimdSettings,
        fetcher: &dyn MetadataFetcher,
    ) -> Result<(Vec<PublicKey>, i64), KeyFailure> {
        let terminal = |m: String| Err(KeyFailure::Terminal(m));
        let resp = match fetcher.fetch(&self.uri).await {
            Ok(r) => r,
            Err(FetchError::Transient(m)) => return Err(KeyFailure::Transient(m)),
            Err(FetchError::Refused(m)) => return terminal(m),
        };
        if (500..=599).contains(&resp.status) {
            return Err(KeyFailure::Transient(format!(
                "jwks_uri returned HTTP {}",
                resp.status
            )));
        }
        if resp.status != 200 {
            return terminal(format!("jwks_uri returned HTTP {}", resp.status));
        }
        if resp.body.len() as u64 > settings.max_jwks_bytes.max(0) as u64 {
            return terminal("the jwks_uri key set is larger than max_jwks_bytes".into());
        }
        let set = match std::str::from_utf8(&resp.body).ok().map(crate::json::parse) {
            Some(Ok(v)) => v,
            _ => return terminal("jwks_uri did not return JSON".into()),
        };
        let keys = client_key_set(&set).map_err(KeyFailure::Terminal)?;
        let ttl = cache_ttl(
            resp.headers.iter().map(|(k, v)| (k.as_str(), v.as_str())),
            settings,
        );
        Ok((keys, ttl))
    }

    async fn keys_for(
        &self,
        kid: Option<&str>,
        alg: &str,
        now: f64,
        settings: &CimdSettings,
        fetcher: &dyn MetadataFetcher,
        refetch_interval: f64,
    ) -> Result<Vec<PublicKey>, WagError> {
        let wants = |s: &KeyState| {
            let stale = s.tried_at.is_none() || now >= s.fresh_until;
            let unknown = kid.is_some_and(|kid| {
                s.keys
                    .as_ref()
                    .is_some_and(|k| !k.iter().any(|k| k.kid.as_deref() == Some(kid)))
            });
            let allowed = s.tried_at.is_none_or(|t| now - t >= refetch_interval);
            (stale || unknown, unknown, allowed)
        };
        let (want, unknown, allowed) = wants(&lock(&self.state));
        let mut fetch_failed = false;
        if want && allowed {
            let _guard = self.refresh.lock().await;
            // Another caller may have fetched while this one waited.
            let (want, _, allowed) = wants(&lock(&self.state));
            if want && allowed {
                // The attempt is recorded only once the fetch completes: a fetch cancelled
                // mid-flight (the caller's future dropped) does not count against the rate
                // limit, so a client cannot be locked out by requests abandoned after one
                // poll (a panicking fetcher still counts). Concurrent callers wait on
                // `refresh` and re-check above.
                let _on_panic = PanicAttempt(|| lock(&self.state).tried_at = Some(now));
                let outcome = self.fetch(settings, fetcher).await;
                let mut s = lock(&self.state);
                s.tried_at = Some(now);
                match outcome {
                    Ok((keys, ttl)) => {
                        s.keys = Some(Arc::new(keys));
                        s.fetched_at = now;
                        s.fresh_until = now + ttl as f64;
                        s.failure = None;
                    }
                    Err(f) => {
                        fetch_failed = true;
                        if matches!(f, KeyFailure::Terminal(_)) {
                            s.keys = None;
                            s.fresh_until = now;
                        }
                        s.failure = Some(f);
                    }
                }
            }
        }
        let s = lock(&self.state);
        let unavailable = |m: String| {
            refuse(
                Reason::KeysUnavailable,
                format!("client keys unavailable: {m}"),
            )
        };
        let keys = match (&s.keys, &s.failure) {
            (None, Some(KeyFailure::Terminal(m))) => {
                return Err(refuse(
                    Reason::ClientAssertionInvalid,
                    format!("the client's jwks_uri key set is unusable: {m}"),
                ))
            }
            (None, Some(KeyFailure::Transient(m))) => return Err(unavailable(m.clone())),
            (None, None) => return Err(unavailable("no successful fetch yet".into())),
            (Some(_), _) if now - s.fetched_at > settings.max_cache_ttl as f64 => {
                return Err(unavailable(
                    "the last successful fetch is older than max_cache_ttl".into(),
                ))
            }
            (Some(_), Some(KeyFailure::Transient(m))) if fetch_failed && unknown => {
                // The unknown kid may be in the set that could not be fetched: retry later.
                return Err(unavailable(m.clone()));
            }
            (Some(k), _) => k.clone(),
        };
        drop(s);
        select_keys(&keys, kid, alg)
    }
}

fn select_keys(
    keys: &[PublicKey],
    kid: Option<&str>,
    alg: &str,
) -> Result<Vec<PublicKey>, WagError> {
    match KeySource::select(keys, kid, alg) {
        Some(c) if !c.is_empty() => Ok(c),
        _ => Err(refuse(
            Reason::ClientAssertionInvalid,
            "no usable client key matches the assertion's kid and alg",
        )),
    }
}

/// Where a client's keys come from.
enum Keys<'a> {
    Inline(&'a ClientMetadata),
    Remote(&'a ClientKeys),
}

/// Authenticates CIMD clients (design-cimd.md section 8), caching `jwks_uri` key sets for up
/// to `max_entries` clients.
pub struct ClientAuthenticator {
    settings: CimdSettings,
    fetcher: Arc<dyn MetadataFetcher>,
    replay: Arc<dyn ReplayStore>,
    sources: Mutex<Bounded<(String, String), Arc<ClientKeys>>>,
    key_refetch_interval: f64,
}

impl std::fmt::Debug for ClientAuthenticator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientAuthenticator")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

impl ClientAuthenticator {
    /// `fetcher` serves `jwks_uri` (use [`SafeFetcher::for_keys`] with the `reqwest` feature);
    /// `replay` keeps assertion `jti`s single use. Key sets are cached under [`cache_ttl`]'s
    /// rules and refetched at most every 30 s, for up to `max_entries` clients.
    pub fn new(
        settings: CimdSettings,
        fetcher: Arc<dyn MetadataFetcher>,
        replay: Arc<dyn ReplayStore>,
    ) -> Result<Self, ConfigError> {
        settings.validate()?;
        Ok(ClientAuthenticator {
            sources: Mutex::new(Bounded::new(settings.max_entries as usize)),
            settings,
            fetcher,
            replay,
            key_refetch_interval: 30.0,
        })
    }

    /// The settings.
    pub fn settings(&self) -> &CimdSettings {
        &self.settings
    }

    fn source(&self, client_id: &str, uri: &str) -> Arc<ClientKeys> {
        let mut m = lock(&self.sources);
        let k = (client_id.to_string(), uri.to_string());
        if let Some(s) = m.get(&k) {
            return s.clone();
        }
        let s = Arc::new(ClientKeys::new(uri));
        m.insert(k, s.clone());
        s
    }

    /// Authenticate a token request's client. `authenticated` is false for a public client.
    pub async fn authenticate(
        &self,
        form: &ClientAuthForm<'_>,
        metadata: &ClientMetadata,
        now: Option<f64>,
    ) -> Result<ClientAuthResult, WagError> {
        let remote = match (&metadata.auth_method, &metadata.jwks_uri) {
            (ClientAuthMethod::PrivateKeyJwt, Some(uri)) => {
                Some(self.source(&metadata.client_id, uri))
            }
            _ => None,
        };
        let keys = match &remote {
            Some(r) => Keys::Remote(r),
            None => Keys::Inline(metadata),
        };
        authenticate_with(
            &self.settings,
            form,
            metadata,
            keys,
            self.fetcher.as_ref(),
            self.replay.as_ref(),
            self.key_refetch_interval,
            now.unwrap_or_else(now_unix),
        )
        .await
    }
}

/// One-off [`ClientAuthenticator::authenticate`] (no `jwks_uri` caching across calls). Pass a
/// shared `replay` store: assertions are single use only within it.
pub async fn authenticate_client(
    form: &ClientAuthForm<'_>,
    metadata: &ClientMetadata,
    settings: &CimdSettings,
    fetcher: &dyn MetadataFetcher,
    replay: &dyn ReplayStore,
    now: Option<f64>,
) -> Result<ClientAuthResult, WagError> {
    let remote = metadata.jwks_uri.as_deref().map(ClientKeys::new);
    let keys = match &remote {
        Some(r) if metadata.auth_method == ClientAuthMethod::PrivateKeyJwt => Keys::Remote(r),
        _ => Keys::Inline(metadata),
    };
    authenticate_with(
        settings,
        form,
        metadata,
        keys,
        fetcher,
        replay,
        30.0,
        now.unwrap_or_else(now_unix),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn authenticate_with(
    settings: &CimdSettings,
    form: &ClientAuthForm<'_>,
    metadata: &ClientMetadata,
    keys: Keys<'_>,
    fetcher: &dyn MetadataFetcher,
    replay: &dyn ReplayStore,
    refetch_interval: f64,
    now: f64,
) -> Result<ClientAuthResult, WagError> {
    let cid = metadata.client_id.as_str();
    if metadata.auth_method == ClientAuthMethod::None {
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
        return Ok(ClientAuthResult {
            client_id: cid.to_string(),
            authenticated: false,
        });
    }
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
    let keys: Vec<PublicKey> = match keys {
        Keys::Inline(m) => {
            let set = m
                .jwks
                .as_ref()
                .ok_or_else(|| refuse(Reason::ClientAssertionInvalid, "no keys for this client"))?;
            let all = client_key_set(set).map_err(|e| refuse(Reason::ClientAssertionInvalid, e))?;
            select_keys(&all, kid, alg)?
        }
        Keys::Remote(r) => {
            r.keys_for(kid, alg, now, settings, fetcher, refetch_interval)
                .await?
        }
    };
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
    // 7: the issuer as the sole value, a string or a one-element array
    // (draft-ietf-oauth-rfc7523bis §4); the token endpoint is not accepted.
    let aud = match c.get("aud") {
        Some(Value::Array(a)) if a.len() == 1 => a[0].as_str(),
        Some(v) => v.as_str(),
        None => None,
    };
    if aud != Some(settings.issuer.as_str()) {
        return invalid("aud must be this authorization server's issuer as its sole value");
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
        Ok(true) => Ok(ClientAuthResult {
            client_id: cid.to_string(),
            authenticated: true,
        }),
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

/// Always fails (transient): no HTTP client is configured.
impl MetadataFetcher for crate::keys::NoFetcher {
    fn fetch<'a>(&'a self, _url: &'a str) -> BoxFuture<'a, Result<MetadataResponse, FetchError>> {
        Box::pin(async {
            Err(FetchError::Transient(
                "no HTTP fetcher configured (enable the `reqwest` feature or pass one)".into(),
            ))
        })
    }
}

// --------------------------------------------------------------------------- resolver

/// An insertion-ordered map of at most `cap` entries: inserting a new key into a full map evicts
/// the oldest entry. O(log n) per operation.
struct Bounded<K, V> {
    cap: usize,
    seq: u64,
    map: HashMap<K, (u64, V)>,
    order: BTreeMap<u64, K>,
}

impl<K: Eq + Hash + Clone, V> Bounded<K, V> {
    fn new(cap: usize) -> Self {
        Bounded {
            cap: cap.max(1),
            seq: 0,
            map: HashMap::new(),
            order: BTreeMap::new(),
        }
    }

    fn get<Q>(&self, k: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.map.get(k).map(|(_, v)| v)
    }

    fn remove<Q>(&mut self, k: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let (seq, v) = self.map.remove(k)?;
        self.order.remove(&seq);
        Some(v)
    }

    /// Insert or replace (a replaced entry becomes the newest).
    fn insert(&mut self, k: K, v: V) {
        if let Some((old, _)) = self.map.remove(&k) {
            self.order.remove(&old);
        }
        while self.map.len() >= self.cap {
            let Some((_, oldest)) = self.order.pop_first() else {
                break;
            };
            self.map.remove(&oldest);
        }
        self.seq += 1;
        self.order.insert(self.seq, k.clone());
        self.map.insert(k, (self.seq, v));
    }
}

struct Entry {
    metadata: ClientMetadata,
    fetched_at: f64,
    fresh_until: f64,
}

struct Failure {
    /// When the failed fetch completed.
    at: f64,
    error: WagError,
    transient: bool,
}

type Flight = Arc<async_lock::Mutex<()>>;

struct Cache {
    entries: Bounded<String, Entry>,
    failures: Bounded<String, Failure>,
    flights: HashMap<String, Flight>,
}

/// A caller's share of a single-flight entry; the last one out removes the entry, also when its
/// caller was cancelled or panicked.
struct FlightTicket<'a> {
    cache: &'a Mutex<Cache>,
    client_id: &'a str,
    flight: Flight,
}

impl<'a> FlightTicket<'a> {
    fn join(cache: &'a Mutex<Cache>, client_id: &'a str) -> Self {
        let flight = lock(cache)
            .flights
            .entry(client_id.to_string())
            .or_default()
            .clone();
        FlightTicket {
            cache,
            client_id,
            flight,
        }
    }
}

impl Drop for FlightTicket<'_> {
    fn drop(&mut self) {
        let mut c = lock(self.cache);
        // Counted under the cache lock, where every clone is made: the map's and this one.
        if c.flights
            .get(self.client_id)
            .is_some_and(|f| Arc::ptr_eq(f, &self.flight) && Arc::strong_count(f) <= 2)
        {
            c.flights.remove(self.client_id);
        }
    }
}

/// Polls a future, turning a panic into an `Err`.
struct CatchUnwind<F>(F);

impl<F: Future + Unpin> Future for CatchUnwind<F> {
    type Output = std::thread::Result<F::Output>;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let f = &mut self.0;
        match std::panic::catch_unwind(AssertUnwindSafe(|| Pin::new(&mut *f).poll(cx))) {
            Ok(Poll::Pending) => Poll::Pending,
            Ok(Poll::Ready(v)) => Poll::Ready(Ok(v)),
            Err(e) => Poll::Ready(Err(e)),
        }
    }
}

/// Fetch, validate and cache Client ID Metadata Documents (design-cimd.md sections 3-7).
///
/// * `client_id` is checked ([`check_client_id`]) before any fetch;
/// * a valid document is cached for [`cache_ttl`] seconds; errors and invalid documents are never
///   cached as documents (a terminal failure also drops the cached document);
/// * after a failed fetch the `client_id` is not fetched again for `min_fetch_interval`, counted
///   from when the failure completed: requests in between fail with the same reason (or keep
///   the stale document, below); a panic in the fetcher counts as a terminal failure;
/// * a transient failure (connection refused/reset, temporary DNS failure, timeout, 5xx) keeps
///   serving the cached document until `max_cache_ttl` after it was fetched; otherwise it is
///   `client_metadata_unavailable` (503);
/// * at most `max_entries` documents and `max_entries` failures are remembered (oldest evicted);
/// * concurrent resolutions of one `client_id` share one fetch.
pub struct Resolver {
    settings: CimdSettings,
    fetcher: Arc<dyn MetadataFetcher>,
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
    /// A resolver caching up to `max_entries` documents.
    pub fn new(
        settings: CimdSettings,
        fetcher: Arc<dyn MetadataFetcher>,
    ) -> Result<Self, ConfigError> {
        settings.validate()?;
        let n = settings.max_entries as usize;
        Ok(Resolver {
            settings,
            fetcher,
            cache: Mutex::new(Cache {
                entries: Bounded::new(n),
                failures: Bounded::new(n),
                flights: HashMap::new(),
            }),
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
        let ticket = FlightTicket::join(&self.cache, client_id);
        let _guard = ticket.flight.lock().await;
        let stale = match self.lookup(client_id, now) {
            Lookup::Done(r) => return r,
            Lookup::Fetch(stale) => stale,
        };
        let started = std::time::Instant::now();
        let outcome =
            match std::panic::catch_unwind(AssertUnwindSafe(|| self.fetcher.fetch(client_id))) {
                Ok(fut) => CatchUnwind(fut).await,
                Err(e) => Err(e),
            };
        // `now` is the caller's clock; the failure completed this much later.
        let done = now + started.elapsed().as_secs_f64();
        let settled = outcome.and_then(|o| {
            std::panic::catch_unwind(AssertUnwindSafe(|| {
                self.settle(client_id, o, stale, now, done)
            }))
        });
        settled.unwrap_or_else(|_| {
            let e = refuse(
                Reason::ClientMetadataInvalid,
                "fetching the document failed unexpectedly",
            );
            self.fail(client_id, done, &e, false);
            Err(e)
        })
    }

    fn fail(&self, client_id: &str, at: f64, error: &WagError, transient: bool) {
        let mut c = lock(&self.cache);
        if !transient {
            c.entries.remove(client_id);
        }
        c.failures.insert(
            client_id.to_string(),
            Failure {
                at,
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
        done: f64,
    ) -> Result<ClientMetadata, WagError> {
        let terminal = |detail: String| {
            let e = refuse(Reason::ClientMetadataInvalid, detail);
            self.fail(client_id, done, &e, false);
            Err(e)
        };
        let resp = match outcome {
            Err(FetchError::Refused(m)) => {
                return terminal(format!("the document cannot be fetched: {m}"))
            }
            Err(FetchError::Transient(m)) => Err(format!("fetching the document failed: {m}")),
            Ok(r) if (500..=599).contains(&r.status) => {
                Err(format!("the client's server returned HTTP {}", r.status))
            }
            Ok(r) => Ok(r),
        };
        let resp = match resp {
            Ok(r) => r,
            Err(detail) => {
                let e = refuse(Reason::ClientMetadataUnavailable, detail);
                self.fail(client_id, done, &e, true);
                return match stale {
                    Some((m, _)) => Ok(m),
                    None => Err(e),
                };
            }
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
                self.fail(client_id, done, &e, false);
                return Err(e);
            }
        };
        let ttl = cache_ttl(
            resp.headers.iter().map(|(k, v)| (k.as_str(), v.as_str())),
            &self.settings,
        );
        let mut c = lock(&self.cache);
        c.failures.remove(client_id);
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
    use crate::keys::{Fetcher, HttpResponse};
    use std::net::{SocketAddr, ToSocketAddrs};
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

    /// A temporary DNS failure (transient).
    #[derive(Debug)]
    struct DnsTemporary(String);

    impl std::fmt::Display for DnsTemporary {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(&self.0)
        }
    }

    impl std::error::Error for DnsTemporary {}

    /// A host-name lookup returning every address (A and AAAA). It runs on tokio's blocking
    /// pool. Return an error of kind `TimedOut`, `WouldBlock` or `Interrupted` (or the system's
    /// "temporary failure in name resolution") for a temporary failure; any other error is
    /// terminal.
    pub type DnsLookup = Arc<dyn Fn(&str) -> std::io::Result<Vec<IpAddr>> + Send + Sync>;

    fn system_lookup(host: &str) -> std::io::Result<Vec<IpAddr>> {
        Ok((host, 0)
            .to_socket_addrs()?
            .map(|a| a.ip())
            .collect::<Vec<_>>())
    }

    fn is_temporary_dns(e: &std::io::Error) -> bool {
        use std::io::ErrorKind as K;
        matches!(e.kind(), K::TimedOut | K::WouldBlock | K::Interrupted)
            || e.to_string()
                .to_ascii_lowercase()
                .contains("temporary failure")
    }

    /// Most lookups one resolver (and its clones) runs at once; each holds a blocking-pool
    /// thread until `getaddrinfo` returns, even after the fetch that started it gave up.
    pub(super) const MAX_CONCURRENT_LOOKUPS: usize = 256;

    /// Most of those lookups for one domain (approximated as the host's last two DNS labels),
    /// so names under one slow, attacker-controlled domain cannot take the global capacity.
    pub(super) const MAX_CONCURRENT_LOOKUPS_PER_DOMAIN: usize = 8;

    /// The rate-limited domain of `host`: its last two DNS labels (an approximation of the
    /// registrable domain; `a.b.example.co.uk` and `c.example.co.uk` share `co.uk`).
    fn lookup_domain(host: &str) -> String {
        let h = host.trim_end_matches('.').to_ascii_lowercase();
        match h.rmatch_indices('.').nth(1) {
            Some((i, _)) => h[i + 1..].to_string(),
            None => h,
        }
    }

    type DomainPermits = Arc<Mutex<HashMap<String, Arc<async_lock::Semaphore>>>>;

    /// The permits one lookup holds: its domain's, then the resolver-wide one. Dropping it
    /// removes the domain's semaphore once nobody holds or awaits it.
    struct LookupPermit {
        domains: DomainPermits,
        domain: String,
        sem: Arc<async_lock::Semaphore>,
        domain_permit: Option<async_lock::SemaphoreGuardArc>,
        global_permit: Option<async_lock::SemaphoreGuardArc>,
    }

    impl LookupPermit {
        /// Waits for both permits; cancelling the wait (the fetch deadline) releases them.
        async fn acquire(
            domains: &DomainPermits,
            global: &Arc<async_lock::Semaphore>,
            host: &str,
        ) -> Self {
            let domain = lookup_domain(host);
            let sem = lock(domains)
                .entry(domain.clone())
                .or_insert_with(|| {
                    Arc::new(async_lock::Semaphore::new(
                        MAX_CONCURRENT_LOOKUPS_PER_DOMAIN,
                    ))
                })
                .clone();
            let mut p = LookupPermit {
                domains: domains.clone(),
                domain,
                sem,
                domain_permit: None,
                global_permit: None,
            };
            p.domain_permit = Some(p.sem.acquire_arc().await);
            p.global_permit = Some(global.acquire_arc().await);
            p
        }
    }

    impl Drop for LookupPermit {
        fn drop(&mut self) {
            self.global_permit = None;
            self.domain_permit = None;
            let mut m = lock(&self.domains);
            // Clones are made under this lock: the map's, this one, and any waiter's.
            if m.get(&self.domain)
                .is_some_and(|s| Arc::ptr_eq(s, &self.sem) && Arc::strong_count(s) <= 2)
            {
                m.remove(&self.domain);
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
    ///
    /// Lookups run on tokio's blocking pool, at most 256 at a time per resolver (and its
    /// clones) and at most 8 at a time per domain (a host's last two DNS labels), so slow
    /// lookups under one domain cannot starve the others. A lookup holds its permits until
    /// it returns, even after its fetch gave up; a fetch that gets no permit before its
    /// deadline fails as transient without starting a lookup.
    #[derive(Clone)]
    pub struct SafeResolver {
        allow_loopback: bool,
        lookup: DnsLookup,
        permits: Arc<async_lock::Semaphore>,
        domains: DomainPermits,
    }

    impl std::fmt::Debug for SafeResolver {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("SafeResolver")
                .field("allow_loopback", &self.allow_loopback)
                .finish_non_exhaustive()
        }
    }

    impl SafeResolver {
        /// The system resolver (`getaddrinfo`, on tokio's blocking pool).
        pub fn new(allow_loopback: bool) -> Self {
            Self::with_lookup(allow_loopback, Arc::new(system_lookup))
        }

        /// A custom lookup (tests, or another DNS client).
        pub fn with_lookup(allow_loopback: bool, lookup: DnsLookup) -> Self {
            SafeResolver {
                allow_loopback,
                lookup,
                permits: Arc::new(async_lock::Semaphore::new(MAX_CONCURRENT_LOOKUPS)),
                domains: Arc::default(),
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

    type BoxError = Box<dyn std::error::Error + Send + Sync>;

    impl reqwest::dns::Resolve for SafeResolver {
        fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
            let host = name.as_str().to_string();
            let this = self.clone();
            Box::pin(async move {
                if is_loopback_name(&host.to_ascii_lowercase()) && !this.allow_loopback {
                    return Err(Box::new(Refused("localhost is never fetched".into())) as BoxError);
                }
                // No permit before the fetch deadline: reqwest drops this future, nothing is
                // spawned, and the fetch fails as a (transient) timeout.
                let permit = LookupPermit::acquire(&this.domains, &this.permits, &host).await;
                let (lookup, h) = (this.lookup.clone(), host.clone());
                let addrs = tokio::task::spawn_blocking(move || {
                    let _permit = permit; // held until the lookup returns, even if abandoned
                    lookup(&h)
                })
                .await
                .map_err(|e| Box::new(Refused(format!("DNS lookup failed: {e}"))) as BoxError)?
                .map_err(|e| {
                    if is_temporary_dns(&e) {
                        Box::new(DnsTemporary(e.to_string())) as BoxError
                    } else {
                        Box::new(Refused(format!("DNS lookup failed: {e}"))) as BoxError
                    }
                })?;
                this.check(&host, &addrs)
                    .map_err(|m| Box::new(Refused(m)) as BoxError)?;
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
    /// `Accept: application/json` and `Accept-Encoding: identity` (compressed responses are
    /// never decoded, so the size cap counts bytes read from the network), the body read up to
    /// `max_bytes` (more is refused, the stream is not read further), and `timeout` as a hard
    /// deadline for the whole exchange: reqwest's overall timeout runs from connecting until the
    /// body is read, and the body stream is also bounded by the deadline, so the connection is
    /// dropped when it passes.
    ///
    /// Only connection refused/reset, temporary DNS failures and timeouts are
    /// [`FetchError::Transient`]; everything else (TLS certificate failures, malformed HTTP,
    /// unclassifiable errors) is [`FetchError::Refused`].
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

        /// For `jwks_uri` key sets: `max_jwks_bytes`, `fetch_timeout`, `allow_loopback`.
        pub fn for_keys(settings: &CimdSettings) -> Result<Self, String> {
            Self::with_resolver(
                settings.max_jwks_bytes.max(1) as usize,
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

        /// design-cimd.md section 5: transient only for connection refused/reset, temporary
        /// DNS failures and timeouts; everything else is terminal.
        fn classify(e: reqwest::Error) -> FetchError {
            let e = e.without_url();
            use std::io::ErrorKind as K;
            let mut transient = e.is_timeout();
            let detail = e.to_string();
            let mut src: Option<&(dyn std::error::Error + 'static)> = Some(&e);
            while let Some(s) = src {
                // io::Error::source skips its own payload, so look at that too.
                let inner = s
                    .downcast_ref::<std::io::Error>()
                    .and_then(|io| io.get_ref())
                    .map(|i| i as &(dyn std::error::Error + 'static));
                for x in [Some(s), inner].into_iter().flatten() {
                    if let Some(r) = x.downcast_ref::<Refused>() {
                        return FetchError::Refused(r.0.clone());
                    }
                    if x.downcast_ref::<DnsTemporary>().is_some() {
                        transient = true;
                    }
                }
                if let Some(io) = s.downcast_ref::<std::io::Error>() {
                    if matches!(
                        io.kind(),
                        K::ConnectionRefused | K::ConnectionReset | K::TimedOut
                    ) {
                        transient = true;
                    }
                }
                src = s.source();
            }
            if transient {
                FetchError::Transient(detail)
            } else {
                FetchError::Refused(format!("bad response: {detail}"))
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
                .header(reqwest::header::ACCEPT_ENCODING, "identity")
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

#[cfg(test)]
mod tests {
    use super::*;

    struct Never;
    impl MetadataFetcher for Never {
        fn fetch<'a>(
            &'a self,
            _url: &'a str,
        ) -> BoxFuture<'a, Result<MetadataResponse, FetchError>> {
            Box::pin(std::future::pending())
        }
    }

    struct Panics;
    impl MetadataFetcher for Panics {
        fn fetch<'a>(
            &'a self,
            _url: &'a str,
        ) -> BoxFuture<'a, Result<MetadataResponse, FetchError>> {
            Box::pin(async { panic!("fetcher bug") })
        }
    }

    const CLIENT: &str = "https://app.example.com/c";

    fn flights(r: &Resolver) -> usize {
        lock(&r.cache).flights.len()
    }

    #[test]
    fn a_cancelled_caller_frees_its_flight() {
        let r =
            Resolver::new(CimdSettings::new("https://as.example.com"), Arc::new(Never)).unwrap();
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut a = Box::pin(r.resolve(CLIENT, Some(0.0)));
        let mut b = Box::pin(r.resolve(CLIENT, Some(0.0)));
        assert!(a.as_mut().poll(&mut cx).is_pending());
        assert!(b.as_mut().poll(&mut cx).is_pending());
        assert_eq!(flights(&r), 1);
        drop(a);
        assert_eq!(flights(&r), 1); // b still waits
        drop(b);
        assert_eq!(flights(&r), 0);
    }

    #[tokio::test]
    async fn a_panicking_fetch_frees_its_flight_and_is_recorded() {
        let r = Resolver::new(
            CimdSettings::new("https://as.example.com"),
            Arc::new(Panics),
        )
        .unwrap();
        let e = r.resolve(CLIENT, Some(0.0)).await.unwrap_err();
        assert_eq!(e.reason, Reason::ClientMetadataInvalid);
        assert_eq!(flights(&r), 0);
        assert!(lock(&r.cache).failures.get(CLIENT).is_some());
    }

    #[test]
    fn bounded_evicts_oldest() {
        let mut b = Bounded::new(2);
        b.insert("a".to_string(), 1);
        b.insert("b".to_string(), 2);
        b.insert("a".to_string(), 3); // replaced: now the newest
        b.insert("c".to_string(), 4);
        assert_eq!(b.get("b"), None);
        assert_eq!((b.get("a"), b.get("c")), (Some(&3), Some(&4)));
        assert_eq!(b.remove("a"), Some(3));
        assert_eq!((b.map.len(), b.order.len()), (1, 1));
    }
}
