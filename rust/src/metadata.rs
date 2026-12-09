//! RFC 8414 authorization-server metadata and RFC 9728 protected-resource metadata.

use crate::config::check_issuer_url;
use crate::errors::ArgumentError;
use serde_json::{Map, Value};

/// The jwt-bearer grant type.
pub const JWT_BEARER: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
/// The WAG grant profile for `authorization_grant_profiles_supported`.
pub const WAG_GRANT_PROFILE: &str = "urn:ietf:params:oauth:grant-profile:wag";
/// The ID-JAG grant profile (draft-ietf-oauth-identity-assertion-authz-grant section 7.2).
pub const IDJAG_GRANT_PROFILE: &str = "urn:ietf:params:oauth:grant-profile:id-jag";
/// The WAG token type URI.
pub const WAG_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:wag";

fn append(v: Option<&Value>, item: &str) -> Value {
    let mut out: Vec<Value> = match v {
        Some(Value::Array(a)) => a.clone(),
        Some(Value::String(s)) => vec![Value::String(s.clone())],
        _ => Vec::new(),
    };
    if !out.iter().any(|x| x == item) {
        out.push(item.into());
    }
    Value::Array(out)
}

/// Authorization server metadata (RFC 8414) advertising WAG support. Keeps everything in `base`.
/// Same as [`authorization_server_metadata_for`] with the `wag` profile.
pub fn authorization_server_metadata(
    issuer: &str,
    token_endpoint: &str,
    base: Option<&Map<String, Value>>,
) -> Result<Value, ArgumentError> {
    authorization_server_metadata_for(issuer, token_endpoint, base, &["wag"], false)
}

/// Authorization server metadata (RFC 8414) advertising WAG and/or ID-JAG support.
///
/// Adds `jwt-bearer` to `grant_types_supported` and each profile's URN (`"wag"`, `"idjag"`) to
/// `authorization_grant_profiles_supported`, keeping everything in `base`. With the `wag` profile,
/// `none` is added to `token_endpoint_auth_methods_supported` (WAG requests carry no client
/// authentication); ID-JAG clients authenticate, so `idjag` adds no method. `cimd` adds
/// `client_id_metadata_document_supported: true`. Trusted issuers are never listed.
pub fn authorization_server_metadata_for(
    issuer: &str,
    token_endpoint: &str,
    base: Option<&Map<String, Value>>,
    profiles: &[&str],
    cimd: bool,
) -> Result<Value, ArgumentError> {
    check_issuer_url(issuer, true, false).map_err(|e| ArgumentError(format!("issuer {e}")))?;
    check_issuer_url(token_endpoint, true, false)
        .map_err(|e| ArgumentError(format!("token_endpoint {e}")))?;
    if profiles.is_empty() {
        return Err(ArgumentError(
            "profiles must be a non-empty list of \"wag\" and/or \"idjag\"".into(),
        ));
    }
    let mut urns = Vec::new();
    for p in profiles {
        urns.push(match *p {
            "wag" => WAG_GRANT_PROFILE,
            "idjag" => IDJAG_GRANT_PROFILE,
            other => {
                return Err(ArgumentError(format!(
                    "unknown profile {:?}; expected \"wag\" or \"idjag\"",
                    other.chars().take(32).collect::<String>()
                )))
            }
        });
    }
    let mut doc = base.cloned().unwrap_or_default();
    if doc.get("issuer").is_some_and(|v| v != issuer) {
        return Err(ArgumentError("base metadata has a different issuer".into()));
    }
    if doc
        .get("token_endpoint")
        .is_some_and(|v| v != token_endpoint)
    {
        return Err(ArgumentError(
            "base metadata has a different token_endpoint".into(),
        ));
    }
    doc.insert("issuer".into(), issuer.into());
    doc.insert("token_endpoint".into(), token_endpoint.into());
    let g = append(doc.get("grant_types_supported"), JWT_BEARER);
    doc.insert("grant_types_supported".into(), g);
    for urn in urns {
        let p = append(doc.get("authorization_grant_profiles_supported"), urn);
        doc.insert("authorization_grant_profiles_supported".into(), p);
    }
    if profiles.contains(&"wag") {
        let a = append(doc.get("token_endpoint_auth_methods_supported"), "none");
        doc.insert("token_endpoint_auth_methods_supported".into(), a);
    }
    if cimd {
        doc.insert("client_id_metadata_document_supported".into(), true.into());
    }
    Ok(Value::Object(doc))
}

/// Protected resource metadata (RFC 9728). Clients use the first authorization server.
pub fn protected_resource_metadata(
    resource: &str,
    authorization_servers: &[&str],
    scopes_supported: Option<&[&str]>,
    resource_name: Option<&str>,
) -> Result<Value, ArgumentError> {
    check_issuer_url(resource, true, false).map_err(|e| ArgumentError(format!("resource {e}")))?;
    if authorization_servers.is_empty() {
        return Err(ArgumentError(
            "at least one authorization server is required".into(),
        ));
    }
    for s in authorization_servers {
        check_issuer_url(s, true, false)
            .map_err(|e| ArgumentError(format!("authorization server {e}")))?;
    }
    let mut doc = Map::new();
    doc.insert("resource".into(), resource.into());
    doc.insert(
        "authorization_servers".into(),
        authorization_servers
            .iter()
            .map(|s| Value::from(*s))
            .collect(),
    );
    doc.insert(
        "bearer_methods_supported".into(),
        vec![Value::from("header")].into(),
    );
    if let Some(s) = scopes_supported {
        doc.insert(
            "scopes_supported".into(),
            s.iter().map(|x| Value::from(*x)).collect(),
        );
    }
    if let Some(n) = resource_name {
        doc.insert("resource_name".into(), n.into());
    }
    Ok(Value::Object(doc))
}
