//! Error types and the reason-code table shared with every oauth-wag library.

use std::fmt;

/// Who has to act to fix a refusal (draft section 7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Actor {
    /// The agent platform must fix the grant or the request.
    Platform,
    /// An administrator of this authorization server must change its configuration.
    Administrator,
    /// Temporary server-side failure; retry later.
    Server,
    /// The calling OAuth client sent a bad request (ID-JAG and CIMD).
    Client,
}

impl Actor {
    /// The lower-case name used in the test vectors.
    pub fn as_str(self) -> &'static str {
        match self {
            Actor::Platform => "platform",
            Actor::Administrator => "administrator",
            Actor::Server => "server",
            Actor::Client => "client",
        }
    }
    fn text(self) -> &'static str {
        match self {
            Actor::Platform => "The agent platform must fix the grant or the request",
            Actor::Administrator => {
                "An administrator of this authorization server must change its configuration"
            }
            Actor::Server => "Temporary server-side failure; retry later",
            Actor::Client => "The client must fix its request",
        }
    }
}

macro_rules! reasons {
    (
        wag { $($variant:ident => $name:literal, $error:literal, $actor:ident;)* }
        extra { $($xvariant:ident => $xname:literal, $xerror:literal, $xactor:ident;)* }
    ) => {
        /// Stable reason codes: WAG's (docs/design.md section 4), then those added by ID-JAG
        /// (docs/design-idjag.md section 5) and CIMD (docs/design-cimd.md).
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum Reason { $($variant,)* $($xvariant,)* }

        impl Reason {
            /// Every WAG reason, in table order (`spec/vectors/verify.json`).
            pub const ALL: &'static [Reason] = &[$(Reason::$variant),*];
            /// The snake_case code, e.g. `"expired"`.
            pub fn as_str(self) -> &'static str {
                match self { $(Reason::$variant => $name,)* $(Reason::$xvariant => $xname,)* }
            }
            /// The OAuth error code in the WAG table (for reasons that only ID-JAG or CIMD use,
            /// their only mapping). See [`Reason::mapping`] for the per-profile tables.
            pub fn oauth_error(self) -> &'static str {
                match self { $(Reason::$variant => $error,)* $(Reason::$xvariant => $xerror,)* }
            }
            /// Who has to act, in the WAG table (or the reason's only mapping).
            pub fn actor(self) -> Actor {
                match self { $(Reason::$variant => Actor::$actor,)* $(Reason::$xvariant => Actor::$xactor,)* }
            }
        }
    };
}

reasons! {
    wag {
        Malformed => "malformed", "invalid_grant", Platform;
        TypInvalid => "typ_invalid", "invalid_grant", Platform;
        AlgNotAllowed => "alg_not_allowed", "invalid_grant", Platform;
        CritUnsupported => "crit_unsupported", "invalid_grant", Platform;
        ClaimMissing => "claim_missing", "invalid_grant", Platform;
        ClaimInvalid => "claim_invalid", "invalid_grant", Platform;
        IssuerUnknown => "issuer_unknown", "invalid_grant", Administrator;
        TenantUnknown => "tenant_unknown", "invalid_grant", Administrator;
        IssuerAmbiguous => "issuer_ambiguous", "invalid_grant", Administrator;
        KeysUnavailable => "keys_unavailable", "temporarily_unavailable", Server;
        KeyNotFound => "key_not_found", "invalid_grant", Platform;
        SignatureInvalid => "signature_invalid", "invalid_grant", Platform;
        CnfUnsupported => "cnf_unsupported", "invalid_grant", Platform;
        AudMismatch => "aud_mismatch", "invalid_grant", Platform;
        Expired => "expired", "invalid_grant", Platform;
        NotYetValid => "not_yet_valid", "invalid_grant", Platform;
        LifetimeExceeded => "lifetime_exceeded", "invalid_grant", Platform;
        AudTenantInvalid => "aud_tenant_invalid", "invalid_grant", Administrator;
        AgentNotAllowed => "agent_not_allowed", "invalid_grant", Administrator;
        ResourceMissing => "resource_missing", "invalid_target", Platform;
        ResourceNotAllowed => "resource_not_allowed", "invalid_target", Administrator;
        ScopeNotAllowed => "scope_not_allowed", "invalid_scope", Administrator;
        Replay => "replay", "invalid_grant", Platform;
        ReplayUnavailable => "replay_unavailable", "temporarily_unavailable", Server;
    }
    extra {
        ActorTokenUnsupported => "actor_token_unsupported", "invalid_request", Client;
        DpopUnsupported => "dpop_unsupported", "invalid_request", Client;
        ClientAuthRequired => "client_auth_required", "invalid_client", Client;
        ClientMismatch => "client_mismatch", "invalid_grant", Client;
        ClientNotAllowed => "client_not_allowed", "access_denied", Administrator;
        ResourceMismatch => "resource_mismatch", "invalid_grant", Client;
        UserUnknown => "user_unknown", "access_denied", Administrator;
        ClientIdInvalid => "client_id_invalid", "invalid_client", Client;
        ClientHostNotAllowed => "client_host_not_allowed", "invalid_client", Administrator;
        ClientIdConfusable => "client_id_confusable", "invalid_client", Client;
        ClientMetadataUnavailable => "client_metadata_unavailable", "invalid_client", Client;
        ClientMetadataInvalid => "client_metadata_invalid", "invalid_client", Client;
        ClientIdMismatch => "client_id_mismatch", "invalid_client", Client;
        ClientAuthMethodUnsupported => "client_auth_method_unsupported", "invalid_client", Client;
        ClientGrantTypesUnsupported => "client_grant_types_unsupported", "invalid_client", Client;
        ClientAuthUnexpected => "client_auth_unexpected", "invalid_client", Client;
        ClientAssertionInvalid => "client_assertion_invalid", "invalid_client", Client;
        ClientAssertionReplay => "client_assertion_replay", "invalid_client", Client;
    }
}

/// Which reason table applies: WAG, ID-JAG and CIMD map some reasons differently.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Profile {
    /// Workload Authorization Grants (docs/design.md).
    Wag,
    /// Identity Assertion JWT Authorization Grants (docs/design-idjag.md).
    IdJag,
    /// Client ID Metadata Documents (docs/design-cimd.md).
    Cimd,
}

impl Reason {
    /// The ID-JAG reasons, in the order of `spec/vectors/idjag.json` (plus `user_unknown`, which
    /// applications raise when their user lookup finds no account).
    pub const IDJAG: &'static [Reason] = &[
        Reason::Malformed,
        Reason::TypInvalid,
        Reason::AlgNotAllowed,
        Reason::CritUnsupported,
        Reason::ClaimMissing,
        Reason::ClaimInvalid,
        Reason::IssuerUnknown,
        Reason::TenantUnknown,
        Reason::IssuerAmbiguous,
        Reason::KeysUnavailable,
        Reason::KeyNotFound,
        Reason::SignatureInvalid,
        Reason::CnfUnsupported,
        Reason::AudMismatch,
        Reason::Expired,
        Reason::NotYetValid,
        Reason::LifetimeExceeded,
        Reason::AudTenantInvalid,
        Reason::AgentNotAllowed,
        Reason::ResourceMissing,
        Reason::ResourceNotAllowed,
        Reason::ScopeNotAllowed,
        Reason::Replay,
        Reason::ReplayUnavailable,
        Reason::ActorTokenUnsupported,
        Reason::DpopUnsupported,
        Reason::ClientAuthRequired,
        Reason::ClientMismatch,
        Reason::ClientNotAllowed,
        Reason::ResourceMismatch,
        Reason::UserUnknown,
    ];

    /// The CIMD reasons, in the order of `spec/vectors/cimd.json`.
    pub const CIMD: &'static [Reason] = &[
        Reason::ClientIdInvalid,
        Reason::ClientHostNotAllowed,
        Reason::ClientIdConfusable,
        Reason::ClientMetadataUnavailable,
        Reason::ClientMetadataInvalid,
        Reason::ClientIdMismatch,
        Reason::ClientAuthMethodUnsupported,
        Reason::ClientGrantTypesUnsupported,
        Reason::ClientAuthUnexpected,
        Reason::ClientAssertionInvalid,
        Reason::ClientAssertionReplay,
        Reason::ReplayUnavailable,
        Reason::KeysUnavailable,
    ];

    /// The OAuth error and actor of this reason in `profile`'s table, or `None` if the profile
    /// does not use it. ID-JAG's `scope_not_allowed` is `access_denied` when the policy leaves
    /// no scope; that is decided per error ([`WagError::error`]).
    pub fn mapping(self, profile: Profile) -> Option<(&'static str, Actor)> {
        let base = Some((self.oauth_error(), self.actor()));
        match profile {
            Profile::Wag => Reason::ALL.contains(&self).then_some(base).flatten(),
            Profile::IdJag => match self {
                Reason::AgentNotAllowed => Some(("access_denied", Actor::Administrator)),
                Reason::ResourceMissing => Some(("invalid_grant", Actor::Platform)),
                Reason::ResourceNotAllowed => Some(("invalid_grant", Actor::Administrator)),
                r if Reason::IDJAG.contains(&r) => base,
                _ => None,
            },
            Profile::Cimd => Reason::CIMD.contains(&self).then_some(base).flatten(),
        }
    }
}

/// A grant (WAG or ID-JAG) or a client (CIMD) was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WagError {
    /// Stable reason code.
    pub reason: Reason,
    /// Human-readable detail (bounded; safe to return).
    pub detail: String,
    error: &'static str,
    actor: Actor,
    status: Option<u16>,
}

impl WagError {
    pub(crate) fn new(reason: Reason, detail: impl Into<String>) -> Self {
        WagError {
            reason,
            detail: detail.into(),
            error: reason.oauth_error(),
            actor: reason.actor(),
            status: None,
        }
    }

    /// A refusal mapped with `profile`'s reason table (e.g. an application's ID-JAG
    /// `user_unknown`). A reason the profile does not use keeps its WAG mapping.
    pub fn with_profile(profile: Profile, reason: Reason, detail: impl Into<String>) -> Self {
        let (error, actor) = reason
            .mapping(profile)
            .unwrap_or((reason.oauth_error(), reason.actor()));
        let status = (reason == Reason::ClientMetadataUnavailable).then_some(503);
        WagError {
            reason,
            detail: detail.into(),
            error,
            actor,
            status,
        }
    }

    /// The same error with another OAuth error code (where the contract decides it per case).
    pub(crate) fn with_error(mut self, error: &'static str) -> Self {
        self.error = error;
        self
    }

    /// OAuth error code: `invalid_grant`, `invalid_scope`, `invalid_target`,
    /// `temporarily_unavailable` and, for ID-JAG and CIMD, `invalid_request`, `invalid_client`
    /// or `access_denied`.
    pub fn error(&self) -> &'static str {
        self.error
    }
    /// Who has to act.
    pub fn actor(&self) -> Actor {
        self.actor
    }
    /// True for `temporarily_unavailable` and for `client_metadata_unavailable` (HTTP 503).
    pub fn retryable(&self) -> bool {
        self.error == "temporarily_unavailable" || self.status == Some(503)
    }
    /// HTTP status for a token-endpoint response (503 for retryable errors).
    pub fn status_code(&self) -> u16 {
        match self.status {
            Some(s) => s,
            None if self.retryable() => 503,
            None => 400,
        }
    }
    /// The `error_description`: the detail plus who has to act.
    pub fn description(&self) -> String {
        let d = if self.detail.is_empty() {
            self.reason.as_str()
        } else {
            &self.detail
        };
        format!("{d}. {}.", self.actor().text())
    }
    /// RFC 6749 section 5.2 error body.
    pub fn to_oauth_json(&self) -> serde_json::Value {
        serde_json::json!({"error": self.error(), "error_description": self.description()})
    }
}

impl fmt::Display for WagError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.reason.as_str(), self.detail)
    }
}

impl std::error::Error for WagError {}

/// Configuration error codes (docs/design.md section 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ConfigErrorCode {
    TenantRequired,
    IssuerInvalid,
    KeysMissing,
    AlgForbidden,
    PolicyMissing,
    PolicyInvalid,
    PolicyIssuerOnly,
    IssuerAmbiguous,
    VerifierInvalid,
}

impl ConfigErrorCode {
    /// The snake_case code used in the vectors.
    pub fn as_str(self) -> &'static str {
        match self {
            ConfigErrorCode::TenantRequired => "tenant_required",
            ConfigErrorCode::IssuerInvalid => "issuer_invalid",
            ConfigErrorCode::KeysMissing => "keys_missing",
            ConfigErrorCode::AlgForbidden => "alg_forbidden",
            ConfigErrorCode::PolicyMissing => "policy_missing",
            ConfigErrorCode::PolicyInvalid => "policy_invalid",
            ConfigErrorCode::PolicyIssuerOnly => "policy_issuer_only",
            ConfigErrorCode::IssuerAmbiguous => "issuer_ambiguous",
            ConfigErrorCode::VerifierInvalid => "verifier_invalid",
        }
    }
}

/// Unsafe or inconsistent verifier configuration. Returned when a verifier is built.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigError {
    /// The error code.
    pub code: ConfigErrorCode,
    /// What is wrong.
    pub detail: String,
}

impl ConfigError {
    pub(crate) fn new(code: ConfigErrorCode, detail: impl Into<String>) -> Self {
        ConfigError {
            code,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.detail)
    }
}

impl std::error::Error for ConfigError {}

/// Invalid arguments to [`crate::sign`], [`crate::idjag::sign_idjag`] or a metadata helper.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArgumentError(pub String);

impl fmt::Display for ArgumentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ArgumentError {}
