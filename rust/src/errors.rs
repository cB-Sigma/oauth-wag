//! Error types and the reason-code table shared with every oauth-wag library.

use std::fmt;

/// Who has to act to fix a refusal (draft section 7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Actor {
    /// The agent platform must fix the grant or the request.
    Platform,
    /// An administrator of this authorization server must change its configuration.
    Administrator,
    /// Temporary server-side failure; retry later.
    Server,
}

impl Actor {
    /// The lower-case name used in the test vectors.
    pub fn as_str(self) -> &'static str {
        match self {
            Actor::Platform => "platform",
            Actor::Administrator => "administrator",
            Actor::Server => "server",
        }
    }
    fn text(self) -> &'static str {
        match self {
            Actor::Platform => "The agent platform must fix the grant or the request",
            Actor::Administrator => {
                "An administrator of this authorization server must change its configuration"
            }
            Actor::Server => "Temporary server-side failure; retry later",
        }
    }
}

macro_rules! reasons {
    ($($variant:ident => $name:literal, $error:literal, $actor:ident;)*) => {
        /// Stable reason codes (docs/design.md section 4).
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum Reason { $($variant),* }

        impl Reason {
            /// Every reason, in table order.
            pub const ALL: &'static [Reason] = &[$(Reason::$variant),*];
            /// The snake_case code, e.g. `"expired"`.
            pub fn as_str(self) -> &'static str { match self { $(Reason::$variant => $name),* } }
            /// The OAuth error code.
            pub fn oauth_error(self) -> &'static str { match self { $(Reason::$variant => $error),* } }
            /// Who has to act.
            pub fn actor(self) -> Actor { match self { $(Reason::$variant => Actor::$actor),* } }
        }
    };
}

reasons! {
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

/// A Workload Authorization Grant was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WagError {
    /// Stable reason code.
    pub reason: Reason,
    /// Human-readable detail (bounded; safe to return).
    pub detail: String,
}

impl WagError {
    pub(crate) fn new(reason: Reason, detail: impl Into<String>) -> Self {
        WagError {
            reason,
            detail: detail.into(),
        }
    }
    /// OAuth error code: `invalid_grant`, `invalid_scope`, `invalid_target` or `temporarily_unavailable`.
    pub fn error(&self) -> &'static str {
        self.reason.oauth_error()
    }
    /// Who has to act.
    pub fn actor(&self) -> Actor {
        self.reason.actor()
    }
    /// True for `temporarily_unavailable`.
    pub fn retryable(&self) -> bool {
        self.error() == "temporarily_unavailable"
    }
    /// HTTP status for a token-endpoint response (503 for retryable errors).
    pub fn status_code(&self) -> u16 {
        if self.retryable() {
            503
        } else {
            400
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

/// Invalid arguments to [`crate::sign`] (or a metadata helper).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArgumentError(pub String);

impl fmt::Display for ArgumentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ArgumentError {}
