package wag

import (
	"errors"
	"fmt"
)

// OAuth error codes used by this package and the gateway.
const (
	CodeInvalidRequest         = "invalid_request"
	CodeInvalidGrant           = "invalid_grant"
	CodeInvalidScope           = "invalid_scope"
	CodeInvalidTarget          = "invalid_target"
	CodeUnsupportedGrantType   = "unsupported_grant_type"
	CodeServerError            = "server_error"
	CodeTemporarilyUnavailable = "temporarily_unavailable"
	// CodeInvalidClient and CodeAccessDenied are used by the idjag and cimd packages.
	CodeInvalidClient = "invalid_client"
	CodeAccessDenied  = "access_denied"
)

// Reason is a stable, language-neutral refusal code shared with the
// cB-Sigma/oauth-wag test vectors. Code is the OAuth error it maps to.
type Reason string

// Reasons.
const (
	ReasonMalformed         Reason = "malformed"
	ReasonTypInvalid        Reason = "typ_invalid"
	ReasonAlgNotAllowed     Reason = "alg_not_allowed"
	ReasonCritUnsupported   Reason = "crit_unsupported"
	ReasonIssuerUnknown     Reason = "issuer_unknown"
	ReasonTenantUnknown     Reason = "tenant_unknown"
	ReasonIssuerAmbiguous   Reason = "issuer_ambiguous"
	ReasonKeyNotFound       Reason = "key_not_found"
	ReasonSignatureInvalid  Reason = "signature_invalid"
	ReasonClaimMissing      Reason = "claim_missing"
	ReasonClaimInvalid      Reason = "claim_invalid"
	ReasonAudMismatch       Reason = "aud_mismatch"
	ReasonAudTenantInvalid  Reason = "aud_tenant_invalid"
	ReasonExpired           Reason = "expired"
	ReasonNotYetValid       Reason = "not_yet_valid"
	ReasonLifetimeExceeded  Reason = "lifetime_exceeded"
	ReasonReplay            Reason = "replay"
	ReasonCnfUnsupported    Reason = "cnf_unsupported"
	ReasonKeysUnavailable   Reason = "keys_unavailable"
	ReasonReplayUnavailable Reason = "replay_unavailable"
	// The following are returned by policy, not by the Validator.
	ReasonAgentNotAllowed    Reason = "agent_not_allowed"
	ReasonScopeNotAllowed    Reason = "scope_not_allowed"
	ReasonResourceMissing    Reason = "resource_missing"
	ReasonResourceNotAllowed Reason = "resource_not_allowed"
	ReasonInternal           Reason = "internal"
)

// Actor says who has to act to resolve a refusal (draft section 7).
type Actor string

// Actors.
const (
	// ActorPlatform: the assertion is invalid; the agent platform must fix it.
	ActorPlatform Actor = "platform"
	// ActorAdministrator: trust or policy is missing at this authorization
	// server; its administrator must act.
	ActorAdministrator Actor = "administrator"
	// ActorClient: the calling OAuth client sent a bad request or failed
	// client authentication; the client must fix it (idjag and cimd).
	ActorClient Actor = "client"
	// ActorNone: a transient condition; retry later (the contract's "server").
	ActorNone Actor = ""
)

// Error is a refusal with an OAuth error code.
type Error struct {
	// Code is the OAuth error code, e.g. invalid_grant.
	Code string
	// Reason is the stable refusal code.
	Reason Reason
	// Description is safe to return to the caller as error_description.
	Description string
	// Actor says who must act.
	Actor Actor
	// Err is an internal cause for logs only. It may contain detail that
	// should not be returned to an unauthenticated caller.
	Err error
	// HTTPStatus overrides the token endpoint's HTTP status (see StatusCode);
	// cimd sets 503 for client_metadata_unavailable, an invalid_client error.
	HTTPStatus int
}

// StatusCode is the HTTP status of a token-endpoint error response:
// HTTPStatus if set, 503 for temporarily_unavailable (with Retry-After), and
// 400 otherwise.
func (e *Error) StatusCode() int {
	switch {
	case e.HTTPStatus != 0:
		return e.HTTPStatus
	case e.Code == CodeTemporarilyUnavailable:
		return 503
	}
	return 400
}

// Retryable reports whether retrying later may succeed (HTTP 503).
func (e *Error) Retryable() bool { return e.StatusCode() == 503 }

func (e *Error) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("%s: %s: %v", e.Code, e.Description, e.Err)
	}
	return e.Code + ": " + e.Description
}

func (e *Error) Unwrap() error { return e.Err }

// ErrorDescription returns Description followed by who must act, suitable
// for the error_description response parameter.
func (e *Error) ErrorDescription() string {
	switch e.Actor {
	case ActorPlatform:
		return e.Description + " (the agent platform must correct the request)"
	case ActorAdministrator:
		return e.Description + " (an administrator of this authorization server must act)"
	case ActorClient:
		return e.Description + " (the client must correct the request)"
	default:
		return e.Description
	}
}

// AsError extracts an *Error from err, or wraps err as a server_error.
func AsError(err error) *Error {
	var e *Error
	if errors.As(err, &e) {
		return e
	}
	return &Error{Code: CodeServerError, Reason: ReasonInternal, Description: "internal error", Err: err}
}

func platformErr(r Reason, desc string, cause error) *Error {
	return &Error{Code: CodeInvalidGrant, Reason: r, Description: desc, Actor: ActorPlatform, Err: cause}
}

func adminErr(r Reason, desc string) *Error {
	return &Error{Code: CodeInvalidGrant, Reason: r, Description: desc, Actor: ActorAdministrator}
}

func unavailableErr(r Reason, desc string, cause error) *Error {
	return &Error{Code: CodeTemporarilyUnavailable, Reason: r, Description: desc, Err: cause}
}
