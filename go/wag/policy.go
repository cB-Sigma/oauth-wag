package wag

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Policy decides which agents of a registration get which scopes and resources
// (oauth-wag docs/design.md section 3). All constraints that are set must hold.
// A policy must restrict agents beyond the issuer: set Subjects, a non-empty
// SubjectPrefix, or Claims on something other than iss, aud and the tenant claim
// (the Claude Tag profile supplies its own subject rule).
type Policy struct {
	// Subjects is an exact, case-sensitive allow-list of sub values (nil: unset).
	Subjects []string
	// SubjectPrefix, if non-empty, must prefix sub.
	SubjectPrefix string
	// Claims maps a claim name to allowed strings; an array claim matches if any
	// element is allowed. nickname may not be used.
	Claims map[string][]string
	// Scopes that may be granted (none if empty).
	Scopes []string
	// DefaultScope is granted when neither the request nor the grant names a scope.
	DefaultScope string
	// Resources, if non-nil, lists the resource values that may be requested.
	Resources []string
	// Check is an optional extra rule, run after the scope decision.
	Check func(*Grant, []string) bool
}

func (p *Policy) validate(r *Registration) error {
	if p.Subjects != nil && len(p.Subjects) == 0 {
		return errors.New("policy subjects must not be empty (leave it nil instead)")
	}
	if _, ok := p.Claims["nickname"]; ok {
		return errors.New("policy cannot authorize on nickname")
	}
	allowed := map[string]bool{}
	for _, s := range p.Scopes {
		allowed[s] = true
	}
	for _, s := range SplitScope(p.DefaultScope) {
		if !allowed[s] {
			return errors.New("policy default scope must be within scopes")
		}
	}
	narrow := len(p.Subjects) > 0 || p.SubjectPrefix != ""
	for name, vals := range p.Claims {
		if name == "iss" || name == "aud" || (r.Tenant != nil && name == r.Tenant.Claim) {
			continue
		}
		if len(vals) > 0 {
			narrow = true
		}
	}
	if !narrow && r.Profile != ProfileClaudeTag {
		return ErrPolicyIssuerOnly
	}
	return nil
}

// ErrPolicyIssuerOnly: a policy that admits every agent of the issuer is refused.
var ErrPolicyIssuerOnly = errors.New("the policy must restrict agents (subjects, subject prefix or claims), not only the issuer")

func refuse(code string, reason Reason, actor Actor, desc string) error {
	return &Error{Code: code, Reason: reason, Actor: actor, Description: desc}
}

// Authorize runs steps 15-17 of the oauth-wag contract for a grant that passed
// Check: the agent rule, the resource and the scope. scope is the request's
// scope parameter (nil if absent). It returns the granted scopes.
func (p *Policy) Authorize(g *Grant, resource string, requireResource bool, scope *string) ([]string, error) {
	// 15 agent
	if p.Subjects != nil && !contains(p.Subjects, g.Subject) {
		return nil, refuse(CodeInvalidGrant, ReasonAgentNotAllowed, ActorAdministrator, "this agent is not allowed")
	}
	if p.SubjectPrefix != "" && !strings.HasPrefix(g.Subject, p.SubjectPrefix) {
		return nil, refuse(CodeInvalidGrant, ReasonAgentNotAllowed, ActorAdministrator, "this agent is not allowed")
	}
	for name, vals := range p.Claims {
		if !claimAllowed(g, name, vals) {
			return nil, refuse(CodeInvalidGrant, ReasonAgentNotAllowed, ActorAdministrator,
				fmt.Sprintf("claim %s does not match the policy", truncateRunes(name, 64)))
		}
	}
	// 16 resource
	if resource == "" {
		if requireResource {
			return nil, refuse(CodeInvalidTarget, ReasonResourceMissing, ActorPlatform, "the resource parameter is required")
		}
	} else if p.Resources != nil && !contains(p.Resources, resource) {
		return nil, refuse(CodeInvalidTarget, ReasonResourceNotAllowed, ActorAdministrator, "this resource is not allowed")
	}
	// 17 scope
	allowed := map[string]bool{}
	for _, s := range p.Scopes {
		allowed[s] = true
	}
	var requested []string
	if scope != nil {
		requested = SplitScope(*scope)
	}
	asserted := g.Scope
	var granted []string
	switch {
	case len(requested) > 0:
		for _, r := range requested {
			if len(asserted) > 0 && !contains(asserted, r) {
				return nil, refuse(CodeInvalidScope, ReasonScopeNotAllowed, ActorAdministrator, "requested scope exceeds the grant's scope")
			}
		}
		for _, r := range requested {
			if !allowed[r] {
				return nil, refuse(CodeInvalidScope, ReasonScopeNotAllowed, ActorAdministrator, "a requested scope is not allowed for this agent")
			}
		}
		granted = requested
	case len(asserted) > 0:
		for _, a := range asserted {
			if allowed[a] {
				granted = append(granted, a)
			}
		}
		if len(granted) == 0 {
			return nil, refuse(CodeInvalidScope, ReasonScopeNotAllowed, ActorAdministrator, "none of the grant's scopes is allowed for this agent")
		}
	default:
		granted = SplitScope(p.DefaultScope)
	}
	if p.Check != nil && !p.Check(g, granted) {
		return nil, refuse(CodeInvalidGrant, ReasonAgentNotAllowed, ActorAdministrator, "this agent is not allowed")
	}
	return granted, nil
}

func claimAllowed(g *Grant, name string, vals []string) bool {
	raw, ok := g.Claims[name]
	if !ok {
		return false
	}
	if s, ok := g.StringClaim(name); ok {
		return contains(vals, s)
	}
	var arr []any
	if err := json.Unmarshal(raw, &arr); err != nil {
		return false
	}
	for _, v := range arr {
		if s, ok := v.(string); ok && contains(vals, s) {
			return true
		}
	}
	return false
}

// clone returns a deep copy (nil for nil).
func (p *Policy) clone() *Policy {
	if p == nil {
		return nil
	}
	c := *p
	c.Subjects = cloneStrings(p.Subjects)
	c.Scopes = cloneStrings(p.Scopes)
	c.Resources = cloneStrings(p.Resources)
	if p.Claims != nil {
		c.Claims = make(map[string][]string, len(p.Claims))
		for k, v := range p.Claims {
			c.Claims[k] = cloneStrings(v)
		}
	}
	return &c
}
