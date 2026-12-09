# Go

```sh
go get github.com/cB-Sigma/oauth-wag/go
```

The Go module is the validator that powers
[wag-gateway](https://github.com/cB-Sigma/wag-gateway), moved here so there
is one Go implementation running the shared vectors. Crypto is go-jose v4;
it needs Go 1.26 or later.

## Verify grants

The `config` package builds a verifier from the same JSON shape the test
vectors and the other languages use, with the same ordered configuration
errors (`*config.Error{Code, Detail}`):

```go
import (
	"encoding/json"

	"github.com/cB-Sigma/oauth-wag/go/config"
	"github.com/cB-Sigma/oauth-wag/go/replay"
	"github.com/redis/go-redis/v9"
)

v, err := config.New(
	json.RawMessage(`{"issuer": "https://auth.example.com", "require_resource": true}`),
	[]json.RawMessage{json.RawMessage(`{
		"id": "acme-agents",
		"issuer": "https://agents.acme.example",
		"discovery": "openid",
		"policy": {"subject_prefix": "agent/", "scopes": ["tickets:read"]}
	}`)},
	config.Options{Replay: replay.NewRedis(redis.NewClient(&redis.Options{Addr: addr, MaxRetries: -1}), "")},
)

grant, scope, err := v.Verify(ctx, assertion, resource, nil) // nil: no scope requested
// grant.Agent = AgentKey{Issuer, Tenant, Subject}; scope is the granted scope
```

A rejection is a `*wag.Error`; its `Reason` is one of the shared reason codes
and maps to an OAuth error (`invalid_grant`, `invalid_target`,
`invalid_scope`, `temporarily_unavailable`). See
[Errors](../guides/errors.md).

Use `replay.NewMemory(capacity)` for a single process. Replay keys are the
shared `oauth-wag:jti:` keys, so Go, Python, TypeScript and Rust verifiers can
share one Redis.

## Lower-level API

`wag.New([]wag.Registration, wag.Options)` builds a validator directly from
Go structs; `Validate` runs the contract's steps 1–14 (signature, claims,
audience, time) and `Verify` adds policy, resource, scope and replay. The
`wag/keys` package provides static, JWKS-URI and discovery key sources.
