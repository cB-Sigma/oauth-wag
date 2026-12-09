package config_test

import (
	"encoding/json"
	"testing"

	"github.com/cB-Sigma/oauth-wag/go/config"
	"github.com/cB-Sigma/oauth-wag/go/replay"
)

const jwk = `{"keys":[{"kty":"EC","crv":"P-256","kid":"k1","alg":"ES256","use":"sig","x":"BPxdkiApLFn9yp7ZuRMNM7GLkQNxqRclHqLeivCQS_c","y":"UuMrPXxx2wNZ7vId99GL1qiCRziC2M7PVLFoBtyrJ1M"}]}`

func build(verifier, reg string) error {
	_, err := config.New(json.RawMessage(verifier), []json.RawMessage{json.RawMessage(reg)},
		config.Options{Replay: replay.NewMemory(0)})
	return err
}

func code(err error) string {
	if ce, ok := err.(*config.Error); ok {
		return ce.Code
	}
	if err != nil {
		return err.Error()
	}
	return ""
}

func TestStrictJSON(t *testing.T) {
	reg := `{"id":"a","issuer":"https://wip.example.com","jwks":` + jwk + `,"policy":{"subjects":["agent/1"]}}`
	ver := `{"issuer":"https://as.example.com"}`
	if err := build(ver, reg); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	cases := []struct{ name, ver, reg, want string }{
		{"verifier trailing data", ver + ` x`, reg, "verifier_invalid"},
		{"verifier duplicate", `{"issuer":"https://as.example.com","require_resource":true,"require_resource":false}`, reg, "verifier_invalid"},
		{"registration trailing data", ver, reg + `{}`, "policy_invalid"},
		{"nested duplicate", ver, `{"id":"a","issuer":"https://wip.example.com","jwks":` + jwk + `,"policy":{"subjects":["agent/1"],"subjects":[]}}`, "policy_invalid"},
	}
	for _, c := range cases {
		if got := code(build(c.ver, c.reg)); got != c.want {
			t.Errorf("%s: %q, want %s", c.name, got, c.want)
		}
	}
}

func TestLargeLifetimes(t *testing.T) {
	reg := `{"id":"a","issuer":"https://wip.example.com","jwks":` + jwk + `,"policy":{"subjects":["agent/1"]},"max_lifetime":7200}`
	if err := build(`{"issuer":"https://as.example.com","max_lifetime":36028797018963968,"key_cache_ttl":36028797018963968}`, reg); err != nil {
		t.Fatalf("large lifetimes refused: %v", err)
	}
}

func TestRegistrationCopiesArePrivate(t *testing.T) {
	v, err := config.New(json.RawMessage(`{"issuer":"https://as.example.com"}`),
		[]json.RawMessage{json.RawMessage(`{"id":"a","issuer":"https://wip.example.com","jwks":` + jwk + `,"policy":{"subjects":["agent/1"],"claims":{"team":["x"]}}}`)},
		config.Options{Replay: replay.NewMemory(0)})
	if err != nil {
		t.Fatal(err)
	}
	r, _ := v.Registration("a")
	r.Policy.Subjects[0] = "agent/evil"
	r.Policy.Claims["team"][0] = "y"
	r.Policy.SubjectPrefix = "agent/"
	r2, _ := v.Registration("a")
	if r2.Policy.Subjects[0] != "agent/1" || r2.Policy.Claims["team"][0] != "x" || r2.Policy.SubjectPrefix != "" {
		t.Fatalf("caller changed the validator's policy: %+v", r2.Policy)
	}
}
