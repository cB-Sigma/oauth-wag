package config_test

// Runs every case of the shared oauth-wag test vectors (../spec/vectors/verify.json).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cB-Sigma/oauth-wag/go/config"
	"github.com/cB-Sigma/oauth-wag/go/replay"
	"github.com/cB-Sigma/oauth-wag/go/wag"
)

type vfile struct {
	Reasons    map[string]struct{ Error, Actor string } `json:"reasons"`
	ReplayKeys []struct {
		Issuer      string  `json:"issuer"`
		TenantClaim *string `json:"tenant_claim"`
		TenantValue *string `json:"tenant_value"`
		JTI         string  `json:"jti"`
		Key         string  `json:"key"`
	} `json:"replay_keys"`
	Cases []struct {
		ID            string                `json:"id"`
		Verifier      json.RawMessage       `json:"verifier"`
		Registrations []json.RawMessage     `json:"registrations"`
		HTTP          map[string][]fakeResp `json:"http"`
		ExpectFetches map[string]int        `json:"expect_fetches"`
		ReplayStore   string                `json:"replay_store"`
		ConfigError   string                `json:"expect_config_error"`
		Steps         []struct {
			Now     float64 `json:"now"`
			Request struct {
				Assertion string  `json:"assertion"`
				Resource  string  `json:"resource"`
				Scope     *string `json:"scope"`
			} `json:"request"`
			Expect struct {
				OK     bool   `json:"ok"`
				Error  string `json:"error"`
				Reason string `json:"reason"`
				Agent  *struct {
					Issuer  string  `json:"issuer"`
					Tenant  *string `json:"tenant"`
					Subject string  `json:"subject"`
				} `json:"agent"`
				Scope  *string                    `json:"scope"`
				Claims map[string]json.RawMessage `json:"claims"`
			} `json:"expect"`
		} `json:"steps"`
	} `json:"cases"`
}

type fakeResp struct {
	Status int             `json:"status"`
	JSON   json.RawMessage `json:"json"`
	Body   *string         `json:"body"`
}

type fakeHTTP struct {
	mu     sync.Mutex
	resp   map[string][]fakeResp
	counts map[string]int
}

func (f *fakeHTTP) RoundTrip(r *http.Request) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u := r.URL.String()
	f.counts[u]++
	list, ok := f.resp[u]
	if !ok || len(list) == 0 {
		return nil, errors.New("network error (unlisted URL)")
	}
	fr := list[min(f.counts[u], len(list))-1]
	var body []byte
	switch {
	case fr.Body != nil:
		body = []byte(*fr.Body)
	case fr.JSON != nil:
		body = fr.JSON
	}
	return &http.Response{StatusCode: fr.Status, Body: io.NopCloser(bytes.NewReader(body)), Header: http.Header{}, Request: r}, nil
}

type failingStore struct{}

func (failingStore) Claim(context.Context, string, time.Time) (bool, error) {
	return false, errors.New("store down")
}

func load(t *testing.T) *vfile {
	t.Helper()
	b, err := os.ReadFile("../../spec/vectors/verify.json")
	if err != nil {
		t.Fatal(err)
	}
	var f vfile
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	return &f
}

func TestReplayKeys(t *testing.T) {
	for _, rk := range load(t).ReplayKeys {
		claim, value := "", ""
		if rk.TenantClaim != nil {
			claim = *rk.TenantClaim
		}
		if rk.TenantValue != nil {
			value = *rk.TenantValue
		}
		if got := wag.ReplayKey(rk.Issuer, claim, value, rk.JTI); got != rk.Key {
			t.Errorf("replay key %s: got %s want %s", rk.JTI, got, rk.Key)
		}
	}
}

func TestVectors(t *testing.T) {
	f := load(t)
	for i := range f.Cases {
		c := &f.Cases[i]
		t.Run(c.ID, func(t *testing.T) {
			clock := time.Unix(0, 0)
			now := func() time.Time { return clock }
			fake := &fakeHTTP{resp: c.HTTP, counts: map[string]int{}}
			var store wag.ReplayCache = failingStore{}
			if c.ReplayStore != "failing" {
				m := replay.NewMemory(0)
				m.SetClock(now)
				store = m
			}
			v, err := config.New(c.Verifier, c.Registrations,
				config.Options{HTTPClient: &http.Client{Transport: fake}, Replay: store, Now: now})
			if c.ConfigError != "" {
				var ce *config.Error
				if !errors.As(err, &ce) || ce.Code != c.ConfigError {
					t.Fatalf("config error %v; want %s", err, c.ConfigError)
				}
				return
			}
			if err != nil {
				t.Fatalf("build: %v", err)
			}
			for si, s := range c.Steps {
				sec, frac := math.Modf(s.Now)
				clock = time.Unix(int64(sec), int64(frac*1e9))
				g, scopes, err := v.Verify(context.Background(), s.Request.Assertion, s.Request.Resource, s.Request.Scope)
				if !s.Expect.OK {
					if err == nil {
						t.Fatalf("step %d: accepted; want %s", si, s.Expect.Reason)
					}
					we := wag.AsError(err)
					if string(we.Reason) != s.Expect.Reason || we.Code != s.Expect.Error {
						t.Fatalf("step %d: got %s/%s (%v); want %s/%s", si, we.Code, we.Reason, err, s.Expect.Error, s.Expect.Reason)
					}
					continue
				}
				if err != nil {
					t.Fatalf("step %d: refused: %v", si, err)
				}
				a := s.Expect.Agent
				tenant := ""
				if a.Tenant != nil {
					tenant = *a.Tenant
				}
				if g.Agent != (wag.AgentKey{Issuer: a.Issuer, Tenant: tenant, Subject: a.Subject}) {
					t.Fatalf("step %d: agent %+v; want %+v", si, g.Agent, a)
				}
				if got := strings.Join(scopes, " "); s.Expect.Scope != nil && got != *s.Expect.Scope {
					t.Fatalf("step %d: scope %q; want %q", si, got, *s.Expect.Scope)
				}
				for k, want := range s.Expect.Claims {
					var x, y any
					_ = json.Unmarshal(g.Claims[k], &x)
					_ = json.Unmarshal(want, &y)
					xb, _ := json.Marshal(x)
					yb, _ := json.Marshal(y)
					if !bytes.Equal(xb, yb) {
						t.Fatalf("step %d: claim %s = %s; want %s", si, k, xb, yb)
					}
				}
			}
			for u, n := range c.ExpectFetches {
				if got := fake.counts[u]; got != n {
					t.Fatalf("fetches of %s: %d; want %d", u, got, n)
				}
			}
		})
	}
}

func TestReasonTable(t *testing.T) {
	for reason, e := range load(t).Reasons {
		we := &wag.Error{Reason: wag.Reason(reason)}
		_ = we
		if e.Error == "" || e.Actor == "" {
			t.Fatalf("bad table entry %s", reason)
		}
	}
}
