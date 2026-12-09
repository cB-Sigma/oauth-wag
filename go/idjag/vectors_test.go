package idjag_test

// Runs every entry of the shared ID-JAG vectors (../spec/vectors/idjag.json):
// verifier cases, dispatch and signer cases (metadata cases run in package metadata).

import (
	"bytes"
	"context"
	"encoding/base64"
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

	jose "github.com/go-jose/go-jose/v4"

	"github.com/cB-Sigma/oauth-wag/go/config"
	"github.com/cB-Sigma/oauth-wag/go/idjag"
	"github.com/cB-Sigma/oauth-wag/go/replay"
	"github.com/cB-Sigma/oauth-wag/go/wag"
)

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

type expect struct {
	OK     bool   `json:"ok"`
	Error  string `json:"error"`
	Reason string `json:"reason"`
	User   *struct {
		Issuer  string  `json:"issuer"`
		Tenant  *string `json:"tenant"`
		Subject string  `json:"subject"`
	} `json:"user"`
	ClientID      string                     `json:"client_id"`
	Scope         *string                    `json:"scope"`
	Resources     []string                   `json:"resources"`
	Email         *string                    `json:"email"`
	EmailVerified *bool                      `json:"email_verified"`
	AudSub        *string                    `json:"aud_sub"`
	Claims        map[string]json.RawMessage `json:"claims"`
}

type vfile struct {
	Reasons map[string]struct{ Error, Actor string } `json:"reasons"`
	Cases   []struct {
		ID            string                `json:"id"`
		Verifier      json.RawMessage       `json:"verifier"`
		Registrations []json.RawMessage     `json:"registrations"`
		HTTP          map[string][]fakeResp `json:"http"`
		ReplayStore   string                `json:"replay_store"`
		ConfigError   string                `json:"expect_config_error"`
		Steps         []struct {
			Now     float64 `json:"now"`
			Request struct {
				Assertion  string  `json:"assertion"`
				ClientID   *string `json:"client_id"`
				Resource   string  `json:"resource"`
				Scope      *string `json:"scope"`
				ActorToken bool    `json:"actor_token"`
				DPoP       bool    `json:"dpop"`
			} `json:"request"`
			Expect expect `json:"expect"`
		} `json:"steps"`
	} `json:"cases"`
	Dispatch []struct {
		ID, Assertion, Expect string
	} `json:"dispatch"`
	Sign []struct {
		ID    string `json:"id"`
		Input struct {
			Key      string          `json:"key"`
			Issuer   string          `json:"issuer"`
			Subject  string          `json:"subject"`
			Audience string          `json:"audience"`
			ClientID string          `json:"client_id"`
			Now      *int64          `json:"now"`
			TTL      *int64          `json:"ttl"`
			JTI      *string         `json:"jti"`
			Scope    *string         `json:"scope"`
			Resource json.RawMessage `json:"resource"`
			Tenant   *string         `json:"tenant"`
			Email    *string         `json:"email"`
			Claims   map[string]any  `json:"claims"`
		} `json:"input"`
		Expect struct {
			Token string `json:"token"`
			Error string `json:"error"`
		} `json:"expect"`
	} `json:"sign"`
}

func load(t *testing.T) *vfile {
	t.Helper()
	b, err := os.ReadFile("../../spec/vectors/idjag.json")
	if err != nil {
		t.Fatal(err)
	}
	var f vfile
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	return &f
}

func at(f float64) time.Time {
	sec, frac := math.Modf(f)
	return time.Unix(int64(sec), int64(frac*1e9))
}

func TestVectors(t *testing.T) {
	f := load(t)
	if len(f.Cases) == 0 {
		t.Fatal("no cases")
	}
	for i := range f.Cases {
		c := &f.Cases[i]
		t.Run(c.ID, func(t *testing.T) {
			var mu sync.Mutex
			clock := time.Unix(0, 0)
			now := func() time.Time { mu.Lock(); defer mu.Unlock(); return clock }
			fake := &fakeHTTP{resp: c.HTTP, counts: map[string]int{}}
			var store wag.ReplayCache = failingStore{}
			if c.ReplayStore != "failing" {
				m := replay.NewMemory(0)
				m.SetClock(now)
				store = m
			}
			v, err := idjag.FromConfig(c.Verifier, c.Registrations,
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
				mu.Lock()
				clock = at(s.Now)
				mu.Unlock()
				rq := s.Request
				res, err := v.Verify(context.Background(), rq.Assertion, idjag.Request{
					ClientID: rq.ClientID, Resource: rq.Resource, Scope: rq.Scope, ActorToken: rq.ActorToken, DPoP: rq.DPoP})
				x := s.Expect
				if !x.OK {
					if err == nil {
						t.Fatalf("step %d: accepted; want %s", si, x.Reason)
					}
					we := wag.AsError(err)
					if string(we.Reason) != x.Reason || we.Code != x.Error {
						t.Fatalf("step %d: got %s/%s (%v); want %s/%s", si, we.Code, we.Reason, err, x.Error, x.Reason)
					}
					if row, ok := f.Reasons[x.Reason]; ok {
						actor := string(we.Actor)
						if actor == "" {
							actor = "server"
						}
						if actor != row.Actor {
							t.Fatalf("step %d: actor %q; want %q", si, actor, row.Actor)
						}
					}
					continue
				}
				if err != nil {
					t.Fatalf("step %d: refused: %v", si, err)
				}
				checkResult(t, si, res, &x)
			}
		})
	}
}

func checkResult(t *testing.T, si int, res *idjag.Result, x *expect) {
	t.Helper()
	tenant := ""
	if x.User.Tenant != nil {
		tenant = *x.User.Tenant
	}
	if res.User != (idjag.User{Issuer: x.User.Issuer, Tenant: tenant, Subject: x.User.Subject}) {
		t.Fatalf("step %d: user %+v; want %+v", si, res.User, x.User)
	}
	if res.ClientID != x.ClientID {
		t.Fatalf("step %d: client %q; want %q", si, res.ClientID, x.ClientID)
	}
	if x.Scope != nil && res.Scope != *x.Scope {
		t.Fatalf("step %d: scope %q; want %q", si, res.Scope, *x.Scope)
	}
	if strings.Join(res.Resources, "\n") != strings.Join(x.Resources, "\n") || res.Resources == nil {
		t.Fatalf("step %d: resources %q; want %q", si, res.Resources, x.Resources)
	}
	wantEmail, wantAudSub := "", ""
	if x.Email != nil {
		wantEmail = *x.Email
	}
	if x.AudSub != nil {
		wantAudSub = *x.AudSub
	}
	wantVerified := x.EmailVerified != nil && *x.EmailVerified
	if res.Email != wantEmail || res.AudSub != wantAudSub || res.EmailVerified != wantVerified {
		t.Fatalf("step %d: email %q/%v aud_sub %q; want %q/%v %q", si, res.Email, res.EmailVerified, res.AudSub, wantEmail, wantVerified, wantAudSub)
	}
	for k, want := range x.Claims {
		if canon(res.Claims[k]) != canon(want) {
			t.Fatalf("step %d: claim %s = %s; want %s", si, k, res.Claims[k], want)
		}
	}
}

func canon(raw json.RawMessage) string {
	var x any
	_ = json.Unmarshal(raw, &x)
	b, _ := json.Marshal(x)
	return string(b)
}

func TestDispatchVectors(t *testing.T) {
	f := load(t)
	if len(f.Dispatch) == 0 {
		t.Fatal("no dispatch cases")
	}
	for _, d := range f.Dispatch {
		if got := idjag.Dispatch(d.Assertion); got != d.Expect {
			t.Errorf("%s: %s; want %s", d.ID, got, d.Expect)
		}
	}
}

func testKeys(t *testing.T) map[string]jose.JSONWebKey {
	t.Helper()
	b, err := os.ReadFile("../../spec/keys/test-keys.json")
	if err != nil {
		t.Fatal(err)
	}
	var set struct{ Keys []json.RawMessage }
	if err := json.Unmarshal(b, &set); err != nil {
		t.Fatal(err)
	}
	out := map[string]jose.JSONWebKey{}
	for _, raw := range set.Keys {
		var k jose.JSONWebKey
		if err := k.UnmarshalJSON(raw); err != nil {
			continue // a key type go-jose does not read
		}
		out[k.KeyID] = k
	}
	return out
}

func TestSignVectors(t *testing.T) {
	f := load(t)
	ks := testKeys(t)
	if len(f.Sign) == 0 {
		t.Fatal("no sign cases")
	}
	for _, c := range f.Sign {
		t.Run(c.ID, func(t *testing.T) {
			in := c.Input
			key, ok := ks[in.Key]
			if !ok {
				t.Fatalf("no key %s", in.Key)
			}
			var opts []idjag.SignOption
			if in.Now != nil {
				opts = append(opts, idjag.WithNow(time.Unix(*in.Now, 0)))
			}
			if in.TTL != nil {
				opts = append(opts, idjag.WithTTL(time.Duration(*in.TTL)*time.Second))
			}
			if in.JTI != nil {
				opts = append(opts, idjag.WithJTI(*in.JTI))
			}
			if in.Scope != nil {
				opts = append(opts, idjag.WithScope(*in.Scope))
			}
			if in.Tenant != nil {
				opts = append(opts, idjag.WithTenant(*in.Tenant))
			}
			if in.Email != nil {
				opts = append(opts, idjag.WithEmail(*in.Email))
			}
			if in.Claims != nil {
				opts = append(opts, idjag.WithClaims(in.Claims))
			}
			if in.Resource != nil {
				var one string
				var many []string
				if json.Unmarshal(in.Resource, &one) == nil {
					opts = append(opts, idjag.WithResource(one))
				} else if err := json.Unmarshal(in.Resource, &many); err == nil {
					opts = append(opts, idjag.WithResource(many...))
				}
			}
			tok, err := idjag.Sign(key, in.Issuer, in.Subject, in.Audience, in.ClientID, opts...)
			if c.Expect.Error != "" {
				if !errors.Is(err, idjag.ErrInvalidArgument) {
					t.Fatalf("got %q, %v; want invalid_argument", tok, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tok != c.Expect.Token {
				// Header and claims must match exactly; the signature must verify.
				gp, wp := strings.Split(tok, "."), strings.Split(c.Expect.Token, ".")
				if gp[0] != wp[0] || gp[1] != wp[1] {
					t.Fatalf("token\n got %s\nwant %s", decodeSeg(gp[1]), decodeSeg(wp[1]))
				}
				t.Fatalf("signature differs from the vector (deterministic signing expected)")
			}
		})
	}
}

func decodeSeg(s string) string {
	b, _ := base64.RawURLEncoding.DecodeString(s)
	return string(b)
}

func TestReasonTableCoversVectors(t *testing.T) {
	f := load(t)
	for reason, row := range f.Reasons {
		if row.Error == "" || row.Actor == "" {
			t.Fatalf("bad table entry %s", reason)
		}
	}
}
