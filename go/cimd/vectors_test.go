package cimd_test

// Runs every entry of the shared CIMD vectors (../spec/vectors/cimd.json).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cB-Sigma/oauth-wag/go/cimd"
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

type bad struct {
	OK     bool   `json:"ok"`
	Reason string `json:"reason"`
	Error  string `json:"error"`
}

type vfile struct {
	Reasons         map[string]struct{ Error, Actor string } `json:"reasons"`
	DefaultSettings json.RawMessage                          `json:"default_settings"`
	ClientID        []struct {
		URL         string          `json:"url"`
		Description string          `json:"description"`
		Expect      string          `json:"expect"`
		Settings    json.RawMessage `json:"settings"`
	} `json:"client_id"`
	SpecialUse []struct {
		IP      string `json:"ip"`
		Special bool   `json:"special"`
	} `json:"special_use"`
	Documents []struct {
		ID       string          `json:"id"`
		ClientID string          `json:"client_id"`
		Body     string          `json:"body"`
		Settings json.RawMessage `json:"settings"`
		Expect   struct {
			bad
			ClientID      string   `json:"client_id"`
			AuthMethod    string   `json:"auth_method"`
			GrantTypes    []string `json:"grant_types"`
			ResponseTypes []string `json:"response_types"`
			RedirectURIs  []string `json:"redirect_uris"`
			JWKSURI       *string  `json:"jwks_uri"`
		} `json:"expect"`
	} `json:"documents"`
	RedirectURIs []struct {
		RedirectURIs []string `json:"redirect_uris"`
		URI          string   `json:"uri"`
		Match        bool     `json:"match"`
		Description  string   `json:"description"`
	} `json:"redirect_uris"`
	Cache []struct {
		Headers     map[string]string `json:"headers"`
		TTL         int64             `json:"ttl"`
		Description string            `json:"description"`
	} `json:"cache"`
	ClientAssertion []struct {
		ID       string          `json:"id"`
		Settings json.RawMessage `json:"settings"`
		Metadata struct {
			ClientID   string          `json:"client_id"`
			AuthMethod string          `json:"auth_method"`
			JWKS       json.RawMessage `json:"jwks"`
			JWKSURI    string          `json:"jwks_uri"`
		} `json:"metadata"`
		HTTP        map[string][]fakeResp `json:"http"`
		ReplayStore string                `json:"replay_store"`
		Steps       []struct {
			Now    float64        `json:"now"`
			Form   map[string]any `json:"form"`
			Expect struct {
				bad
				ClientID      string `json:"client_id"`
				Authenticated *bool  `json:"authenticated"`
			} `json:"expect"`
		} `json:"steps"`
	} `json:"client_assertion"`
	ReplayKeys []struct {
		ClientID string `json:"client_id"`
		JTI      string `json:"jti"`
		Key      string `json:"key"`
	} `json:"client_assertion_replay_keys"`
}

func load(t *testing.T) *vfile {
	t.Helper()
	b, err := os.ReadFile("../../spec/vectors/cimd.json")
	if err != nil {
		t.Fatal(err)
	}
	var f vfile
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	return &f
}

func settings(t *testing.T, f *vfile, raw json.RawMessage) *cimd.Settings {
	t.Helper()
	if raw == nil {
		raw = f.DefaultSettings
	}
	s, err := cimd.ParseSettings(raw)
	if err != nil {
		t.Fatalf("settings: %v", err)
	}
	return s
}

func checkRefusal(t *testing.T, f *vfile, err error, reason, code string) {
	t.Helper()
	if err == nil {
		t.Fatalf("accepted; want %s", reason)
	}
	we := wag.AsError(err)
	if string(we.Reason) != reason || (code != "" && we.Code != code) {
		t.Fatalf("got %s/%s (%v); want %s/%s", we.Code, we.Reason, err, code, reason)
	}
	row, ok := f.Reasons[reason]
	if !ok {
		t.Fatalf("reason %s not in the table", reason)
	}
	actor := string(we.Actor)
	if actor == "" {
		actor = "server"
	}
	if we.Code != row.Error || actor != row.Actor {
		t.Fatalf("%s: %s/%s; table says %s/%s", reason, we.Code, actor, row.Error, row.Actor)
	}
}

func TestClientIDVectors(t *testing.T) {
	f := load(t)
	if len(f.ClientID) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range f.ClientID {
		t.Run(c.URL, func(t *testing.T) {
			err := cimd.CheckClientID(c.URL, settings(t, f, c.Settings))
			if c.Expect == "ok" {
				if err != nil {
					t.Fatalf("%s: %v", c.Description, err)
				}
				return
			}
			checkRefusal(t, f, err, c.Expect, "")
		})
	}
}

func TestSpecialUseVectors(t *testing.T) {
	f := load(t)
	if len(f.SpecialUse) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range f.SpecialUse {
		ip, err := netip.ParseAddr(c.IP)
		if err != nil {
			t.Fatalf("%s: %v", c.IP, err)
		}
		if got := cimd.IsSpecialUse(ip); got != c.Special {
			t.Errorf("%s: special %v; want %v", c.IP, got, c.Special)
		}
	}
}

func TestDocumentVectors(t *testing.T) {
	f := load(t)
	if len(f.Documents) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range f.Documents {
		t.Run(c.ID, func(t *testing.T) {
			md, err := cimd.ValidateDocument(c.ClientID, []byte(c.Body), settings(t, f, c.Settings))
			x := c.Expect
			if !x.OK {
				checkRefusal(t, f, err, x.Reason, x.Error)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if md.ClientID != x.ClientID || md.AuthMethod != x.AuthMethod ||
				strings.Join(md.GrantTypes, " ") != strings.Join(x.GrantTypes, " ") ||
				strings.Join(md.ResponseTypes, " ") != strings.Join(x.ResponseTypes, " ") {
				t.Fatalf("got %+v; want %+v", md, x)
			}
			if x.RedirectURIs != nil && strings.Join(md.RedirectURIs, " ") != strings.Join(x.RedirectURIs, " ") {
				t.Fatalf("redirect_uris %q; want %q", md.RedirectURIs, x.RedirectURIs)
			}
			if x.JWKSURI != nil && md.JWKSURI != *x.JWKSURI {
				t.Fatalf("jwks_uri %q; want %q", md.JWKSURI, *x.JWKSURI)
			}
		})
	}
}

func TestRedirectURIVectors(t *testing.T) {
	f := load(t)
	if len(f.RedirectURIs) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range f.RedirectURIs {
		if got := cimd.MatchesRedirectURI(c.RedirectURIs, c.URI); got != c.Match {
			t.Errorf("%s (%s): %v; want %v", c.URI, c.Description, got, c.Match)
		}
	}
}

func TestCacheVectors(t *testing.T) {
	f := load(t)
	s := settings(t, f, nil)
	if len(f.Cache) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range f.Cache {
		h := http.Header{}
		for k, v := range c.Headers {
			h.Add(k, v)
		}
		if got := cimd.CacheTTL(h, s); got != time.Duration(c.TTL)*time.Second {
			t.Errorf("%s: %s; want %ds", c.Description, got, c.TTL)
		}
	}
}

func TestClientAssertionReplayKeys(t *testing.T) {
	f := load(t)
	if len(f.ReplayKeys) == 0 {
		t.Fatal("no cases")
	}
	for _, k := range f.ReplayKeys {
		if got := cimd.ClientAssertionReplayKey(k.ClientID, k.JTI); got != k.Key {
			t.Errorf("%s %s: %s; want %s", k.ClientID, k.JTI, got, k.Key)
		}
	}
}

func TestClientAssertionVectors(t *testing.T) {
	f := load(t)
	if len(f.ClientAssertion) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range f.ClientAssertion {
		t.Run(c.ID, func(t *testing.T) {
			var mu sync.Mutex
			clock := time.Unix(0, 0)
			now := func() time.Time { mu.Lock(); defer mu.Unlock(); return clock }
			var store wag.ReplayCache = failingStore{}
			if c.ReplayStore != "failing" {
				m := replay.NewMemory(0)
				m.SetClock(now)
				store = m
			}
			fake := &fakeHTTP{resp: c.HTTP, counts: map[string]int{}}
			auth, err := cimd.NewAuthenticator(settings(t, f, c.Settings), store,
				cimd.AuthOptions{HTTPClient: &http.Client{Transport: fake}, Now: now})
			if err != nil {
				t.Fatal(err)
			}
			md := &cimd.Metadata{ClientID: c.Metadata.ClientID, AuthMethod: c.Metadata.AuthMethod,
				JWKS: c.Metadata.JWKS, JWKSURI: c.Metadata.JWKSURI}
			for si, s := range c.Steps {
				mu.Lock()
				clock = time.Unix(0, int64(s.Now*1e9))
				mu.Unlock()
				form := url.Values{}
				authorization := false
				for k, v := range s.Form {
					switch v := v.(type) {
					case string:
						form.Set(k, v)
					case bool:
						if k == "authorization" {
							authorization = v
						}
					}
				}
				got, err := auth.Authenticate(context.Background(), form, authorization, md)
				x := s.Expect
				if !x.OK {
					checkRefusal(t, f, err, x.Reason, x.Error)
					continue
				}
				if err != nil {
					t.Fatalf("step %d: %v", si, err)
				}
				if got.ClientID != x.ClientID {
					t.Fatalf("step %d: client %q; want %q", si, got.ClientID, x.ClientID)
				}
				if x.Authenticated == nil {
					t.Fatalf("step %d: vector has no authenticated", si)
				}
				if got.Authenticated != *x.Authenticated {
					t.Fatalf("step %d: authenticated %v; want %v", si, got.Authenticated, *x.Authenticated)
				}
			}
		})
	}
}
