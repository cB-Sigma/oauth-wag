package keys

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"golang.org/x/sync/singleflight"
)

// Defaults for RemoteOptions.
const (
	DefaultRefreshInterval    = 5 * time.Minute
	DefaultMinRefetchInterval = 30 * time.Second
	DefaultMaxStale           = 100 * 365 * 24 * time.Hour // keep serving the last good keys (contract); set a bound if you prefer
	DefaultFetchTimeout       = 5 * time.Second
	maxDocumentBytes          = 1 << 20
)

// RemoteOptions configures a Remote source. Exactly one of JWKSURI or
// Discovery must be set.
type RemoteOptions struct {
	// Issuer is the registered issuer identifier. With Discovery it is used to
	// locate the metadata document and must equal the document's "issuer".
	Issuer string
	// JWKSURI is a JWK Set URL configured by the administrator.
	JWKSURI string
	// Discovery fetches the jwks_uri from the issuer's metadata: first
	// <issuer>/.well-known/openid-configuration, then the RFC 8414
	// path-inserted /.well-known/oauth-authorization-server document.
	Discovery bool
	// DiscoveryKind restricts discovery to "openid" or "oauth" (RFC 8414)
	// metadata. Empty tries both, OpenID first.
	DiscoveryKind string

	// RefreshInterval is how long a fetched key set is used before a
	// refresh is attempted. Default 15m.
	RefreshInterval time.Duration
	// MinRefetchInterval rate-limits fetches (including refetches on an
	// unknown kid). Default 30s.
	MinRefetchInterval time.Duration
	// MaxStale is how long keys from the last successful fetch stay usable
	// while refreshes fail. Default: no limit. After that every lookup fails.
	MaxStale time.Duration
	// HTTPClient is used for fetches. Default: a client with a 5s timeout
	// that refuses redirects to non-https URLs.
	HTTPClient *http.Client
	// AllowHTTP permits http:// URLs. For local development and tests only.
	AllowHTTP bool
	// AllowLoopbackHTTP permits http:// URLs only on the loopback hosts
	// localhost, 127.0.0.1 and [::1] (the issuer, jwks_uri and any
	// discovered jwks_uri); every other http URL is still refused. For local
	// development only (the ID-JAG verifier's allow_loopback).
	AllowLoopbackHTTP bool
	// Now overrides the clock (tests).
	Now func() time.Time
}

// Remote fetches and caches keys over HTTPS.
type Remote struct {
	opt      RemoteOptions
	cache    cache
	sf       singleflight.Group
	inflight atomic.Bool
}

// NewRemote validates options and returns a Remote source. It does not fetch;
// the first lookup does.
func NewRemote(opt RemoteOptions) (*Remote, error) {
	if (opt.JWKSURI == "") == !opt.Discovery {
		return nil, errors.New("keys: exactly one of jwks_uri or discovery must be set")
	}
	if opt.Discovery {
		if err := opt.checkURL(opt.Issuer); err != nil {
			return nil, fmt.Errorf("keys: issuer: %w", err)
		}
	} else if err := opt.checkURL(opt.JWKSURI); err != nil {
		return nil, fmt.Errorf("keys: jwks_uri: %w", err)
	}
	if opt.RefreshInterval <= 0 {
		opt.RefreshInterval = DefaultRefreshInterval
	}
	if opt.MinRefetchInterval <= 0 {
		opt.MinRefetchInterval = DefaultMinRefetchInterval
	}
	if opt.MaxStale <= 0 {
		opt.MaxStale = DefaultMaxStale
	}
	if opt.MaxStale < opt.RefreshInterval {
		opt.MaxStale = opt.RefreshInterval
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.HTTPClient == nil {
		opt.HTTPClient = newHTTPClient(opt.AllowHTTP)
	} else {
		// Keep the caller's transport but always enforce our redirect rules.
		c := *opt.HTTPClient
		inner := c.CheckRedirect
		allow := opt.AllowHTTP
		_, _ = inner, allow
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		if c.Timeout == 0 {
			c.Timeout = DefaultFetchTimeout
		}
		opt.HTTPClient = &c
	}
	return &Remote{opt: opt}, nil
}

func newHTTPClient(_ bool) *http.Client {
	return &http.Client{
		Timeout: DefaultFetchTimeout,
		// Redirects are not followed (shared contract, section 8): a 3xx is
		// a failed fetch.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (opt *RemoteOptions) checkURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && opt.AllowHTTP:
	case u.Scheme == "http" && opt.AllowLoopbackHTTP && isLoopbackHost(u.Host):
	default:
		return fmt.Errorf("%q: scheme must be https", raw)
	}
	if u.Host == "" || u.User != nil || u.Fragment != "" {
		return fmt.Errorf("%q: must be an absolute URL without userinfo or fragment", raw)
	}
	return nil
}

// isLoopbackHost reports whether host (with an optional port) is exactly
// localhost, 127.0.0.1 or [::1], the loopback hosts of the oauth-wag URL grammar.
func isLoopbackHost(host string) bool {
	if i := strings.LastIndexByte(host, ':'); i >= 0 && !strings.HasSuffix(host, "]") {
		host = host[:i]
	}
	return host == "localhost" || host == "127.0.0.1" || host == "[::1]"
}

// Keys implements Source.
func (r *Remote) Keys(ctx context.Context, kid string) ([]jose.JSONWebKey, error) {
	now := r.opt.Now()
	keys, fetchedAt, triedAt := r.cache.snapshot()

	stale := keys == nil || now.Sub(fetchedAt) >= r.opt.RefreshInterval
	unknown := kid != "" && !hasKid(keys, kid)
	allowed := triedAt.IsZero() || now.Sub(triedAt) >= r.opt.MinRefetchInterval
	// Join a fetch already in flight even when the rate limit would not
	// start a new one, so concurrent callers at a cold start or during a
	// rotation see its result.
	if (stale || unknown) && (allowed || r.inflight.Load()) {
		ch := r.sf.DoChan("fetch", func() (any, error) {
			// Re-check under the flight: another flight may have just
			// fetched, in which case the rate limit applies again.
			r.cache.mu.Lock()
			recent := !r.cache.triedAt.IsZero() && r.opt.Now().Sub(r.cache.triedAt) < r.opt.MinRefetchInterval
			r.cache.mu.Unlock()
			if recent {
				return nil, nil
			}
			r.inflight.Store(true)
			defer r.inflight.Store(false)
			return nil, r.refresh(ctx)
		})
		var err error
		select {
		case res := <-ch:
			err = res.Err
		case <-ctx.Done():
			err = ctx.Err()
		}
		// No keys at all, or a refetch for an unknown kid that failed: the
		// keys are unavailable (a retry may help), not "kid not found".
		if err != nil && (keys == nil || unknown) {
			return nil, err
		}
		keys, fetchedAt, _ = r.cache.snapshot()
	}
	if keys == nil {
		return nil, ErrNoKeys
	}
	if now.Sub(fetchedAt) > r.opt.MaxStale {
		return nil, fmt.Errorf("keys: key set is stale (last successful fetch %s ago)", now.Sub(fetchedAt).Round(time.Second))
	}
	return slices.Clone(keys), nil
}

// Refresh forces a fetch, ignoring the rate limit. Useful at startup.
func (r *Remote) Refresh(ctx context.Context) error {
	// Same flight key as Keys, so fetches never overlap or overwrite each
	// other out of order; Refresh itself skips the rate limit.
	_, err, _ := r.sf.Do("fetch", func() (any, error) {
		r.inflight.Store(true)
		defer r.inflight.Store(false)
		return nil, r.refresh(ctx)
	})
	return err
}

// Issuer returns the issuer identifier used for discovery, or "" for a
// configured jwks_uri. The validator checks it equals the registration's.
func (r *Remote) Issuer() string {
	if r.opt.Discovery {
		return r.opt.Issuer
	}
	return ""
}

func (r *Remote) refresh(ctx context.Context) error {
	// Detach from the caller's cancellation so one impatient request does
	// not fail the fetch for every request waiting on it.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), DefaultFetchTimeout)
	defer cancel()

	r.cache.mu.Lock()
	r.cache.triedAt = r.opt.Now()
	r.cache.mu.Unlock()

	jwksURI := r.opt.JWKSURI
	if r.opt.Discovery {
		u, err := r.discover(ctx)
		if err != nil {
			return err
		}
		jwksURI = u
	}
	body, err := r.get(ctx, jwksURI)
	if err != nil {
		return fmt.Errorf("keys: fetch JWK Set: %w", err)
	}
	ks, err := ParseJWKS(body)
	if err != nil {
		return err
	}
	r.cache.mu.Lock()
	r.cache.keys = ks
	r.cache.fetchedAt = r.opt.Now()
	r.cache.mu.Unlock()
	return nil
}

// discover returns the jwks_uri from the issuer's metadata, checking that the
// document's issuer is identical to the registered issuer.
func (r *Remote) discover(ctx context.Context) (string, error) {
	var lastErr error
	urls := metadataURLs(r.opt.Issuer)
	switch r.opt.DiscoveryKind {
	case "openid":
		urls = urls[:1]
	case "oauth":
		urls = urls[1:]
	}
	for _, u := range urls {
		body, err := r.get(ctx, u)
		if err != nil {
			lastErr = err
			continue
		}
		// Any problem with one document falls through to the next location;
		// every document is checked the same way. Member names are matched
		// exactly (encoding/json struct decoding would ignore case).
		var doc map[string]json.RawMessage
		if err := json.Unmarshal(body, &doc); err != nil {
			lastErr = fmt.Errorf("keys: parse metadata %s: %w", u, err)
			continue
		}
		var md struct{ Issuer, JWKSURI string }
		if v, ok := doc["issuer"]; ok {
			_ = json.Unmarshal(v, &md.Issuer)
		}
		if v, ok := doc["jwks_uri"]; ok {
			_ = json.Unmarshal(v, &md.JWKSURI)
		}
		if md.Issuer != r.opt.Issuer {
			lastErr = fmt.Errorf("keys: metadata at %s names issuer %q, registration is %q", u, md.Issuer, r.opt.Issuer)
			continue
		}
		if md.JWKSURI == "" {
			lastErr = fmt.Errorf("keys: metadata at %s has no jwks_uri", u)
			continue
		}
		if err := r.opt.checkURL(md.JWKSURI); err != nil {
			lastErr = fmt.Errorf("keys: metadata jwks_uri: %w", err)
			continue
		}
		return md.JWKSURI, nil
	}
	return "", lastErr
}

// metadataURLs returns the OpenID Connect discovery URL (path appended) and
// the RFC 8414 URL (well-known path inserted before the issuer path).
func metadataURLs(issuer string) []string {
	trimmed := strings.TrimSuffix(issuer, "/")
	out := []string{trimmed + "/.well-known/openid-configuration"}
	if u, err := url.Parse(issuer); err == nil {
		p := strings.TrimSuffix(u.EscapedPath(), "/")
		out = append(out, u.Scheme+"://"+u.Host+"/.well-known/oauth-authorization-server"+p)
	}
	return out
}

func (r *Remote) get(ctx context.Context, u string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := r.opt.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: status %d", u, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDocumentBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxDocumentBytes {
		return nil, fmt.Errorf("GET %s: document larger than %d bytes", u, maxDocumentBytes)
	}
	return body, nil
}

// DefaultHTTPClient is the client used when none is given: https only, no
// redirects, a 5 s overall timeout.
func DefaultHTTPClient() *http.Client { return newHTTPClient(false) }
