package cimd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"golang.org/x/sync/singleflight"

	"github.com/cB-Sigma/oauth-wag/go/wag/keys"
)

// errKeysTerminal marks a jwks_uri failure that revokes the cached keys.
var errKeysTerminal = errors.New("cimd: jwks_uri key set is unusable")

// remoteKeys is the key source of one client's jwks_uri
// (docs/design-cimd.md section 8 step 5). Key sets are cached for
// CacheTTL(response headers) and refetched, at most once per refetch
// interval, when stale or for an unknown kid. A terminal failure (a status
// other than 200 and 5xx, an invalid or oversized set, a set without a
// usable key) drops the cached keys at once: Keys then returns no keys, so
// the assertion fails with client_assertion_invalid. A transient failure
// keeps serving the old keys until MaxCacheTTL after the last successful
// fetch; after that, or with no keys at all, Keys returns an error
// (keys_unavailable).
type remoteKeys struct {
	uri     string
	s       *Settings
	client  *http.Client
	now     func() time.Time
	refetch time.Duration
	sf      singleflight.Group

	mu         sync.Mutex
	keys       []jose.JSONWebKey // nil: none usable
	fetchedAt  time.Time         // last successful fetch
	freshUntil time.Time
	triedAt    time.Time // last attempt
	lastErr    error     // last failure; nil after a success
}

func (k *remoteKeys) Keys(ctx context.Context, kid string) ([]jose.JSONWebKey, error) {
	now := k.now()
	k.mu.Lock()
	stale := k.triedAt.IsZero() || !now.Before(k.freshUntil)
	unknown := kid != "" && k.keys != nil && !slices.ContainsFunc(k.keys, func(j jose.JSONWebKey) bool { return j.KeyID == kid })
	allowed := k.triedAt.IsZero() || now.Sub(k.triedAt) >= k.refetch
	k.mu.Unlock()

	var fetchErr error
	if (stale || unknown) && allowed {
		ch := k.sf.DoChan("fetch", func() (any, error) {
			k.mu.Lock()
			recent := !k.triedAt.IsZero() && k.now().Sub(k.triedAt) < k.refetch
			k.mu.Unlock()
			if recent { // another flight just fetched
				return nil, nil
			}
			return nil, k.fetch(ctx)
		})
		select {
		case res := <-ch:
			fetchErr = res.Err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	k.mu.Lock()
	defer k.mu.Unlock()
	switch {
	case errors.Is(k.lastErr, errKeysTerminal):
		return nil, nil // revoked: no key verifies
	case k.keys == nil && k.lastErr != nil:
		return nil, k.lastErr
	case k.keys == nil:
		return nil, keys.ErrNoKeys
	case now.Sub(k.fetchedAt) > k.s.MaxCacheTTL:
		return nil, fmt.Errorf("cimd: jwks_uri keys are stale (last successful fetch %s ago): %w",
			now.Sub(k.fetchedAt).Round(time.Second), k.lastErr)
	case fetchErr != nil && unknown:
		// The unknown kid may be in the set we could not fetch: retry later.
		return nil, fetchErr
	}
	return slices.Clone(k.keys), nil
}

// fetch performs one fetch, detached from the caller's cancellation and
// bounded by FetchTimeout, and settles the cache.
func (k *remoteKeys) fetch(ctx context.Context) (err error) {
	defer func() {
		if p := recover(); p != nil { // recorded as a terminal failure
			err = fmt.Errorf("%w: panic: %v", errKeysTerminal, p)
			k.mu.Lock()
			k.keys, k.lastErr, k.triedAt = nil, err, k.now()
			k.mu.Unlock()
		}
	}()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), k.s.FetchTimeout)
	defer cancel()
	k.mu.Lock()
	k.triedAt = k.now()
	k.mu.Unlock()

	ks, header, err := k.get(ctx)
	k.mu.Lock()
	defer k.mu.Unlock()
	now := k.now()
	k.triedAt = now // the rate limit runs from the end of the attempt
	switch {
	case err == nil:
		k.keys, k.fetchedAt, k.lastErr = ks, now, nil
		k.freshUntil = now.Add(CacheTTL(header, k.s))
		return nil
	case errors.Is(err, errKeysTerminal):
		// Revoked now, but refetched once the rate limit allows, so a brief
		// outage at the client's host does not revoke its keys for the
		// whole cache lifetime.
		k.keys, k.lastErr, k.freshUntil = nil, err, now
	default:
		k.lastErr = err
	}
	return err
}

func (k *remoteKeys) get(ctx context.Context) ([]jose.JSONWebKey, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.uri, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", errKeysTerminal, err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := k.client.Do(req)
	if err == nil {
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			err = &StatusError{StatusCode: resp.StatusCode}
		}
	}
	var body []byte
	if err == nil {
		body, err = io.ReadAll(io.LimitReader(resp.Body, k.s.MaxJWKSBytes+1))
		if err == nil && int64(len(body)) > k.s.MaxJWKSBytes {
			err = ErrTooLarge
		}
	}
	if err != nil {
		if IsTransient(err) {
			return nil, nil, fmt.Errorf("cimd: fetch jwks_uri: %w", err)
		}
		return nil, nil, fmt.Errorf("%w: %w", errKeysTerminal, err)
	}
	ks, err := parseClientJWKS(body)
	if err != nil { // invalid set, or no usable key
		return nil, nil, fmt.Errorf("%w: %w", errKeysTerminal, err)
	}
	return ks, resp.Header, nil
}

// parseClientJWKS parses a client key set (inline or fetched): at most
// MaxJWKSKeys entries and no two with the same kid, then the WAG key-set
// rules (keys.ParseJWKS; ErrNoKeys when none is usable).
func parseClientJWKS(b []byte) ([]jose.JSONWebKey, error) {
	// Exact member names, as keys.ParseJWKS reads them (struct decoding would
	// match "KEYS" or "Kid" case-insensitively and let the limits be bypassed).
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, fmt.Errorf("cimd: parse JWK Set: %w", err)
	}
	var set struct{ Keys []json.RawMessage }
	if v, ok := raw["keys"]; !ok || json.Unmarshal(v, &set.Keys) != nil {
		return nil, errors.New("cimd: the JWK Set has no keys array")
	}
	if len(set.Keys) > MaxJWKSKeys {
		return nil, fmt.Errorf("cimd: a client key set may hold at most %d keys", MaxJWKSKeys)
	}
	seen := map[string]bool{}
	for _, k := range set.Keys {
		var m map[string]json.RawMessage
		if json.Unmarshal(k, &m) != nil {
			continue
		}
		var kid string
		if v, ok := m["kid"]; !ok || json.Unmarshal(v, &kid) != nil {
			continue
		}
		if seen[kid] {
			return nil, fmt.Errorf("cimd: two keys in the set have kid %q", kid)
		}
		seen[kid] = true
	}
	return keys.ParseJWKS(b)
}
