package cimd

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/cB-Sigma/oauth-wag/go/wag"
)

// ResolverOptions configure a Resolver.
type ResolverOptions struct {
	// HTTPClient fetches documents. Default: NewSafeHTTPClient with the
	// settings' MaxDocumentBytes, FetchTimeout and AllowLoopback. A custom
	// client must provide the SSRF guard itself.
	HTTPClient *http.Client
	// Now overrides the clock (tests).
	Now func() time.Time
	// MaxEntries, if positive, overrides the settings' MaxEntries: the
	// bound on cached documents and, separately, on remembered failures.
	MaxEntries int
}

// Resolver fetches, validates and caches Client ID Metadata Documents
// (docs/design-cimd.md sections 3-7). It is safe for concurrent use.
//
//   - client_id is checked (CheckClientID) before any fetch;
//   - a valid document is cached for CacheTTL; errors and invalid documents
//     are never cached as documents, and a terminal failure drops the cached
//     document;
//   - a transient failure (network error, timeout, 5xx) while refreshing
//     keeps serving the cached document until MaxCacheTTL after it was
//     fetched; otherwise it is client_metadata_unavailable (HTTP 503);
//   - every other failure is client_metadata_invalid or a document
//     validation reason;
//   - concurrent resolutions of one client_id share one fetch, and after a
//     failed fetch that client_id is not fetched again for MinFetchInterval:
//     requests in between get the same refusal;
//   - at most MaxEntries documents and MaxEntries failures are kept, the
//     oldest evicted first in O(1).
type Resolver struct {
	s       *Settings
	client  *http.Client
	now     func() time.Time
	max     int
	flights singleflight.Group

	mu       sync.Mutex
	cache    *boundedMap[string, *entry]
	failures *boundedMap[string, *failure]
}

type entry struct {
	md         *Metadata
	fetchedAt  time.Time
	freshUntil time.Time
}

type failure struct {
	err       *wag.Error
	transient bool
	at        time.Time
}

// NewResolver validates a copy of the settings and returns a Resolver.
func NewResolver(s *Settings, opt ResolverOptions) (*Resolver, error) {
	vs, err := s.validated()
	if err != nil {
		return nil, err
	}
	r := &Resolver{s: vs, client: opt.HTTPClient, now: opt.Now, max: vs.MaxEntries}
	if opt.MaxEntries > 0 {
		r.max = opt.MaxEntries
	}
	r.cache = newBoundedMap[string, *entry](r.max)
	r.failures = newBoundedMap[string, *failure](r.max)
	if r.client == nil {
		r.client = NewSafeHTTPClient(FetchOptions{MaxBytes: vs.MaxDocumentBytes, Timeout: vs.FetchTimeout,
			AllowLoopback: vs.AllowLoopback})
	}
	if r.now == nil {
		r.now = time.Now
	}
	return r, nil
}

// Settings returns a copy of the resolver's validated settings.
func (r *Resolver) Settings() Settings { return *r.s }

// Invalidate forgets a cached document and any recorded failure.
func (r *Resolver) Invalidate(clientID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cache.remove(clientID)
	r.failures.remove(clientID)
}

// Resolve returns the validated metadata for clientID. Failures are *wag.Error.
func (r *Resolver) Resolve(ctx context.Context, clientID string) (*Metadata, error) {
	if err := CheckClientID(clientID, r.s); err != nil {
		return nil, err
	}
	if md, err, done := r.lookup(clientID, r.now()); done {
		return md, err
	}
	ch := r.flights.DoChan(clientID, func() (any, error) {
		now := r.now()
		if md, err, done := r.lookup(clientID, now); done { // another flight just settled
			return md, err
		}
		return r.fetch(ctx, clientID, now)
	})
	// A cancelled caller leaves; the shared fetch still settles (it is
	// detached and bounded by FetchTimeout), so nothing stays in flight.
	select {
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
		return res.Val.(*Metadata), nil
	case <-ctx.Done():
		return nil, refuse(ReasonClientMetadataUnavailable, "fetching the client metadata document was cancelled")
	}
}

// lookup answers from the cache or the failure record; done is false when a
// fetch is needed.
func (r *Resolver) lookup(clientID string, now time.Time) (*Metadata, error, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, _ := r.cache.get(clientID)
	if e != nil && now.Before(e.freshUntil) {
		return e.md, nil, true
	}
	f, _ := r.failures.get(clientID)
	if f != nil && now.Sub(f.at) >= r.s.MinFetchInterval {
		r.failures.remove(clientID) // expired: forget it now
		f = nil
	}
	if f != nil {
		if f.transient && e != nil && now.Before(e.fetchedAt.Add(r.s.MaxCacheTTL)) {
			return e.md, nil, true
		}
		c := *f.err
		return nil, &c, true
	}
	return nil, nil, false
}

// fetch runs one fetch and settles the cache. The fetch is detached from the
// caller's cancellation (other callers may share it) and bounded by
// FetchTimeout as a hard deadline.
// Failures are recorded when the fetch completes, so MinFetchInterval is
// measured from then; a panic while fetching or validating is recorded as a
// terminal failure too.
func (r *Resolver) fetch(ctx context.Context, clientID string, now time.Time) (md *Metadata, err error) {
	defer func() {
		if p := recover(); p != nil {
			e := refuse(ReasonClientMetadataInvalid, "the client metadata document could not be processed")
			e.Err = fmt.Errorf("cimd: panic: %v", p)
			md, err = nil, r.terminal(clientID, e, r.now())
		}
	}()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), r.s.FetchTimeout)
	defer cancel()
	body, header, err := r.get(ctx, clientID)
	now = r.now() // the fetch has completed
	if err != nil {
		if IsTransient(err) {
			r.mu.Lock()
			defer r.mu.Unlock()
			e := refuse(ReasonClientMetadataUnavailable, "the client metadata document could not be fetched; retry later")
			e.Err = err
			r.failures.put(clientID, &failure{err: e, transient: true, at: now})
			if st, _ := r.cache.get(clientID); st != nil && now.Before(st.fetchedAt.Add(r.s.MaxCacheTTL)) {
				return st.md, nil
			}
			return nil, e
		}
		e := refuse(ReasonClientMetadataInvalid, "the client metadata document cannot be fetched")
		e.Err = err
		return nil, r.terminal(clientID, e, now)
	}
	md, err = ValidateDocument(clientID, body, r.s)
	if err != nil {
		return nil, r.terminal(clientID, wag.AsError(err), now)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failures.remove(clientID)
	r.cache.put(clientID, &entry{md: md, fetchedAt: now, freshUntil: now.Add(CacheTTL(header, r.s))})
	return md, nil
}

func (r *Resolver) terminal(clientID string, e *wag.Error, now time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cache.remove(clientID)
	r.failures.put(clientID, &failure{err: e, at: now})
	return e
}

// get performs the GET with the contract's rules, also when the client is
// not the safe one: Accept, Accept-Encoding: identity, status 200, byte
// limit on the bytes read.
func (r *Resolver) get(ctx context.Context, u string) ([]byte, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrRefused, err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, &StatusError{StatusCode: resp.StatusCode}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, r.s.MaxDocumentBytes+1))
	if err != nil {
		return nil, nil, err
	}
	if int64(len(body)) > r.s.MaxDocumentBytes {
		return nil, nil, ErrTooLarge
	}
	return body, resp.Header, nil
}
