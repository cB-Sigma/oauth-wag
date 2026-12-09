package cimd

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/textproto"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Fetch errors. Terminal errors (the fetch must not be retried soon) wrap
// ErrRefused or ErrTooLarge, or are a *StatusError other than 5xx;
// IsTransient classifies any error a fetch returns.
var (
	// ErrRefused: the URL or an address it resolves to may not be fetched
	// (scheme, userinfo, localhost, special-use address).
	ErrRefused = errors.New("cimd: fetch refused")
	// ErrTooLarge: the response body exceeds the byte limit.
	ErrTooLarge = errors.New("cimd: response body too large")
	// ErrMalformedResponse: the server's HTTP response could not be parsed.
	ErrMalformedResponse = errors.New("cimd: malformed HTTP response")
)

// StatusError is a response whose status is not 200 (redirects included).
type StatusError struct{ StatusCode int }

func (e *StatusError) Error() string { return fmt.Sprintf("cimd: HTTP status %d", e.StatusCode) }

// IsTransient reports whether a fetch error may go away on retry
// (docs/design-cimd.md section 5): only connection refused or reset, a
// temporary DNS failure, a timeout, or a 5xx status. Everything else is
// terminal: refusals, oversized bodies, malformed HTTP, TLS certificate
// failures, other statuses and errors that cannot be classified.
func IsTransient(err error) bool {
	if err == nil {
		return false
	}
	var se *StatusError
	if errors.As(err, &se) {
		return se.StatusCode >= 500 && se.StatusCode <= 599
	}
	if errors.Is(err, ErrRefused) || errors.Is(err, ErrTooLarge) || errors.Is(err, ErrMalformedResponse) {
		return false
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return dnsErr.IsTemporary || dnsErr.IsTimeout
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET)
}

// maxFetchBytes bounds FetchOptions.MaxBytes so that MaxBytes+1 cannot
// overflow.
const maxFetchBytes = math.MaxInt64 - 1

// FetchOptions configure NewSafeHTTPClient.
type FetchOptions struct {
	// MaxBytes caps a response body as read from the network (default
	// 5120). Compressed responses are never requested or decoded.
	MaxBytes int64
	// Timeout is a hard deadline for a whole request, body included
	// (default 5 s).
	Timeout time.Duration
	// AllowLoopback permits localhost and loopback addresses, and http for
	// them. Development only.
	AllowLoopback bool
	// LookupNetIP resolves host names (default net.DefaultResolver.LookupNetIP).
	LookupNetIP func(ctx context.Context, network, host string) ([]netip.Addr, error)
	// TLSConfig for https (default: system roots).
	TLSConfig *tls.Config
}

// NewSafeHTTPClient returns the SSRF-guarded client of docs/design-cimd.md
// sections 4 and 5:
//
//   - only https URLs (http only for loopback hosts with AllowLoopback), no
//     userinfo, never localhost names without AllowLoopback;
//   - the host is resolved once and the request refused if any address is
//     special-use (IsSpecialUse; loopback only with AllowLoopback, and a
//     localhost name must resolve only to loopback); the connection goes to
//     a checked address, never through a proxy, and the dialer's Control
//     hook re-checks the address actually connected, so DNS rebinding cannot
//     swap in an internal one;
//   - Accept: application/json, Accept-Encoding: identity (compressed
//     responses are never requested or decoded), no cookie jar, no redirects;
//   - a status other than 200 is a *StatusError, a body over MaxBytes fails
//     with ErrTooLarge when read;
//   - Timeout bounds the whole exchange: when it passes the connection is
//     closed, whatever stage it is in.
func NewSafeHTTPClient(opt FetchOptions) *http.Client {
	if opt.MaxBytes <= 0 {
		opt.MaxBytes = 5120
	}
	opt.MaxBytes = min(opt.MaxBytes, maxFetchBytes)
	if opt.Timeout <= 0 {
		opt.Timeout = 5 * time.Second
	}
	if opt.LookupNetIP == nil {
		opt.LookupNetIP = net.DefaultResolver.LookupNetIP
	}
	d := &safeDialer{opt: opt}
	d.dialer = net.Dialer{Timeout: opt.Timeout, Control: d.control}
	tr := &http.Transport{
		Proxy:                  nil, // never: a proxy would connect to an unchecked address
		DialContext:            d.dialContext,
		TLSClientConfig:        opt.TLSConfig,
		TLSHandshakeTimeout:    opt.Timeout,
		ResponseHeaderTimeout:  opt.Timeout,
		MaxResponseHeaderBytes: 64 << 10,
		ForceAttemptHTTP2:      true,
		// Never gzip: the byte cap must count bytes read from the network.
		DisableCompression: true,
		MaxIdleConns:       100,
		IdleConnTimeout:    90 * time.Second,
	}
	return &http.Client{
		Transport:     &safeTransport{next: tr, opt: opt},
		Timeout:       opt.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

type safeTransport struct {
	next http.RoundTripper
	opt  FetchOptions
}

func (t *safeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	u := req.URL
	host := strings.ToLower(u.Hostname())
	switch {
	case u.User != nil || host == "" || u.Fragment != "":
		return nil, fmt.Errorf("%w: not a fetchable URL", ErrRefused)
	case u.Scheme == "https":
	case u.Scheme == "http" && t.opt.AllowLoopback && isLoopback(host):
	default:
		return nil, fmt.Errorf("%w: only https URLs are fetched", ErrRefused)
	}
	if !numericHostOK(host) {
		return nil, fmt.Errorf("%w: non-canonical IPv4 host", ErrRefused)
	}
	if isLoopbackName(host) && !t.opt.AllowLoopback {
		return nil, fmt.Errorf("%w: localhost is never fetched", ErrRefused)
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("%w: invalid port", ErrRefused)
		}
	}
	req = req.Clone(req.Context())
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Del("Cookie")
	req.Header.Del("Authorization")
	resp, err := t.next.RoundTrip(req)
	if err != nil {
		var pe textproto.ProtocolError
		if errors.As(err, &pe) || strings.Contains(err.Error(), "malformed HTTP") {
			return nil, fmt.Errorf("%w: %v", ErrMalformedResponse, err)
		}
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, &StatusError{StatusCode: resp.StatusCode}
	}
	if resp.ContentLength > t.opt.MaxBytes {
		resp.Body.Close()
		return nil, ErrTooLarge
	}
	resp.Body = &limitedBody{rc: resp.Body, r: io.LimitReader(resp.Body, t.opt.MaxBytes+1), left: t.opt.MaxBytes}
	return resp, nil
}

// limitedBody fails with ErrTooLarge once more than the limit has been read.
type limitedBody struct {
	rc   io.ReadCloser
	r    io.Reader
	left int64
}

func (b *limitedBody) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	b.left -= int64(n)
	if b.left < 0 {
		return 0, ErrTooLarge
	}
	return n, err
}

func (b *limitedBody) Close() error { return b.rc.Close() }

type safeDialer struct {
	opt    FetchOptions
	dialer net.Dialer
}

// allowed reports whether a resolved address may be connected to.
func (d *safeDialer) allowed(ip netip.Addr) bool {
	ip = ip.WithZone("").Unmap()
	return !IsSpecialUse(ip) || (d.opt.AllowLoopback && ip.IsLoopback())
}

func (d *safeDialer) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid port", ErrRefused)
	}
	var ips []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		ips = []netip.Addr{ip}
	} else {
		if ips, err = d.opt.LookupNetIP(ctx, "ip", host); err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("cimd: %s did not resolve", host)
		}
	}
	nameLoopback := isLoopbackName(host)
	for _, ip := range ips {
		if !d.allowed(ip) {
			return nil, fmt.Errorf("%w: %s resolves to a special-use address", ErrRefused, host)
		}
		if nameLoopback && !ip.Unmap().IsLoopback() {
			return nil, fmt.Errorf("%w: localhost resolves to a non-loopback address", ErrRefused)
		}
	}
	var lastErr error
	for _, ip := range ips { // connect only to checked addresses: no second resolution
		c, err := d.dialer.DialContext(ctx, network, netip.AddrPortFrom(ip.WithZone("").Unmap(), uint16(port)).String())
		if err == nil {
			return c, nil
		}
		if errors.Is(err, ErrRefused) {
			return nil, err
		}
		lastErr = err
	}
	return nil, lastErr
}

// control re-checks the address of every socket before it connects.
func (d *safeDialer) control(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil || !d.allowed(ap.Addr()) {
		return fmt.Errorf("%w: connection to %s", ErrRefused, address)
	}
	return nil
}
