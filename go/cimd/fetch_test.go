package cimd_test

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/cB-Sigma/oauth-wag/go/cimd"
)

func get(c *http.Client, u string) ([]byte, error) {
	resp, err := c.Get(u)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}

func TestSafeClientLoopbackAllowed(t *testing.T) {
	var accept string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		accept = r.Header.Get("Accept")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer srv.Close()
	c := cimd.NewSafeHTTPClient(cimd.FetchOptions{AllowLoopback: true, Timeout: 2 * time.Second})
	if c.Jar != nil {
		t.Fatal("cookie jar set")
	}
	body, err := get(c, srv.URL+"/x")
	if err != nil || string(body) != `{"ok":true}` {
		t.Fatalf("%q %v", body, err)
	}
	if accept != "application/json" {
		t.Fatalf("Accept %q", accept)
	}
}

func TestSafeClientRefusesLoopbackByDefault(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits++ }))
	defer srv.Close()
	c := cimd.NewSafeHTTPClient(cimd.FetchOptions{Timeout: time.Second})
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	for _, u := range []string{srv.URL + "/x", "https://127.0.0.1:" + port + "/x", "https://localhost:" + port + "/x",
		"https://user@example.com/x", "ftp://example.com/x"} {
		if _, err := get(c, u); !errors.Is(err, cimd.ErrRefused) || cimd.IsTransient(err) {
			t.Errorf("%s: %v; want ErrRefused", u, err)
		}
	}
	if hits != 0 {
		t.Fatalf("server was reached %d times", hits)
	}
}

func lookup(m map[string][]string) func(context.Context, string, string) ([]netip.Addr, error) {
	return func(_ context.Context, _, host string) ([]netip.Addr, error) {
		var out []netip.Addr
		for _, s := range m[host] {
			out = append(out, netip.MustParseAddr(s))
		}
		if out == nil {
			return nil, fmt.Errorf("no such host %s", host)
		}
		return out, nil
	}
}

func TestSafeClientChecksEveryResolvedAddress(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "{}") }))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	c := cimd.NewSafeHTTPClient(cimd.FetchOptions{Timeout: time.Second, LookupNetIP: lookup(map[string][]string{
		"rebind.example": {"93.184.215.14", "10.0.0.1"},
		"meta.example":   {"169.254.169.254"},
		"mapped.example": {"::ffff:127.0.0.1"},
	})})
	for _, h := range []string{"rebind.example", "meta.example", "mapped.example"} {
		if _, err := get(c, "https://"+h+"/x"); !errors.Is(err, cimd.ErrRefused) {
			t.Errorf("%s: %v; want ErrRefused", h, err)
		}
	}
	// With allow_loopback a name may resolve to loopback (the address is
	// pinned: the dial goes to the checked 127.0.0.1)...
	lc := cimd.NewSafeHTTPClient(cimd.FetchOptions{AllowLoopback: true, Timeout: time.Second,
		LookupNetIP: lookup(map[string][]string{"localhost": {"127.0.0.1"}, "dev.localhost": {"127.0.0.1", "8.8.8.8"}})})
	if body, err := get(lc, "http://localhost:"+port+"/x"); err != nil || string(body) != "{}" {
		t.Fatalf("localhost: %q %v", body, err)
	}
	// ...but a localhost name must resolve only to loopback addresses.
	if _, err := get(lc, "http://dev.localhost:"+port+"/x"); !errors.Is(err, cimd.ErrRefused) {
		t.Fatalf("dev.localhost: %v; want ErrRefused", err)
	}
}

func TestSafeClientResponses(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/ok", http.StatusFound) })
	mux.HandleFunc("/ok", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "{}") })
	mux.HandleFunc("/down", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) })
	mux.HandleFunc("/big", func(w http.ResponseWriter, _ *http.Request) {
		for i := 0; i < 10; i++ { // chunked: no Content-Length
			_, _ = io.WriteString(w, strings.Repeat("x", 100))
			w.(http.Flusher).Flush()
		}
	})
	mux.HandleFunc("/big-cl", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, strings.Repeat("x", 600)) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := cimd.NewSafeHTTPClient(cimd.FetchOptions{AllowLoopback: true, MaxBytes: 500, Timeout: 2 * time.Second})

	var se *cimd.StatusError
	if _, err := get(c, srv.URL+"/redirect"); !errors.As(err, &se) || se.StatusCode != 302 || cimd.IsTransient(err) {
		t.Fatalf("redirect: %v", err)
	}
	if _, err := get(c, srv.URL+"/down"); !errors.As(err, &se) || se.StatusCode != 503 || !cimd.IsTransient(err) {
		t.Fatalf("503: %v", err)
	}
	for _, p := range []string{"/big", "/big-cl"} {
		if _, err := get(c, srv.URL+p); !errors.Is(err, cimd.ErrTooLarge) || cimd.IsTransient(err) {
			t.Fatalf("%s: %v; want ErrTooLarge", p, err)
		}
	}
}

// A server that drips its body (or headers) must not hold the fetch past the
// deadline: the connection is closed whatever stage it is in.
func TestSafeClientHardDeadline(t *testing.T) {
	closed := make(chan struct{}, 2)
	mux := http.NewServeMux()
	mux.HandleFunc("/drip-body", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1000")
		for i := 0; i < 100; i++ {
			if _, err := io.WriteString(w, "x"); err != nil {
				break
			}
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
				closed <- struct{}{}
				return
			case <-time.After(100 * time.Millisecond):
			}
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := cimd.NewSafeHTTPClient(cimd.FetchOptions{AllowLoopback: true, Timeout: 300 * time.Millisecond})
	start := time.Now()
	if _, err := get(c, srv.URL+"/drip-body"); err == nil || !cimd.IsTransient(err) {
		t.Fatalf("drip body: %v; want a transient timeout", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("fetch took %s", d)
	}
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("the server never saw the connection close")
	}

	// Headers dripped by a raw TCP server.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\n")
		for i := 0; i < 50; i++ {
			if _, err := io.WriteString(conn, "X-A: b\r\n"); err != nil {
				closed <- struct{}{}
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	}()
	start = time.Now()
	if _, err := get(c, "http://"+ln.Addr().String()+"/"); err == nil {
		t.Fatal("drip headers: accepted")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("fetch took %s", d)
	}
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("the header-dripping server never saw the connection close")
	}
}

func TestSafeClientMalformedResponseIsTerminal(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			// Answer only after the request has arrived: a server that writes
			// first races the transport's idle-connection check and yields an
			// "unsolicited response" error instead of a malformed one.
			_, _ = http.ReadRequest(bufio.NewReader(conn))
			_, _ = io.WriteString(conn, "garbage that is not HTTP\r\n\r\n")
			conn.Close()
		}
	}()
	c := cimd.NewSafeHTTPClient(cimd.FetchOptions{AllowLoopback: true, Timeout: time.Second})
	_, err = get(c, "http://"+ln.Addr().String()+"/")
	if err == nil || cimd.IsTransient(err) || !errors.Is(err, cimd.ErrMalformedResponse) {
		t.Fatalf("%v; want a terminal malformed-response error", err)
	}
}
