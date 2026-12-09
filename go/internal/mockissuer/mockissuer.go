// Package mockissuer is a test Workload Identity Provider. It signs Workload
// Authorization Grants (WAG) with keys it generates, serves its OpenID
// Connect discovery document and JWK Set, and can produce deliberately broken
// assertions (wrong typ, alg none, HS256, extra audiences, ...) for negative
// tests.
//
// It is for tests and conformance runs only. Its keys are generated in memory
// (or derived from a seed) and must never be trusted in production.
package mockissuer

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// Key is a signing key of the mock issuer.
type Key struct {
	KID  string
	Alg  string // ES256 or EdDSA
	priv crypto.Signer
}

// Issuer is a mock Workload Identity Provider.
type Issuer struct {
	mu        sync.Mutex
	issuer    string
	keys      []*Key // published keys
	active    *Key
	unlisted  []*Key // keys that sign but are not published
	jwksPath  string
	Now       func() time.Time
	seq       int
	seedBytes io.Reader
}

// New returns an issuer with one ES256 key. issuer is its issuer identifier
// (e.g. https://wip.example.com/tenants/t1); seed, if non-nil, makes key
// generation deterministic.
func New(issuer string, seed []byte) (*Issuer, error) {
	i := &Issuer{issuer: issuer, jwksPath: "/jwks.json", Now: time.Now}
	if seed != nil {
		i.seedBytes = newSeedReader(seed)
	}
	if _, err := i.AddKey("ES256"); err != nil {
		return nil, err
	}
	return i, nil
}

// IssuerURL returns the issuer identifier.
func (i *Issuer) IssuerURL() string { return i.issuer }

// JWKSURL returns the URL of the published JWK Set.
func (i *Issuer) JWKSURL() string { return strings.TrimSuffix(i.issuer, "/") + i.jwksPath }

func (i *Issuer) random() io.Reader {
	if i.seedBytes != nil {
		return i.seedBytes
	}
	return rand.Reader
}

func (i *Issuer) newKey(alg string) (*Key, error) {
	i.seq++
	k := &Key{Alg: alg, KID: fmt.Sprintf("mock-%s-%d", strings.ToLower(alg), i.seq)}
	switch alg {
	case "ES256":
		priv, err := ecdsaKeyFromReader(i.random())
		if err != nil {
			return nil, err
		}
		k.priv = priv
	case "EdDSA":
		seed := make([]byte, ed25519.SeedSize)
		if _, err := io.ReadFull(i.random(), seed); err != nil {
			return nil, err
		}
		k.priv = ed25519.NewKeyFromSeed(seed)
	default:
		return nil, fmt.Errorf("mockissuer: unsupported alg %q", alg)
	}
	return k, nil
}

// AddKey generates and publishes a key and makes it the active signing key.
func (i *Issuer) AddKey(alg string) (string, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	k, err := i.newKey(alg)
	if err != nil {
		return "", err
	}
	i.keys = append(i.keys, k)
	i.active = k
	return k.KID, nil
}

// Rotate publishes a new key of the active key's algorithm, makes it active
// and (if dropOld) unpublishes the previous keys.
func (i *Issuer) Rotate(dropOld bool) (string, error) {
	i.mu.Lock()
	alg := i.active.Alg
	i.mu.Unlock()
	kid, err := i.AddKey(alg)
	if err != nil {
		return "", err
	}
	if dropOld {
		i.mu.Lock()
		i.keys = []*Key{i.active}
		i.mu.Unlock()
	}
	return kid, nil
}

// AddUnlistedKey generates a key that signs but is never published, to test
// "unregistered key" handling.
func (i *Issuer) AddUnlistedKey(alg string) (string, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	k, err := i.newKey(alg)
	if err != nil {
		return "", err
	}
	i.unlisted = append(i.unlisted, k)
	return k.KID, nil
}

// ActiveKID returns the kid of the active key.
func (i *Issuer) ActiveKID() string {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.active.KID
}

// JWKS returns the published JWK Set.
func (i *Issuer) JWKS() []byte {
	i.mu.Lock()
	defer i.mu.Unlock()
	set := jose.JSONWebKeySet{}
	for _, k := range i.keys {
		set.Keys = append(set.Keys, jose.JSONWebKey{Key: k.priv.Public(), KeyID: k.KID, Algorithm: k.Alg, Use: "sig"})
	}
	b, _ := json.Marshal(set)
	return b
}

// Metadata returns the OpenID Connect discovery document.
func (i *Issuer) Metadata() []byte {
	b, _ := json.Marshal(map[string]any{
		"issuer":                                i.issuer,
		"jwks_uri":                              i.JWKSURL(),
		"id_token_signing_alg_values_supported": []string{"ES256", "EdDSA"},
	})
	return b
}

// Handler serves the discovery document and JWK Set. Mount it at the root of
// the issuer's host; paths are derived from the issuer URL.
func (i *Issuer) Handler() http.Handler {
	path := ""
	if idx := strings.Index(strings.TrimPrefix(strings.TrimPrefix(i.issuer, "https://"), "http://"), "/"); idx >= 0 {
		rest := strings.TrimPrefix(strings.TrimPrefix(i.issuer, "https://"), "http://")
		path = strings.TrimSuffix(rest[idx:], "/")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+path+"/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(i.Metadata())
	})
	mux.HandleFunc("GET "+path+i.jwksPath, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/jwk-set+json")
		_, _ = w.Write(i.JWKS())
	})
	return mux
}

// Claims returns a valid claim set for sub and audience aud, issued now with
// a 45 s lifetime, in the shape Claude Managed Agents uses (aud is a
// one-element array).
func (i *Issuer) Claims(sub, aud string) map[string]any {
	now := i.Now()
	return map[string]any{
		"iss": i.issuer,
		"sub": sub,
		"aud": []string{aud},
		"iat": now.Unix(),
		"nbf": now.Add(-15 * time.Second).Unix(),
		"exp": now.Add(45 * time.Second).Unix(),
		"jti": randomID(),
	}
}

// Header returns the default header for the active key.
func (i *Issuer) Header() map[string]any {
	i.mu.Lock()
	defer i.mu.Unlock()
	return map[string]any{"typ": "oauth-wag+jwt", "alg": i.active.Alg, "kid": i.active.KID}
}

// Mint signs a valid grant for sub and aud, applying optional claim
// overrides (a nil value deletes the claim).
func (i *Issuer) Mint(sub, aud string, overrides map[string]any) (string, error) {
	c := i.Claims(sub, aud)
	for k, v := range overrides {
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
	}
	return i.Sign(i.Header(), c)
}

// Sign encodes and signs header and claims exactly as given. The key is
// chosen by header "kid" among published and unlisted keys. Special header
// "alg" values produce deliberately broken tokens: "none" (empty signature)
// and "HS256" (HMAC keyed with the active key's public JWK, the classic
// algorithm-confusion attack). Pass a "kid" that matches no key to sign with
// the active key anyway.
func (i *Issuer) Sign(header, claims map[string]any) (string, error) {
	hb, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	cb, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	return i.SignRaw(header, hb, cb)
}

// SignRaw signs raw header and payload bytes (for malformed-JSON tests).
// header is used only to pick alg and kid.
func (i *Issuer) SignRaw(header map[string]any, headerJSON, payload []byte) (string, error) {
	enc := base64.RawURLEncoding
	input := enc.EncodeToString(headerJSON) + "." + enc.EncodeToString(payload)
	alg, _ := header["alg"].(string)
	kid, _ := header["kid"].(string)

	i.mu.Lock()
	key := i.active
	for _, k := range append(append([]*Key{}, i.keys...), i.unlisted...) {
		if k.KID == kid {
			key = k
		}
	}
	i.mu.Unlock()

	var sig []byte
	switch alg {
	case "none":
		sig = nil
	case "HS256":
		pub, _ := json.Marshal(jose.JSONWebKey{Key: key.priv.Public(), KeyID: key.KID})
		m := hmac.New(sha256.New, pub)
		m.Write([]byte(input))
		sig = m.Sum(nil)
	case "ES256":
		ek, ok := key.priv.(*ecdsa.PrivateKey)
		if !ok {
			return "", errors.New("mockissuer: key is not an ES256 key")
		}
		h := sha256.Sum256([]byte(input))
		r, s, err := ecdsa.Sign(rand.Reader, ek, h[:])
		if err != nil {
			return "", err
		}
		sig = make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
	case "EdDSA":
		ek, ok := key.priv.(ed25519.PrivateKey)
		if !ok {
			return "", errors.New("mockissuer: key is not an EdDSA key")
		}
		sig = ed25519.Sign(ek, []byte(input))
	default:
		return "", fmt.Errorf("mockissuer: cannot sign with alg %q", alg)
	}
	return input + "." + enc.EncodeToString(sig), nil
}

func randomID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return strings.ToUpper(strings.TrimRight(base64.RawURLEncoding.EncodeToString(b), "="))
}

// ecdsaKeyFromReader derives a P-256 key from r. Unlike ecdsa.GenerateKey it
// is deterministic for a deterministic reader.
func ecdsaKeyFromReader(r io.Reader) (*ecdsa.PrivateKey, error) {
	n := elliptic.P256().Params().N
	b := make([]byte, 40)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, err
	}
	d := new(big.Int).SetBytes(b)
	d.Mod(d, new(big.Int).Sub(n, big.NewInt(1)))
	d.Add(d, big.NewInt(1))
	return ecdsa.ParseRawPrivateKey(elliptic.P256(), d.FillBytes(make([]byte, 32)))
}

// seedReader is a deterministic byte stream: SHA-256 in counter mode.
type seedReader struct {
	seed []byte
	ctr  uint64
	buf  []byte
}

func newSeedReader(seed []byte) *seedReader { return &seedReader{seed: append([]byte(nil), seed...)} }

func (s *seedReader) Read(p []byte) (int, error) {
	for len(s.buf) < len(p) {
		h := sha256.New()
		h.Write(s.seed)
		h.Write(binary.LittleEndian.AppendUint64(nil, s.ctr))
		s.ctr++
		s.buf = append(s.buf, h.Sum(nil)...)
	}
	n := copy(p, s.buf)
	s.buf = s.buf[n:]
	return n, nil
}
