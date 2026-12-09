package cimd

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/cB-Sigma/oauth-wag/go/wag"
)

// Reasons (docs/design-cimd.md). keys_unavailable and replay_unavailable are
// the WAG reasons (temporarily_unavailable).
const (
	ReasonClientIDInvalid             wag.Reason = "client_id_invalid"
	ReasonClientHostNotAllowed        wag.Reason = "client_host_not_allowed"
	ReasonClientIDConfusable          wag.Reason = "client_id_confusable"
	ReasonClientMetadataUnavailable   wag.Reason = "client_metadata_unavailable"
	ReasonClientMetadataInvalid       wag.Reason = "client_metadata_invalid"
	ReasonClientIDMismatch            wag.Reason = "client_id_mismatch"
	ReasonClientAuthMethodUnsupported wag.Reason = "client_auth_method_unsupported"
	ReasonClientGrantTypesUnsupported wag.Reason = "client_grant_types_unsupported"
	ReasonClientAuthUnexpected        wag.Reason = "client_auth_unexpected"
	ReasonClientAssertionInvalid      wag.Reason = "client_assertion_invalid"
	ReasonClientAssertionReplay       wag.Reason = "client_assertion_replay"
	ReasonKeysUnavailable                        = wag.ReasonKeysUnavailable
	ReasonReplayUnavailable                      = wag.ReasonReplayUnavailable
)

// refuse builds a *wag.Error from the CIMD reason table.
func refuse(r wag.Reason, desc string) *wag.Error {
	e := &wag.Error{Code: wag.CodeInvalidClient, Reason: r, Actor: wag.ActorClient, Description: desc}
	switch r {
	case ReasonClientHostNotAllowed:
		e.Actor = wag.ActorAdministrator
	case ReasonClientMetadataUnavailable:
		e.HTTPStatus = 503
	case wag.ReasonKeysUnavailable, wag.ReasonReplayUnavailable:
		e.Code, e.Actor = wag.CodeTemporarilyUnavailable, wag.ActorNone
	}
	return e
}

var (
	specialV4 = prefixes("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4")
	specialV6 = prefixes("::/96", "::ffff:0:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64",
		"2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20", "5f00::/16", "fc00::/7", "fe80::/10",
		"fec0::/10", "ff00::/8")
)

func prefixes(s ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(s))
	for i, p := range s {
		out[i] = netip.MustParsePrefix(p)
	}
	return out
}

// IsSpecialUse reports whether ip is in an RFC 6890 special-use range
// (docs/design-cimd.md section 4). IPv4-mapped IPv6 addresses
// (::ffff:0:0/96) are checked as the embedded IPv4 address; a zone is
// ignored. The invalid Addr is special-use.
func IsSpecialUse(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	ip = ip.WithZone("")
	if ip.Is4In6() {
		ip = ip.Unmap()
	}
	list := specialV6
	if ip.Is4() {
		list = specialV4
	}
	for _, p := range list {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func parseIP(host string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return ip.WithZone("").Unmap(), true
}

func isLoopbackName(host string) bool {
	host = strings.ToLower(host)
	return host == "localhost" || strings.HasSuffix(host, ".localhost")
}

// isLoopback: a localhost name or a loopback IP literal (no brackets).
func isLoopback(host string) bool {
	if isLoopbackName(host) {
		return true
	}
	ip, ok := parseIP(host)
	return ok && ip.IsLoopback()
}

// hostRefused is section 3 step 5: localhost names and special-use IP
// literals, except loopback with AllowLoopback.
func hostRefused(host string, allowLoopback bool) bool {
	host = strings.ToLower(host)
	if allowLoopback && isLoopback(host) {
		return false
	}
	if isLoopbackName(host) {
		return true
	}
	ip, ok := parseIP(host)
	return ok && IsSpecialUse(ip)
}

// numericHostOK is section 3 step 5's IPv4 spelling rule: a host whose
// last label is all digits or starts with 0x must be a canonical
// dotted-decimal IPv4 address (four parts 0-255, no leading zeros), since
// URL parsers turn spellings such as 127.1, 2130706433 or 0177.0.0.1 into
// other addresses. IPv6 literals and ordinary names pass.
func numericHostOK(host string) bool {
	if strings.Contains(host, ":") {
		return true
	}
	last := host[strings.LastIndexByte(host, '.')+1:]
	allDigits := last != ""
	for i := 0; i < len(last); i++ {
		if last[i] < '0' || last[i] > '9' {
			allDigits = false
			break
		}
	}
	if !allDigits && !strings.HasPrefix(strings.ToLower(last), "0x") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Is4() && ip.String() == host
}

func hostAllowed(host string, patterns []string) bool {
	if patterns == nil {
		return true
	}
	for _, p := range patterns {
		if suffix, ok := strings.CutPrefix(p, "*"); ok && strings.HasPrefix(suffix, ".") {
			if strings.HasSuffix(host, suffix) {
				return true
			}
		} else if host == p {
			return true
		}
	}
	return false
}

var (
	pchar    = `(?:[A-Za-z0-9._~!$&'()*+,;=:@-]|%[0-9A-Fa-f]{2})`
	clientRe = regexp.MustCompile(`^(https?)://(` + hostPattern + `)(?::([0-9]{1,5}))?((?:/` + pchar +
		`*)*)(\?(?:` + pchar + `|[/?])*)?$`)
)

// urlHost returns the lower-case host of a URL matched by clientRe, without brackets.
func urlHost(m []string) string {
	h := strings.ToLower(m[2])
	return strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
}

// CheckClientID reports whether clientID is a Client Identifier URL this
// server will fetch (docs/design-cimd.md section 3). It checks the exact
// string, never a normalised form. Failures are *wag.Error with reason
// client_id_invalid, client_host_not_allowed or client_id_confusable
// (invalid_client).
func CheckClientID(clientID string, s *Settings) error {
	invalid := func(desc string) error { return refuse(ReasonClientIDInvalid, desc) }
	if !strings.HasPrefix(clientID, "https://") && !(s.AllowLoopback && strings.HasPrefix(clientID, "http://")) {
		return invalid("client_id must be an https URL")
	}
	beforeFrag, _, hasFrag := strings.Cut(clientID, "#")
	m := clientRe.FindStringSubmatch(beforeFrag)
	if m == nil || (m[3] != "" && portOver(m[3])) {
		return invalid("client_id is not a valid URL (userinfo, host or port)")
	}
	host := urlHost(m)
	if m[1] == "http" && !isLoopback(host) {
		return invalid("http is only allowed for loopback hosts in development")
	}
	path := m[4]
	if path == "" || path == "/" {
		return invalid("client_id must have a path other than /")
	}
	for _, seg := range strings.Split(path, "/") {
		seg = strings.ReplaceAll(strings.ToLower(seg), "%2e", ".")
		if seg == "." || seg == ".." {
			return invalid("client_id must not contain dot segments")
		}
	}
	if hasFrag {
		return invalid("client_id must not have a fragment")
	}
	if m[5] != "" && !s.AllowQuery {
		return invalid("client_id must not have a query")
	}
	if !numericHostOK(host) {
		return invalid("client_id host is a non-canonical IPv4 spelling")
	}
	if hostRefused(host, s.AllowLoopback) {
		return invalid("client_id host is localhost or a special-use address")
	}
	if !hostAllowed(host, s.AllowedHosts) {
		return refuse(ReasonClientHostNotAllowed, "this client_id host is not allowed here")
	}
	if clientID == s.Issuer || (s.TokenEndpoint != "" && clientID == s.TokenEndpoint) || contains(s.TrustedIdentifiers, clientID) {
		return refuse(ReasonClientIDConfusable, "client_id equals an identifier this server trusts")
	}
	return nil
}

func portOver(digits string) bool {
	n, err := strconv.Atoi(digits)
	return err != nil || n > 65535
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
