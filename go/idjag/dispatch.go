package idjag

import "github.com/cB-Sigma/oauth-wag/go/wag"

// Dispatch says which verifier handles a jwt-bearer assertion, decided only
// on typ (docs/design-idjag.md section 2): "idjag" for oauth-id-jag+jwt;
// "wag" for oauth-wag+jwt, JWT or an absent typ (the WAG Validator then
// decides whether the Claude Tag profile allows the latter two); "none" for
// any other type or a malformed assertion, which the token endpoint refuses
// (the WAG Validator reports it as malformed or typ_invalid).
func Dispatch(assertion string) string {
	j, err := wag.ParseJWS(assertion)
	if err != nil {
		return "none"
	}
	typ, present := j.Typ()
	switch {
	case !present:
		return "wag"
	case typ == Typ:
		return "idjag"
	case typ == wag.TypWAG || typ == "jwt":
		return "wag"
	}
	return "none"
}
