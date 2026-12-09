package wag

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"unicode/utf8"
)

// I-JSON (RFC 7493) checks for header and payload, as the shared test
// vectors require: strict UTF-8 without BOM, no unpaired surrogates (escaped
// or literal), no noncharacters, numbers finite as IEEE doubles, no duplicate
// member names at any depth (after unescaping), nesting depth at most 32.
// encoding/json silently replaces invalid UTF-8 and lone surrogates and keeps
// the last duplicate, so it cannot be used for this check.

const maxJSONDepth = 32

type ijsonParser struct {
	b     []byte
	i     int
	depth int
}

// checkIJSON validates b as I-JSON text whose top level is an object.
func checkIJSON(b []byte) error {
	if !utf8.Valid(b) {
		return errors.New("not valid UTF-8")
	}
	if len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF {
		return errors.New("byte order mark")
	}
	p := &ijsonParser{b: b}
	p.ws()
	if p.i >= len(b) || b[p.i] != '{' {
		return errors.New("not a JSON object")
	}
	if err := p.value(); err != nil {
		return err
	}
	p.ws()
	if p.i != len(b) {
		return errors.New("trailing data")
	}
	return nil
}

func (p *ijsonParser) ws() {
	for p.i < len(p.b) {
		switch p.b[p.i] {
		case ' ', '\t', '\n', '\r':
			p.i++
		default:
			return
		}
	}
}

func (p *ijsonParser) value() error {
	p.ws()
	if p.i >= len(p.b) {
		return errors.New("unexpected end")
	}
	switch c := p.b[p.i]; {
	case c == '{':
		return p.object()
	case c == '[':
		return p.array()
	case c == '"':
		_, err := p.str()
		return err
	case c == 't':
		return p.lit("true")
	case c == 'f':
		return p.lit("false")
	case c == 'n':
		return p.lit("null")
	case c == '-' || (c >= '0' && c <= '9'):
		return p.number()
	default:
		return fmt.Errorf("unexpected %q", c)
	}
}

func (p *ijsonParser) lit(s string) error {
	if len(p.b)-p.i < len(s) || string(p.b[p.i:p.i+len(s)]) != s {
		return errors.New("invalid literal")
	}
	p.i += len(s)
	return nil
}

func (p *ijsonParser) enter() error {
	p.depth++
	if p.depth > maxJSONDepth {
		return errors.New("nesting too deep")
	}
	return nil
}

func (p *ijsonParser) object() error {
	if err := p.enter(); err != nil {
		return err
	}
	p.i++ // {
	seen := map[string]bool{}
	p.ws()
	if p.i < len(p.b) && p.b[p.i] == '}' {
		p.i++
		p.depth--
		return nil
	}
	for {
		p.ws()
		if p.i >= len(p.b) || p.b[p.i] != '"' {
			return errors.New("expected member name")
		}
		name, err := p.str()
		if err != nil {
			return err
		}
		if seen[name] {
			return fmt.Errorf("duplicate member %q", name)
		}
		seen[name] = true
		p.ws()
		if p.i >= len(p.b) || p.b[p.i] != ':' {
			return errors.New("expected ':'")
		}
		p.i++
		if err := p.value(); err != nil {
			return err
		}
		p.ws()
		if p.i >= len(p.b) {
			return errors.New("unexpected end")
		}
		switch p.b[p.i] {
		case ',':
			p.i++
		case '}':
			p.i++
			p.depth--
			return nil
		default:
			return errors.New("expected ',' or '}'")
		}
	}
}

func (p *ijsonParser) array() error {
	if err := p.enter(); err != nil {
		return err
	}
	p.i++ // [
	p.ws()
	if p.i < len(p.b) && p.b[p.i] == ']' {
		p.i++
		p.depth--
		return nil
	}
	for {
		if err := p.value(); err != nil {
			return err
		}
		p.ws()
		if p.i >= len(p.b) {
			return errors.New("unexpected end")
		}
		switch p.b[p.i] {
		case ',':
			p.i++
		case ']':
			p.i++
			p.depth--
			return nil
		default:
			return errors.New("expected ',' or ']'")
		}
	}
}

func isNonchar(r rune) bool {
	return (r >= 0xFDD0 && r <= 0xFDEF) || r&0xFFFE == 0xFFFE
}

// str parses a JSON string at p.i and returns its unescaped value.
func (p *ijsonParser) str() (string, error) {
	p.i++ // opening quote
	out := make([]rune, 0, 16)
	for {
		if p.i >= len(p.b) {
			return "", errors.New("unterminated string")
		}
		c := p.b[p.i]
		switch {
		case c == '"':
			p.i++
			return string(out), nil
		case c < 0x20:
			return "", errors.New("control character in string")
		case c == '\\':
			if p.i+1 >= len(p.b) {
				return "", errors.New("bad escape")
			}
			e := p.b[p.i+1]
			p.i += 2
			switch e {
			case '"', '\\', '/':
				out = append(out, rune(e))
			case 'b':
				out = append(out, '\b')
			case 'f':
				out = append(out, '\f')
			case 'n':
				out = append(out, '\n')
			case 'r':
				out = append(out, '\r')
			case 't':
				out = append(out, '\t')
			case 'u':
				r, err := p.hex4()
				if err != nil {
					return "", err
				}
				switch {
				case r >= 0xD800 && r <= 0xDBFF:
					if p.i+1 >= len(p.b) || p.b[p.i] != '\\' || p.b[p.i+1] != 'u' {
						return "", errors.New("unpaired surrogate")
					}
					p.i += 2
					lo, err := p.hex4()
					if err != nil {
						return "", err
					}
					if lo < 0xDC00 || lo > 0xDFFF {
						return "", errors.New("unpaired surrogate")
					}
					r = 0x10000 + (r-0xD800)<<10 + (lo - 0xDC00)
				case r >= 0xDC00 && r <= 0xDFFF:
					return "", errors.New("unpaired surrogate")
				}
				if isNonchar(r) {
					return "", errors.New("noncharacter")
				}
				out = append(out, r)
			default:
				return "", errors.New("bad escape")
			}
		default:
			r, size := utf8.DecodeRune(p.b[p.i:])
			if r == utf8.RuneError && size <= 1 {
				return "", errors.New("invalid UTF-8")
			}
			if isNonchar(r) {
				return "", errors.New("noncharacter")
			}
			out = append(out, r)
			p.i += size
		}
	}
}

func (p *ijsonParser) hex4() (rune, error) {
	if p.i+4 > len(p.b) {
		return 0, errors.New("bad \\u escape")
	}
	v, err := strconv.ParseUint(string(p.b[p.i:p.i+4]), 16, 32)
	if err != nil {
		return 0, errors.New("bad \\u escape")
	}
	p.i += 4
	return rune(v & 0xFFFF), nil
}

func (p *ijsonParser) number() error {
	start := p.i
	if p.b[p.i] == '-' {
		p.i++
	}
	digits := func() int {
		n := 0
		for p.i < len(p.b) && p.b[p.i] >= '0' && p.b[p.i] <= '9' {
			p.i++
			n++
		}
		return n
	}
	if p.i < len(p.b) && p.b[p.i] == '0' {
		p.i++
	} else if digits() == 0 {
		return errors.New("bad number")
	}
	if p.i < len(p.b) && p.b[p.i] == '.' {
		p.i++
		if digits() == 0 {
			return errors.New("bad number")
		}
	}
	if p.i < len(p.b) && (p.b[p.i] == 'e' || p.b[p.i] == 'E') {
		p.i++
		if p.i < len(p.b) && (p.b[p.i] == '+' || p.b[p.i] == '-') {
			p.i++
		}
		if digits() == 0 {
			return errors.New("bad number")
		}
	}
	f, err := strconv.ParseFloat(string(p.b[start:p.i]), 64)
	if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
		return errors.New("number is not finite as a double")
	}
	return nil
}

// jsonNumber parses a raw JSON value that must be a number; ok is false for
// any other type.
func jsonNumber(raw json.RawMessage) (float64, bool) {
	t := trimSpace(raw)
	if len(t) == 0 || (t[0] != '-' && (t[0] < '0' || t[0] > '9')) {
		return 0, false
	}
	f, err := strconv.ParseFloat(string(t), 64)
	if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
		return 0, false
	}
	return f, true
}

func trimSpace(b []byte) []byte {
	for len(b) > 0 && (b[0] == ' ' || b[0] == '\t' || b[0] == '\n' || b[0] == '\r') {
		b = b[1:]
	}
	for len(b) > 0 && (b[len(b)-1] == ' ' || b[len(b)-1] == '\t' || b[len(b)-1] == '\n' || b[len(b)-1] == '\r') {
		b = b[:len(b)-1]
	}
	return b
}
