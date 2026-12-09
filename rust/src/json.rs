//! Strict I-JSON (RFC 7493) parsing for JOSE headers and claim sets.
//!
//! RFC 8259 grammar; no duplicate member names at any depth (after unescaping); no
//! unpaired surrogate escapes; every number finite as a double; nesting depth at most 32.

use serde_json::{Map, Number, Value};

pub(crate) const MAX_DEPTH: usize = 32;

/// Unicode noncharacters, which I-JSON (RFC 7493 2.1) forbids.
fn noncharacter(c: char) -> bool {
    let cp = c as u32;
    (0xFDD0..=0xFDEF).contains(&cp) || (cp & 0xFFFE) == 0xFFFE
}

pub(crate) fn parse(text: &str) -> Result<Value, &'static str> {
    let mut p = Parser {
        s: text.as_bytes(),
        i: 0,
        depth: 0,
    };
    let v = p.value()?;
    p.ws();
    if p.i != p.s.len() {
        return Err("trailing data");
    }
    Ok(v)
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
    depth: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while self.i < self.s.len() && matches!(self.s[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    fn value(&mut self) -> Result<Value, &'static str> {
        self.ws();
        match self.peek() {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => Ok(Value::String(self.string()?)),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => {
                for (lit, v) in [
                    ("true", Value::Bool(true)),
                    ("false", Value::Bool(false)),
                    ("null", Value::Null),
                ] {
                    if self.s[self.i..].starts_with(lit.as_bytes()) {
                        self.i += lit.len();
                        return Ok(v);
                    }
                }
                Err("unexpected token")
            }
        }
    }

    fn enter(&mut self) -> Result<(), &'static str> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err("nesting too deep");
        }
        Ok(())
    }

    fn array(&mut self) -> Result<Value, &'static str> {
        self.i += 1;
        self.enter()?;
        let mut out = Vec::new();
        self.ws();
        if self.peek() == Some(b']') {
            self.i += 1;
            self.depth -= 1;
            return Ok(Value::Array(out));
        }
        loop {
            out.push(self.value()?);
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    self.depth -= 1;
                    return Ok(Value::Array(out));
                }
                _ => return Err("expected , or ]"),
            }
        }
    }

    fn object(&mut self) -> Result<Value, &'static str> {
        self.i += 1;
        self.enter()?;
        let mut out = Map::new();
        self.ws();
        if self.peek() == Some(b'}') {
            self.i += 1;
            self.depth -= 1;
            return Ok(Value::Object(out));
        }
        loop {
            self.ws();
            if self.peek() != Some(b'"') {
                return Err("expected member name");
            }
            let k = self.string()?;
            self.ws();
            if self.peek() != Some(b':') {
                return Err("expected :");
            }
            self.i += 1;
            let v = self.value()?;
            if out.insert(k, v).is_some() {
                return Err("duplicate member name");
            }
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    self.depth -= 1;
                    return Ok(Value::Object(out));
                }
                _ => return Err("expected , or }"),
            }
        }
    }

    fn hex4(&mut self) -> Result<u16, &'static str> {
        let h = self.s.get(self.i..self.i + 4).ok_or("bad unicode escape")?;
        let t = std::str::from_utf8(h).map_err(|_| "bad unicode escape")?;
        if !t.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("bad unicode escape");
        }
        self.i += 4;
        u16::from_str_radix(t, 16).map_err(|_| "bad unicode escape")
    }

    fn string(&mut self) -> Result<String, &'static str> {
        self.i += 1; // opening quote
        let mut out = String::new();
        loop {
            let c = *self.s.get(self.i).ok_or("unterminated string")?;
            match c {
                b'"' => {
                    self.i += 1;
                    if out.chars().any(noncharacter) {
                        return Err("noncharacter in string");
                    }
                    return Ok(out);
                }
                0x00..=0x1f => return Err("control character in string"),
                b'\\' => {
                    let e = *self.s.get(self.i + 1).ok_or("bad escape")?;
                    self.i += 2;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let u = self.hex4()?;
                            if (0xD800..=0xDBFF).contains(&u) {
                                if self.s.get(self.i..self.i + 2) != Some(b"\\u") {
                                    return Err("unpaired surrogate");
                                }
                                self.i += 2;
                                let lo = self.hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&lo) {
                                    return Err("unpaired surrogate");
                                }
                                let cp = 0x10000
                                    + (((u as u32) - 0xD800) << 10)
                                    + ((lo as u32) - 0xDC00);
                                out.push(char::from_u32(cp).ok_or("bad code point")?);
                            } else if (0xDC00..=0xDFFF).contains(&u) {
                                return Err("unpaired surrogate");
                            } else {
                                out.push(char::from_u32(u as u32).ok_or("bad code point")?);
                            }
                        }
                        _ => return Err("bad escape"),
                    }
                }
                _ => {
                    // copy one UTF-8 character (input is valid UTF-8)
                    let start = self.i;
                    let len = match c {
                        0x00..=0x7f => 1,
                        0xc0..=0xdf => 2,
                        0xe0..=0xef => 3,
                        _ => 4,
                    };
                    self.i += len;
                    out.push_str(
                        std::str::from_utf8(&self.s[start..self.i]).map_err(|_| "invalid UTF-8")?,
                    );
                }
            }
        }
    }

    fn number(&mut self) -> Result<Value, &'static str> {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        match self.peek() {
            Some(b'0') => self.i += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.i += 1;
                }
            }
            _ => return Err("bad number"),
        }
        let mut integral = true;
        if self.peek() == Some(b'.') {
            integral = false;
            self.i += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("bad number");
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.i += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            integral = false;
            self.i += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.i += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("bad number");
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.i += 1;
            }
        }
        let text = std::str::from_utf8(&self.s[start..self.i]).map_err(|_| "bad number")?;
        let f: f64 = text.parse().map_err(|_| "bad number")?;
        if !f.is_finite() {
            return Err("number out of range");
        }
        if integral {
            if let Ok(i) = text.parse::<i64>() {
                return Ok(Value::Number(Number::from(i)));
            }
            if let Ok(u) = text.parse::<u64>() {
                return Ok(Value::Number(Number::from(u)));
            }
        }
        Number::from_f64(f)
            .map(Value::Number)
            .ok_or("number out of range")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strictness() {
        assert!(parse(r#"{"a":1,"a":2}"#).is_err());
        assert!(parse(r#"{"x":{"a":1,"a":2}}"#).is_err());
        assert!(parse(r#"{"a":1,"a":2}"#).is_err());
        assert!(parse(r#"{"a":"\ud800"}"#).is_err());
        assert!(parse(r#"{"a":"😀"}"#).is_ok());
        assert!(parse(r#"{"a":1e400}"#).is_err());
        assert!(parse(r#"{"a":NaN}"#).is_err());
        assert!(parse("\u{feff}{}").is_err());
        let deep_ok = format!("{{\"d\":{}{}}}", "[".repeat(31), "]".repeat(31));
        let deep_bad = format!("{{\"d\":{}{}}}", "[".repeat(32), "]".repeat(32));
        assert!(parse(&deep_ok).is_ok());
        assert!(parse(&deep_bad).is_err());
        assert_eq!(
            parse(r#"{"e":1.78527181e9}"#).unwrap()["e"].as_f64(),
            Some(1785271810.0)
        );
    }
}
