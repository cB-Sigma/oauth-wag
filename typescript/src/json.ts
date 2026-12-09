/**
 * Strict I-JSON (RFC 7493) parsing for JOSE headers and claim sets: RFC 8259 grammar,
 * no duplicate member names at any depth (after unescaping), no unpaired surrogates,
 * every number finite as a double, nesting depth at most 32.
 */

export class StrictJsonError extends Error {}

const WS = new Set([0x20, 0x09, 0x0a, 0x0d]);

export const MAX_JSON_DEPTH = 32;

export function parseStrictJson(text: string): unknown {
  let i = 0;
  let depth = 0;

  const fail = (msg: string): never => {
    throw new StrictJsonError(`${msg} at ${i}`);
  };
  const ws = () => {
    while (i < text.length && WS.has(text.charCodeAt(i))) i++;
  };

  const str = (): string => {
    // text[i] === '"'
    i++;
    let out = "";
    for (;;) {
      if (i >= text.length) fail("unterminated string");
      const c = text.charCodeAt(i);
      if (c === 0x22) {
        i++;
        if (!isWellFormed(out)) fail("unpaired surrogate");
        return out;
      }
      if (c < 0x20) fail("control character in string");
      if (c === 0x5c) {
        const e = text[i + 1];
        i += 2;
        switch (e) {
          case '"': out += '"'; break;
          case "\\": out += "\\"; break;
          case "/": out += "/"; break;
          case "b": out += "\b"; break;
          case "f": out += "\f"; break;
          case "n": out += "\n"; break;
          case "r": out += "\r"; break;
          case "t": out += "\t"; break;
          case "u": {
            const hex = text.slice(i, i + 4);
            if (!/^[0-9a-fA-F]{4}$/.test(hex)) fail("bad unicode escape");
            out += String.fromCharCode(parseInt(hex, 16));
            i += 4;
            break;
          }
          default:
            fail("bad escape");
        }
        continue;
      }
      out += text[i];
      i++;
    }
  };

  const num = (): number => {
    const m = /^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?/.exec(text.slice(i));
    if (!m) fail("bad number");
    i += m![0].length;
    const v = Number(m![0]);
    if (!Number.isFinite(v)) fail("number out of range");
    return v;
  };

  const value = (): unknown => {
    ws();
    const c = text[i];
    if (c === "{") return obj();
    if (c === "[") return arr();
    if (c === '"') return str();
    if (c === "-" || (c !== undefined && c >= "0" && c <= "9")) return num();
    for (const [lit, v] of [["true", true], ["false", false], ["null", null]] as const) {
      if (text.startsWith(lit, i)) {
        i += lit.length;
        return v;
      }
    }
    return fail("unexpected token");
  };

  const arr = (): unknown[] => {
    i++;
    if (++depth > MAX_JSON_DEPTH) fail("nesting too deep");
    const out: unknown[] = [];
    ws();
    if (text[i] === "]") {
      i++;
      depth--;
      return out;
    }
    for (;;) {
      out.push(value());
      ws();
      if (text[i] === ",") {
        i++;
        continue;
      }
      if (text[i] === "]") {
        i++;
        depth--;
        return out;
      }
      fail("expected , or ]");
    }
  };

  const obj = (): Record<string, unknown> => {
    i++;
    if (++depth > MAX_JSON_DEPTH) fail("nesting too deep");
    const out: Record<string, unknown> = Object.create(null);
    const seen = new Set<string>();
    ws();
    if (text[i] === "}") {
      i++;
      depth--;
      return out;
    }
    for (;;) {
      ws();
      if (text[i] !== '"') fail("expected member name");
      const k = str();
      if (seen.has(k)) fail("duplicate member name");
      seen.add(k);
      ws();
      if (text[i] !== ":") fail("expected :");
      i++;
      out[k] = value();
      ws();
      if (text[i] === ",") {
        i++;
        continue;
      }
      if (text[i] === "}") {
        i++;
        depth--;
        return out;
      }
      fail("expected , or }");
    }
  };

  const v = value();
  ws();
  if (i !== text.length) fail("trailing data");
  return v;
}

/** No unpaired surrogates and no Unicode noncharacters (RFC 7493 2.1). */
function isWellFormed(s: string): boolean {
  for (let k = 0; k < s.length; k++) {
    const c = s.charCodeAt(k);
    let cp = c;
    if (c >= 0xd800 && c <= 0xdbff) {
      const d = s.charCodeAt(k + 1);
      if (!(d >= 0xdc00 && d <= 0xdfff)) return false;
      cp = 0x10000 + ((c - 0xd800) << 10) + (d - 0xdc00);
      k++;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      return false;
    }
    if ((cp >= 0xfdd0 && cp <= 0xfdef) || (cp & 0xfffe) === 0xfffe) return false;
  }
  return true;
}
