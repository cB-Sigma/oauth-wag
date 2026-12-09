/** Strict JWS (compact serialization) parsing, JWKs and signatures on WebCrypto. */

import { b64uDecode, b64uEncode, utf8, utf8Strict } from "./b64.js";
import { JoseError } from "./errors.js";
import { parseStrictJson } from "./json.js";

export const MAX_ASSERTION_BYTES = 16384;
/** Key material or unencoded payloads in the header are refused outright (RFC 8725 3.8, RFC 7797). */
export const REFUSED_HEADERS = ["jku", "jwk", "x5u", "x5c", "b64"];
export const SUPPORTED_ALGS = ["ES256", "ES384", "EdDSA", "RS256", "PS256"] as const;
export type Alg = (typeof SUPPORTED_ALGS)[number];
export type Jwk = Record<string, unknown>;

export const PRIVATE_MEMBERS = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

export function isSupportedAlg(alg: unknown): alg is Alg {
  return typeof alg === "string" && (SUPPORTED_ALGS as readonly string[]).includes(alg);
}

function subtle(): SubtleCrypto {
  const s = globalThis.crypto?.subtle;
  if (!s) throw new Error("WebCrypto (globalThis.crypto.subtle) is required");
  return s;
}

export interface ParsedJws {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
  signingInput: Uint8Array;
  signature: Uint8Array;
}

/** Strict UTF-8 I-JSON object; anything else throws JoseError("malformed"). */
export function parseJsonObject(raw: Uint8Array, what: string): Record<string, unknown> {
  let v: unknown;
  try {
    v = parseStrictJson(utf8Strict.decode(raw));
  } catch {
    throw new JoseError("malformed", `${what} is not valid I-JSON`);
  }
  if (typeof v !== "object" || v === null || Array.isArray(v)) {
    throw new JoseError("malformed", `${what} is not a JSON object`);
  }
  return v as Record<string, unknown>;
}

export function parseCompact(token: string): ParsedJws {
  if (typeof token !== "string" || token.length === 0) throw new JoseError("malformed", "assertion is empty");
  if (utf8.encode(token).length > MAX_ASSERTION_BYTES) {
    throw new JoseError("malformed", `assertion is longer than ${MAX_ASSERTION_BYTES} bytes`);
  }
  const parts = token.split(".");
  if (parts.length !== 3) throw new JoseError("malformed", "assertion is not a compact JWS (need 3 segments)");
  let raw: Uint8Array[];
  try {
    raw = parts.map(b64uDecode);
  } catch {
    throw new JoseError("malformed", "assertion segment is not unpadded base64url");
  }
  const header = parseJsonObject(raw[0]!, "JOSE header");
  const refused = REFUSED_HEADERS.find((h) => Object.prototype.hasOwnProperty.call(header, h));
  if (refused) throw new JoseError("malformed", `header parameter ${refused} is not allowed`);
  return {
    header,
    payload: parseJsonObject(raw[1]!, "claims set"),
    signingInput: utf8.encode(`${parts[0]}.${parts[1]}`),
    signature: raw[2]!,
  };
}

// ----------------------------------------------------------------------------- keys

const EC_CURVES: Record<string, { size: number; alg: Alg }> = {
  "P-256": { size: 32, alg: "ES256" },
  "P-384": { size: 48, alg: "ES384" },
};

function importParams(alg: Alg, crv?: string): RsaHashedImportParams | EcKeyImportParams | Algorithm {
  switch (alg) {
    case "ES256":
      return { name: "ECDSA", namedCurve: "P-256" };
    case "ES384":
      return { name: "ECDSA", namedCurve: "P-384" };
    case "EdDSA":
      return { name: "Ed25519" };
    case "RS256":
      return { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };
    case "PS256":
      return { name: "RSA-PSS", hash: "SHA-256" };
  }
  void crv;
}

function signParams(alg: Alg): AlgorithmIdentifier | EcdsaParams | RsaPssParams {
  switch (alg) {
    case "ES256":
      return { name: "ECDSA", hash: "SHA-256" };
    case "ES384":
      return { name: "ECDSA", hash: "SHA-384" };
    case "EdDSA":
      return { name: "Ed25519" };
    case "RS256":
      return { name: "RSASSA-PKCS1-v1_5" };
    case "PS256":
      return { name: "RSA-PSS", saltLength: 32 };
  }
}

const CURVES: Record<string, { p: bigint; b: bigint }> = {
  "P-256": {
    p: 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn,
    b: 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn,
  },
  "P-384": {
    p: 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffffn,
    b: 0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aefn,
  },
};

function toBig(bytes: Uint8Array): bigint {
  let v = 0n;
  for (const b of bytes) v = (v << 8n) | BigInt(b);
  return v;
}

/** y^2 = x^3 - 3x + b (mod p), with 0 <= x, y < p. */
function onCurve(crv: string, xb: Uint8Array, yb: Uint8Array): boolean {
  const c = CURVES[crv];
  if (!c) return false;
  const x = toBig(xb);
  const y = toBig(yb);
  if (x >= c.p || y >= c.p) return false;
  const mod = (v: bigint) => ((v % c.p) + c.p) % c.p;
  return mod(y * y) === mod(x * x * x - 3n * x + c.b);
}

function bitLength(bytes: Uint8Array): number {
  let i = 0;
  while (i < bytes.length && bytes[i] === 0) i++;
  if (i === bytes.length) return 0;
  return (bytes.length - i - 1) * 8 + (32 - Math.clz32(bytes[i]!));
}

/** A verification key from a registration's JWK Set. */
export class PublicKey {
  private readonly imported = new Map<Alg, Promise<CryptoKey>>();
  constructor(
    readonly kid: string | undefined,
    readonly alg: string | undefined,
    readonly algs: readonly Alg[],
    readonly jwk: Jwk,
    /** RSA modulus length in bytes: signatures must be exactly this long. */
    readonly rsaBytes?: number,
  ) {}

  fits(alg: string): boolean {
    if (this.alg !== undefined && this.alg !== alg) return false;
    return (this.algs as readonly string[]).includes(alg);
  }

  cryptoKey(alg: Alg): Promise<CryptoKey> {
    let p = this.imported.get(alg);
    if (!p) {
      const { alg: _a, key_ops: _k, use: _u, ...bare } = this.jwk;
      p = subtle().importKey("jwk", bare as JsonWebKey, importParams(alg), false, ["verify"]);
      this.imported.set(alg, p);
    }
    return p;
  }
}

/** Build a verification key; throws if the JWK is unusable. Imports it once to validate. */
export async function publicKeyFromJwk(jwk: unknown): Promise<PublicKey> {
  const key = jwkShape(jwk);
  await key.cryptoKey(key.algs[0]!); // validates the key material (e.g. point on curve)
  return key;
}

/** Structural JWK checks (synchronous); throws if the JWK is unusable. */
export function jwkShape(jwk: unknown): PublicKey {
  if (typeof jwk !== "object" || jwk === null || Array.isArray(jwk)) throw new Error("JWK is not an object");
  const j = jwk as Jwk;
  const { kty, kid, alg, use } = j;
  if ("kid" in j && typeof kid !== "string") throw new Error("kid is not a string");
  if ("alg" in j && typeof alg !== "string") throw new Error("alg is not a string");
  if ("use" in j && use !== "sig") throw new Error("key is not a signature key");
  const ops = j.key_ops;
  if (ops !== undefined && (!Array.isArray(ops) || !ops.includes("verify"))) throw new Error("key_ops excludes verify");
  const pub: Jwk = {};
  for (const [k, v] of Object.entries(j)) if (!PRIVATE_MEMBERS.includes(k)) pub[k] = v;
  const need = (name: string, size?: number): Uint8Array => {
    const v = j[name];
    if (typeof v !== "string") throw new Error(`JWK member ${name} missing`);
    const raw = b64uDecode(v);
    if (size !== undefined && raw.length !== size) throw new Error(`JWK member ${name} has the wrong length`);
    return raw;
  };
  let algs: Alg[];
  let rsaBytes: number | undefined;
  if (kty === "EC") {
    const c = EC_CURVES[String(j.crv)];
    if (!c || !Object.hasOwn(EC_CURVES, String(j.crv))) throw new Error("unsupported curve");
    const x = need("x", c.size);
    const y = need("y", c.size);
    // Not every WebCrypto (e.g. Deno) rejects off-curve points on import: check explicitly.
    if (!onCurve(String(j.crv), x, y)) throw new Error("EC point is not on the curve");
    algs = [c.alg];
  } else if (kty === "OKP") {
    if (j.crv !== "Ed25519") throw new Error("unsupported OKP curve");
    need("x", 32);
    algs = ["EdDSA"];
  } else if (kty === "RSA") {
    const n = need("n");
    if (bitLength(n) < 2048 || bitLength(n) > 4096) throw new Error("RSA keys must be 2048 to 4096 bits");
    const e = need("e");
    if (e.length === 0 || (e[e.length - 1]! & 1) === 0 || (bitLength(e) <= 2 && e[e.length - 1]! < 3) || bitLength(e) > 31) {
      throw new Error("RSA exponent must be odd, at least 3 and below 2^31");
    }
    algs = ["RS256", "PS256"];
    rsaBytes = Math.ceil(bitLength(n) / 8);
  } else {
    throw new Error(`unsupported kty ${String(kty)}`);
  }
  if (rsaBytes !== undefined) {
    // Read n and e by value: drop leading zero bytes (not every WebCrypto accepts them).
    for (const m of ["n", "e"]) {
      const raw = b64uDecode(pub[m] as string);
      let i = 0;
      while (i < raw.length - 1 && raw[i] === 0) i++;
      pub[m] = b64uEncode(raw.subarray(i));
    }
  }
  return new PublicKey(kid as string | undefined, alg as string | undefined, algs, pub, rsaBytes);
}

/** Parse a JWK Set. Unusable keys are skipped; a malformed set throws. */
export async function parseJwks(doc: unknown): Promise<PublicKey[]> {
  if (typeof doc !== "object" || doc === null || !Array.isArray((doc as Jwk).keys)) throw new Error("not a JWK Set");
  const out: PublicKey[] = [];
  for (const item of (doc as { keys: unknown[] }).keys) {
    try {
      out.push(await publicKeyFromJwk(item));
    } catch {
      // skip unusable keys
    }
  }
  return out;
}

export async function verifySignature(
  key: PublicKey,
  alg: Alg,
  signingInput: Uint8Array,
  signature: Uint8Array,
): Promise<boolean> {
  if (alg === "ES256" && signature.length !== 64) return false;
  if (alg === "ES384" && signature.length !== 96) return false;
  if ((alg === "RS256" || alg === "PS256") && signature.length !== key.rsaBytes) return false;
  if (alg === "EdDSA") {
    if (signature.length !== 64) return false;
    // Reject non-canonical S >= L (RFC 8032 5.1.7); not every WebCrypto checks it.
    if (!edScalarCanonical(signature.subarray(32))) return false;
  }
  try {
    const k = await key.cryptoKey(alg);
    return await subtle().verify(signParams(alg), k, signature as BufferSource, signingInput as BufferSource);
  } catch {
    return false;
  }
}

const ED_L = [
  0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
  0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];

function edScalarCanonical(s: Uint8Array): boolean {
  for (let i = 31; i >= 0; i--) {
    if (s[i]! < ED_L[i]!) return true;
    if (s[i]! > ED_L[i]!) return false;
  }
  return false; // S == L
}

// ----------------------------------------------------------------------------- signing

/** A private key used to sign Workload Authorization Grants. */
export class SigningKey {
  private constructor(
    private readonly key: CryptoKey,
    readonly alg: Alg,
    readonly kid: string | undefined,
    private readonly publicJwkValue: Jwk,
  ) {}

  /** Generate a fresh key (tests, or a new issuer). */
  static async generate(alg: Alg = "ES256", kid?: string): Promise<SigningKey> {
    let params: EcKeyGenParams | RsaHashedKeyGenParams | Algorithm;
    if (alg === "ES256" || alg === "ES384") params = { name: "ECDSA", namedCurve: alg === "ES256" ? "P-256" : "P-384" };
    else if (alg === "EdDSA") params = { name: "Ed25519" };
    else if (alg === "RS256" || alg === "PS256")
      params = {
        name: alg === "RS256" ? "RSASSA-PKCS1-v1_5" : "RSA-PSS",
        modulusLength: 3072,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256",
      };
    else throw new Error(`unsupported algorithm ${String(alg)}`);
    const pair = (await subtle().generateKey(params, true, ["sign", "verify"])) as CryptoKeyPair;
    const pub = (await subtle().exportKey("jwk", pair.publicKey)) as Jwk;
    const id = kid ?? b64uEncode(globalThis.crypto.getRandomValues(new Uint8Array(9)));
    return new SigningKey(pair.privateKey, alg, id, cleanPublic(pub));
  }

  /** Load a private JWK (EC P-256/P-384, OKP Ed25519 or RSA). */
  static async fromJwk(jwk: Jwk, alg?: Alg): Promise<SigningKey> {
    let a = alg ?? (jwk.alg as Alg | undefined);
    if (!a) {
      if (jwk.kty === "EC") a = EC_CURVES[String(jwk.crv)]?.alg;
      else if (jwk.kty === "OKP") a = "EdDSA";
      else if (jwk.kty === "RSA") a = "RS256";
    }
    if (!isSupportedAlg(a)) throw new Error("unsupported private JWK or algorithm");
    const pub = await publicKeyFromJwk(Object.fromEntries(Object.entries(jwk).filter(([k]) => !PRIVATE_MEMBERS.includes(k))));
    if (!pub.fits(a) && !(pub.algs as readonly string[]).includes(a)) throw new Error(`key cannot sign ${a}`);
    const { alg: _a, key_ops: _k, use: _u, ...bare } = jwk;
    const key = await subtle().importKey("jwk", bare as JsonWebKey, importParams(a), false, ["sign"]);
    return new SigningKey(key, a, jwk.kid as string | undefined, cleanPublic(pub.jwk));
  }

  /** The public JWK to publish in the issuer's JWK Set. */
  publicJwk(): Jwk {
    const jwk: Jwk = { ...this.publicJwkValue, use: "sig", alg: this.alg };
    if (this.kid !== undefined) jwk.kid = this.kid;
    return jwk;
  }

  async sign(input: Uint8Array): Promise<Uint8Array> {
    return new Uint8Array(await subtle().sign(signParams(this.alg), this.key, input as BufferSource));
  }
}

function cleanPublic(jwk: Jwk): Jwk {
  const out: Jwk = {};
  for (const k of ["kty", "crv", "x", "y", "n", "e"]) if (jwk[k] !== undefined) out[k] = jwk[k];
  return out;
}

const finiteOnly = (_k: string, v: unknown) => {
  if (typeof v === "number" && !Number.isFinite(v)) throw new Error("non-finite number");
  return v;
};

export async function encodeCompact(header: Jwk, payload: Jwk, key: SigningKey): Promise<string> {
  const h = b64uEncode(utf8.encode(JSON.stringify(header, finiteOnly)));
  const p = b64uEncode(utf8.encode(JSON.stringify(payload, finiteOnly)));
  const sig = await key.sign(utf8.encode(`${h}.${p}`));
  return `${h}.${p}.${b64uEncode(sig)}`;
}
