"""Strict JWS (compact serialization) parsing, JWK handling and signatures.

Deliberately small and strict: only what a Workload Authorization Grant needs.
"""

from __future__ import annotations

import base64
import binascii
import json
import math
import re
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

MAX_ASSERTION_BYTES = 16384

#: Algorithms a registration may allow.
SUPPORTED_ALGS = ("ES256", "ES384", "EdDSA", "RS256", "PS256")

_B64U = re.compile(r"^[A-Za-z0-9_-]*$")
PRIVATE_MEMBERS = ("d", "p", "q", "dp", "dq", "qi", "oth", "k")


def clip(value: Any, limit: int = 64) -> str:
    """A bounded, ASCII-only rendering of an untrusted value for error descriptions."""
    text = json.dumps(value, ensure_ascii=True) if not isinstance(value, str) else json.dumps(value[:limit])
    return text[: limit + 2]


class JoseError(Exception):
    """Internal: carries a reason code to the verifier."""

    def __init__(self, reason: str, detail: str) -> None:
        self.reason = reason
        self.detail = detail
        super().__init__(detail)


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    """Decode canonical, unpadded base64url; anything else raises ValueError."""
    if not _B64U.match(text) or len(text) % 4 == 1:
        raise ValueError("not unpadded base64url")
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError) as exc:  # pragma: no cover - regex guards this
        raise ValueError("not base64url") from exc
    if b64u_encode(raw) != text:
        raise ValueError("non-canonical base64url")
    return raw


MAX_JSON_DEPTH = 32
#: Key material or unencoded payloads in the header are refused outright (RFC 8725 3.8, RFC 7797).
REFUSED_HEADERS = ("jku", "jwk", "x5u", "x5c", "b64")


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate member name")
        out[k] = v
    return out


def _no_constants(name: str) -> Any:
    raise ValueError(f"JSON constant {name} not allowed")


def _depth_ok(text: str) -> bool:
    depth = 0
    in_str = esc = False
    for ch in text:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch in "[{":
            depth += 1
            if depth > MAX_JSON_DEPTH:
                return False
        elif ch in "]}":
            depth -= 1
    return True


def _noncharacter(cp: int) -> bool:
    """Unicode noncharacters, which I-JSON (RFC 7493 2.1) forbids."""
    return 0xFDD0 <= cp <= 0xFDEF or (cp & 0xFFFE) == 0xFFFE


def _well_formed(value: Any) -> bool:
    """No lone UTF-16 surrogates in any string or member name; every number finite as a double."""
    stack = [value]
    while stack:
        v = stack.pop()
        if isinstance(v, str):
            if any(0xD800 <= ord(c) <= 0xDFFF or _noncharacter(ord(c)) for c in v):
                return False
        elif isinstance(v, (int, float)) and not isinstance(v, bool):
            try:
                if not math.isfinite(float(v)):
                    return False
            except OverflowError:
                return False
        elif isinstance(v, dict):
            stack.extend(v.keys())
            stack.extend(v.values())
        elif isinstance(v, list):
            stack.extend(v)
    return True


def parse_json_object(raw: bytes, what: str) -> dict[str, Any]:
    """Strict I-JSON-style parse: no duplicate names, no lone surrogates, depth <= 32."""
    try:
        text = raw.decode("utf-8")
        if not _depth_ok(text):
            raise ValueError("nesting too deep")
        obj = json.loads(text, object_pairs_hook=_pairs, parse_constant=_no_constants)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise JoseError("malformed", f"{what} is not valid JSON") from exc
    if not isinstance(obj, dict):
        raise JoseError("malformed", f"{what} is not a JSON object")
    if not _well_formed(obj):
        raise JoseError("malformed", f"{what} has an unpaired surrogate or a number out of range")
    return obj


@dataclass(frozen=True)
class ParsedJws:
    header: dict[str, Any]
    payload: dict[str, Any]
    signing_input: bytes
    signature: bytes


def parse_compact(token: str) -> ParsedJws:
    if not isinstance(token, str) or not token:
        raise JoseError("malformed", "assertion is empty")
    if len(token.encode("utf-8", "surrogatepass")) > MAX_ASSERTION_BYTES:
        raise JoseError("malformed", f"assertion is longer than {MAX_ASSERTION_BYTES} bytes")
    parts = token.split(".")
    if len(parts) != 3:
        raise JoseError("malformed", "assertion is not a compact JWS (need 3 segments)")
    try:
        raw = [b64u_decode(p) for p in parts]
    except ValueError as exc:
        raise JoseError("malformed", "assertion segment is not unpadded base64url") from exc
    header = parse_json_object(raw[0], "JOSE header")
    refused = [h for h in REFUSED_HEADERS if h in header]
    if refused:
        raise JoseError("malformed", f"header parameter {refused[0]} is not allowed")
    payload = parse_json_object(raw[1], "claims set")
    return ParsedJws(header, payload, f"{parts[0]}.{parts[1]}".encode("ascii"), raw[2])


# --------------------------------------------------------------------------- keys


def _b64int(jwk: dict[str, Any], name: str, size: int | None = None) -> int:
    value = jwk.get(name)
    if not isinstance(value, str):
        raise ValueError(f"JWK member {name} missing")
    raw = b64u_decode(value)
    if size is not None and len(raw) != size:
        raise ValueError(f"JWK member {name} has the wrong length")
    return int.from_bytes(raw, "big")


_EC_CURVES = {"P-256": (ec.SECP256R1, 32, "ES256"), "P-384": (ec.SECP384R1, 48, "ES384")}


@dataclass(frozen=True)
class PublicKey:
    """A verification key from a registration's JWK Set."""

    kid: str | None
    alg: str | None
    algs: tuple[str, ...]  # algorithms this key can verify
    key: Any
    jwk: dict[str, Any]

    def fits(self, alg: str) -> bool:
        if self.alg is not None and self.alg != alg:
            return False
        return alg in self.algs


def public_key_from_jwk(jwk: Any) -> PublicKey:
    """Build a verification key; raises ValueError if the JWK is unusable."""
    if not isinstance(jwk, dict):
        raise ValueError("JWK is not an object")
    kty = jwk.get("kty")
    kid = jwk.get("kid")
    alg = jwk.get("alg")
    if "kid" in jwk and not isinstance(kid, str):
        raise ValueError("kid is not a string")
    if "alg" in jwk and not isinstance(alg, str):
        raise ValueError("alg is not a string")
    use = jwk.get("use")
    if "use" in jwk and use != "sig":
        raise ValueError("key is not a signature key")
    ops = jwk.get("key_ops")
    if ops is not None and (not isinstance(ops, list) or "verify" not in ops):
        raise ValueError("key_ops does not allow verify")
    key: Any
    if kty == "EC":
        crv = jwk.get("crv")
        if crv not in _EC_CURVES:
            raise ValueError("unsupported curve")
        curve, size, ec_alg = _EC_CURVES[crv]
        nums = ec.EllipticCurvePublicNumbers(_b64int(jwk, "x", size), _b64int(jwk, "y", size), curve())
        key = nums.public_key()  # validates the point is on the curve
        algs: tuple[str, ...] = (ec_alg,)
    elif kty == "OKP":
        if jwk.get("crv") != "Ed25519":
            raise ValueError("unsupported OKP curve")
        x = jwk.get("x")
        if not isinstance(x, str):
            raise ValueError("JWK member x missing")
        raw = b64u_decode(x)
        if len(raw) != 32:
            raise ValueError("Ed25519 key has the wrong length")
        key = ed25519.Ed25519PublicKey.from_public_bytes(raw)
        algs = ("EdDSA",)
    elif kty == "RSA":
        n = _b64int(jwk, "n")
        e = _b64int(jwk, "e")
        if e < 3 or e % 2 == 0 or e >= 2**31:
            raise ValueError("RSA exponent must be odd, at least 3 and below 2^31")
        if not 2048 <= n.bit_length() <= 4096:
            raise ValueError("RSA keys must be 2048 to 4096 bits")
        key = rsa.RSAPublicNumbers(e, n).public_key()
        algs = ("RS256", "PS256")
    else:
        raise ValueError(f"unsupported kty {kty!r}")
    public = {k: v for k, v in jwk.items() if k not in PRIVATE_MEMBERS}
    return PublicKey(kid=kid, alg=alg, algs=algs, key=key, jwk=public)


def parse_jwks(doc: Any) -> list[PublicKey]:
    """Parse a JWK Set. Unusable keys are skipped; a malformed set raises ValueError."""
    if not isinstance(doc, dict) or not isinstance(doc.get("keys"), list):
        raise ValueError("not a JWK Set")
    keys: list[PublicKey] = []
    for item in doc["keys"]:
        try:
            keys.append(public_key_from_jwk(item))
        except (ValueError, TypeError):
            continue
    return keys


def verify_signature(key: PublicKey, alg: str, signing_input: bytes, signature: bytes) -> bool:
    try:
        if alg in ("ES256", "ES384"):
            size = 32 if alg == "ES256" else 48
            if len(signature) != 2 * size:
                return False
            r = int.from_bytes(signature[:size], "big")
            s = int.from_bytes(signature[size:], "big")
            h = hashes.SHA256() if alg == "ES256" else hashes.SHA384()
            key.key.verify(encode_dss_signature(r, s), signing_input, ec.ECDSA(h))
        elif alg == "EdDSA":
            if len(signature) != 64:
                return False
            key.key.verify(signature, signing_input)
        elif alg in ("RS256", "PS256") and len(signature) != (key.key.key_size + 7) // 8:
            return False  # exactly the modulus length (RFC 8017 8.1.2 / 8.2.2)
        elif alg == "RS256":
            key.key.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
        elif alg == "PS256":
            key.key.verify(
                signature,
                signing_input,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
                hashes.SHA256(),
            )
        else:
            return False
    except (InvalidSignature, ValueError):
        return False
    return True


# --------------------------------------------------------------------------- signing


class SigningKey:
    """A private key used to sign Workload Authorization Grants.

    Create one with :meth:`from_jwk`, :meth:`from_private_key` or :meth:`generate`.
    """

    def __init__(self, key: Any, alg: str, kid: str | None) -> None:
        if alg not in SUPPORTED_ALGS:
            raise ValueError(f"unsupported algorithm {alg!r}")
        self._key = key
        self.alg = alg
        self.kid = kid
        self._check()

    def _check(self) -> None:
        k = self._key
        if self.alg in ("ES256", "ES384"):
            want = ec.SECP256R1 if self.alg == "ES256" else ec.SECP384R1
            if not isinstance(k, ec.EllipticCurvePrivateKey) or not isinstance(k.curve, want):
                raise ValueError(f"{self.alg} needs an EC private key on the matching curve")
        elif self.alg == "EdDSA":
            if not isinstance(k, ed25519.Ed25519PrivateKey):
                raise ValueError("EdDSA needs an Ed25519 private key")
        else:
            if not isinstance(k, rsa.RSAPrivateKey) or k.key_size < 2048:
                raise ValueError(f"{self.alg} needs an RSA private key of at least 2048 bits")

    @classmethod
    def generate(cls, alg: str = "ES256", kid: str | None = None) -> SigningKey:
        """Generate a fresh key (for tests or a new issuer)."""
        key: Any
        if alg == "ES256":
            key = ec.generate_private_key(ec.SECP256R1())
        elif alg == "ES384":
            key = ec.generate_private_key(ec.SECP384R1())
        elif alg == "EdDSA":
            key = ed25519.Ed25519PrivateKey.generate()
        elif alg in ("RS256", "PS256"):
            key = rsa.generate_private_key(65537, 3072)
        else:
            raise ValueError(f"unsupported algorithm {alg!r}")
        if kid is None:
            import secrets

            kid = b64u_encode(secrets.token_bytes(9))
        return cls(key, alg, kid)

    @classmethod
    def from_private_key(cls, key: Any, alg: str, kid: str | None = None) -> SigningKey:
        return cls(key, alg, kid)

    @classmethod
    def from_jwk(cls, jwk: dict[str, Any], alg: str | None = None) -> SigningKey:
        """Load a private JWK (EC P-256/P-384, OKP Ed25519 or RSA)."""
        kty = jwk.get("kty")
        alg = alg or jwk.get("alg")
        key: Any
        if kty == "EC":
            crv = jwk.get("crv")
            if crv not in _EC_CURVES:
                raise ValueError("unsupported curve")
            curve, size, ec_alg = _EC_CURVES[crv]
            pub = ec.EllipticCurvePublicNumbers(_b64int(jwk, "x", size), _b64int(jwk, "y", size), curve())
            key = ec.EllipticCurvePrivateNumbers(_b64int(jwk, "d", size), pub).private_key()
            alg = alg or ec_alg
        elif kty == "OKP" and jwk.get("crv") == "Ed25519":
            key = ed25519.Ed25519PrivateKey.from_private_bytes(b64u_decode(jwk["d"]))
            alg = alg or "EdDSA"
        elif kty == "RSA":
            rpub = rsa.RSAPublicNumbers(_b64int(jwk, "e"), _b64int(jwk, "n"))
            key = rsa.RSAPrivateNumbers(
                _b64int(jwk, "p"),
                _b64int(jwk, "q"),
                _b64int(jwk, "d"),
                _b64int(jwk, "dp"),
                _b64int(jwk, "dq"),
                _b64int(jwk, "qi"),
                rpub,
            ).private_key()
            alg = alg or "RS256"
        else:
            raise ValueError("unsupported private JWK")
        return cls(key, alg, jwk.get("kid"))

    def public_jwk(self) -> dict[str, Any]:
        """The public JWK to publish in the issuer's JWK Set."""
        pub = self._key.public_key()
        jwk: dict[str, Any]
        if isinstance(pub, ec.EllipticCurvePublicKey):
            size = 32 if isinstance(pub.curve, ec.SECP256R1) else 48
            nums = pub.public_numbers()
            jwk = {
                "kty": "EC",
                "crv": "P-256" if size == 32 else "P-384",
                "x": b64u_encode(nums.x.to_bytes(size, "big")),
                "y": b64u_encode(nums.y.to_bytes(size, "big")),
            }
        elif isinstance(pub, ed25519.Ed25519PublicKey):
            from cryptography.hazmat.primitives import serialization as s

            raw = pub.public_bytes(s.Encoding.Raw, s.PublicFormat.Raw)
            jwk = {"kty": "OKP", "crv": "Ed25519", "x": b64u_encode(raw)}
        else:
            nums = pub.public_numbers()
            jwk = {
                "kty": "RSA",
                "n": b64u_encode(nums.n.to_bytes((nums.n.bit_length() + 7) // 8, "big")),
                "e": b64u_encode(nums.e.to_bytes((nums.e.bit_length() + 7) // 8, "big")),
            }
        jwk.update({"use": "sig", "alg": self.alg})
        if self.kid is not None:
            jwk["kid"] = self.kid
        return jwk

    def sign(self, signing_input: bytes) -> bytes:
        k = self._key
        if self.alg in ("ES256", "ES384"):
            size = 32 if self.alg == "ES256" else 48
            h = hashes.SHA256() if self.alg == "ES256" else hashes.SHA384()
            r, s = decode_dss_signature(k.sign(signing_input, ec.ECDSA(h)))
            return r.to_bytes(size, "big") + s.to_bytes(size, "big")
        if self.alg == "EdDSA":
            return bytes(k.sign(signing_input))
        if self.alg == "RS256":
            return bytes(k.sign(signing_input, padding.PKCS1v15(), hashes.SHA256()))
        return bytes(
            k.sign(
                signing_input,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
                hashes.SHA256(),
            )
        )


def encode_compact(header: dict[str, Any], payload: dict[str, Any], key: SigningKey) -> str:
    h = b64u_encode(json.dumps(header, separators=(",", ":"), allow_nan=False).encode())
    p = b64u_encode(json.dumps(payload, separators=(",", ":"), allow_nan=False).encode())
    sig = key.sign(f"{h}.{p}".encode("ascii"))
    return f"{h}.{p}.{b64u_encode(sig)}"
