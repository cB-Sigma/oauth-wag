"""Minimal, deliberately low-level JWS helpers for the vector generator.

The generator needs to produce *invalid* tokens (wrong typ, tampered bytes,
duplicate claim names, DER signatures, ...), which ordinary JOSE libraries
refuse to create, so it builds compact serialisations by hand.

All signatures are deterministic (RFC 6979 ECDSA, Ed25519, RSASSA-PKCS1-v1_5)
so that re-running the generator reproduces the committed vectors byte for byte.
Only the ``cryptography`` package is required.
"""

from __future__ import annotations

import base64
import json
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
)


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _int(text: str) -> int:
    return int.from_bytes(b64u_decode(text), "big")


def canonical(obj: Any) -> str:
    """Compact JSON with stable key order, used for every header and payload."""
    return json.dumps(obj, separators=(",", ":"), sort_keys=False, ensure_ascii=False)


def public_jwk(jwk: dict[str, Any]) -> dict[str, Any]:
    private = {"d", "p", "q", "dp", "dq", "qi"}
    return {k: v for k, v in jwk.items() if k not in private}


def private_key(jwk: dict[str, Any]):
    kty = jwk["kty"]
    if kty == "EC":
        curve = {"P-256": ec.SECP256R1(), "P-384": ec.SECP384R1()}[jwk["crv"]]
        pub = ec.EllipticCurvePublicNumbers(_int(jwk["x"]), _int(jwk["y"]), curve)
        return ec.EllipticCurvePrivateNumbers(_int(jwk["d"]), pub).private_key()
    if kty == "OKP":
        return ed25519.Ed25519PrivateKey.from_private_bytes(b64u_decode(jwk["d"]))
    if kty == "RSA":
        pub = rsa.RSAPublicNumbers(_int(jwk["e"]), _int(jwk["n"]))
        return rsa.RSAPrivateNumbers(
            _int(jwk["p"]),
            _int(jwk["q"]),
            _int(jwk["d"]),
            _int(jwk["dp"]),
            _int(jwk["dq"]),
            _int(jwk["qi"]),
            pub,
        ).private_key()
    raise ValueError(f"unsupported kty {kty}")


def sign_bytes(alg: str, jwk: dict[str, Any], signing_input: bytes, *, der: bool = False) -> bytes:
    key = private_key(jwk)
    if alg in ("ES256", "ES384"):
        h = hashes.SHA256() if alg == "ES256" else hashes.SHA384()
        size = 32 if alg == "ES256" else 48
        sig = key.sign(signing_input, ec.ECDSA(h, deterministic_signing=True))
        if der:
            return sig
        r, s = decode_dss_signature(sig)
        return r.to_bytes(size, "big") + s.to_bytes(size, "big")
    if alg == "EdDSA":
        return key.sign(signing_input)
    if alg == "RS256":
        return key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    raise ValueError(f"generator cannot sign {alg}")


def hmac_sha256(secret: bytes, signing_input: bytes) -> bytes:
    import hmac
    import hashlib

    return hmac.new(secret, signing_input, hashlib.sha256).digest()


def compact(
    header: dict[str, Any] | str,
    payload: dict[str, Any] | str,
    jwk: dict[str, Any] | None,
    *,
    alg: str | None = None,
    der: bool = False,
) -> str:
    """Build a compact JWS. ``header``/``payload`` may be raw JSON text."""
    h = header if isinstance(header, str) else canonical(header)
    p = payload if isinstance(payload, str) else canonical(payload)
    signing_input = f"{b64u(h.encode())}.{b64u(p.encode())}"
    if jwk is None:
        return signing_input + "."
    use_alg = alg or (header["alg"] if isinstance(header, dict) else jwk["alg"])
    sig = sign_bytes(use_alg, jwk, signing_input.encode(), der=der)
    return f"{signing_input}.{b64u(sig)}"
