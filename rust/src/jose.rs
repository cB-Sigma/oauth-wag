//! Strict compact-JWS parsing, JWKs and signatures on `ring`.

use crate::b64;
use crate::json;
use ring::signature::{self, KeyPair, UnparsedPublicKey};
use serde_json::{Map, Value};

pub(crate) const MAX_ASSERTION_BYTES: usize = 16384;
/// Key material or unencoded payloads in the header are refused outright (RFC 8725 3.8, RFC 7797).
const REFUSED_HEADERS: &[&str] = &["jku", "jwk", "x5u", "x5c", "b64"];

/// Signature algorithms a registration may allow.
pub const SUPPORTED_ALGS: &[&str] = &["ES256", "ES384", "EdDSA", "RS256", "PS256"];

pub(crate) const PRIVATE_MEMBERS: &[&str] = &["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

pub(crate) fn is_supported_alg(alg: &str) -> bool {
    SUPPORTED_ALGS.contains(&alg)
}

pub(crate) struct ParsedJws {
    pub header: Map<String, Value>,
    pub payload: Map<String, Value>,
    pub signing_input: Vec<u8>,
    pub signature: Vec<u8>,
}

fn object(raw: &[u8]) -> Result<Map<String, Value>, &'static str> {
    let text = std::str::from_utf8(raw).map_err(|_| "invalid UTF-8")?;
    match json::parse(text)? {
        Value::Object(m) => Ok(m),
        _ => Err("not a JSON object"),
    }
}

/// Step 1 of the verification algorithm.
pub(crate) fn parse_compact(token: &str) -> Result<ParsedJws, String> {
    if token.is_empty() {
        return Err("assertion is empty".into());
    }
    if token.len() > MAX_ASSERTION_BYTES {
        return Err(format!(
            "assertion is longer than {MAX_ASSERTION_BYTES} bytes"
        ));
    }
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err("assertion is not a compact JWS (need 3 segments)".into());
    }
    let mut raw = Vec::with_capacity(3);
    for p in &parts {
        raw.push(
            b64::decode(p)
                .map_err(|_| "assertion segment is not unpadded base64url".to_string())?,
        );
    }
    let header = object(&raw[0]).map_err(|e| format!("JOSE header: {e}"))?;
    if let Some(h) = REFUSED_HEADERS.iter().find(|h| header.contains_key(**h)) {
        return Err(format!("header parameter {h} is not allowed"));
    }
    let payload = object(&raw[1]).map_err(|e| format!("claims set: {e}"))?;
    Ok(ParsedJws {
        header,
        payload,
        signing_input: format!("{}.{}", parts[0], parts[1]).into_bytes(),
        signature: raw.pop().unwrap_or_default(),
    })
}

// ------------------------------------------------------------------------- keys

#[derive(Clone, Debug)]
enum KeyMaterial {
    /// Uncompressed SEC1 point (0x04 || x || y).
    Ec {
        point: Vec<u8>,
        p384: bool,
    },
    Ed25519(Vec<u8>),
    Rsa {
        n: Vec<u8>,
        e: Vec<u8>,
    },
}

/// A verification key from a registration's JWK Set.
#[derive(Clone, Debug)]
pub struct PublicKey {
    pub(crate) kid: Option<String>,
    alg: Option<String>,
    algs: &'static [&'static str],
    material: KeyMaterial,
    /// The JWK without private members.
    pub(crate) jwk: Map<String, Value>,
}

fn member(j: &Map<String, Value>, name: &str, size: Option<usize>) -> Result<Vec<u8>, String> {
    let v = j
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("JWK member {name} missing"))?;
    let raw = b64::decode(v).map_err(|_| format!("JWK member {name} is not base64url"))?;
    if let Some(n) = size {
        if raw.len() != n {
            return Err(format!("JWK member {name} has the wrong length"));
        }
    }
    Ok(raw)
}

fn bit_length(bytes: &[u8]) -> usize {
    match bytes.iter().position(|b| *b != 0) {
        None => 0,
        Some(i) => (bytes.len() - i - 1) * 8 + (8 - bytes[i].leading_zeros() as usize),
    }
}

/// ECDH with an ephemeral key fails for points that are not on the curve: a cheap,
/// constant validation `ring` offers before any signature is checked.
fn ec_point_valid(point: &[u8], p384: bool) -> bool {
    use ring::agreement;
    let rng = ring::rand::SystemRandom::new();
    let alg = if p384 {
        &agreement::ECDH_P384
    } else {
        &agreement::ECDH_P256
    };
    let Ok(mine) = agreement::EphemeralPrivateKey::generate(alg, &rng) else {
        return false;
    };
    let peer = agreement::UnparsedPublicKey::new(alg, point);
    agreement::agree_ephemeral(mine, &peer, |_| ()).is_ok()
}

impl PublicKey {
    /// Build a verification key from a JWK; errors if it is unusable.
    pub fn from_jwk(jwk: &Value) -> Result<PublicKey, String> {
        let j = jwk.as_object().ok_or("JWK is not an object")?;
        let kid = match j.get("kid") {
            None => None,
            Some(Value::String(s)) => Some(s.clone()),
            Some(_) => return Err("kid is not a string".into()),
        };
        let alg = match j.get("alg") {
            None => None,
            Some(Value::String(s)) => Some(s.clone()),
            Some(_) => return Err("alg is not a string".into()),
        };
        if let Some(u) = j.get("use") {
            if u != "sig" {
                return Err("key is not a signature key".into());
            }
        }
        if let Some(ops) = j.get("key_ops") {
            let ok = ops
                .as_array()
                .is_some_and(|a| a.iter().any(|o| o == "verify"));
            if !ok {
                return Err("key_ops does not allow verify".into());
            }
        }
        let (material, algs): (KeyMaterial, &'static [&'static str]) =
            match j.get("kty").and_then(Value::as_str) {
                Some("EC") => {
                    let (size, p384, algs): (usize, bool, &'static [&'static str]) =
                        match j.get("crv").and_then(Value::as_str) {
                            Some("P-256") => (32, false, &["ES256"]),
                            Some("P-384") => (48, true, &["ES384"]),
                            _ => return Err("unsupported curve".into()),
                        };
                    let mut point = vec![4u8];
                    point.extend(member(j, "x", Some(size))?);
                    point.extend(member(j, "y", Some(size))?);
                    if !ec_point_valid(&point, p384) {
                        return Err("EC point is not on the curve".into());
                    }
                    (KeyMaterial::Ec { point, p384 }, algs)
                }
                Some("OKP") => {
                    if j.get("crv").and_then(Value::as_str) != Some("Ed25519") {
                        return Err("unsupported OKP curve".into());
                    }
                    (KeyMaterial::Ed25519(member(j, "x", Some(32))?), &["EdDSA"])
                }
                Some("RSA") => {
                    // Read n and e by value: drop leading zero bytes (ring wants the minimal encoding).
                    let strip = |v: Vec<u8>| -> Vec<u8> {
                        let i = v
                            .iter()
                            .position(|b| *b != 0)
                            .unwrap_or(v.len().saturating_sub(1));
                        v[i..].to_vec()
                    };
                    let n = strip(member(j, "n", None)?);
                    if !(2048..=4096).contains(&bit_length(&n)) {
                        return Err("RSA keys must be 2048 to 4096 bits".into());
                    }
                    let e = strip(member(j, "e", None)?);
                    if e.last().is_none_or(|b| b & 1 == 0)
                        || (e.len() == 1 && e[0] < 3)
                        || bit_length(&e) > 31
                    {
                        return Err("RSA exponent must be odd, at least 3 and below 2^31".into());
                    }
                    (KeyMaterial::Rsa { n, e }, &["RS256", "PS256"])
                }
                _ => return Err("unsupported kty".into()),
            };
        let public = j
            .iter()
            .filter(|(k, _)| !PRIVATE_MEMBERS.contains(&k.as_str()))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        Ok(PublicKey {
            kid,
            alg,
            algs,
            material,
            jwk: public,
        })
    }

    /// The key's `kid`.
    pub fn kid(&self) -> Option<&str> {
        self.kid.as_deref()
    }

    pub(crate) fn fits(&self, alg: &str) -> bool {
        if let Some(a) = &self.alg {
            if a != alg {
                return false;
            }
        }
        self.algs.contains(&alg)
    }

    pub(crate) fn verify(&self, alg: &str, input: &[u8], sig: &[u8]) -> bool {
        match (&self.material, alg) {
            (KeyMaterial::Ec { point, p384: false }, "ES256") => {
                sig.len() == 64
                    && UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, point)
                        .verify(input, sig)
                        .is_ok()
            }
            (KeyMaterial::Ec { point, p384: true }, "ES384") => {
                sig.len() == 96
                    && UnparsedPublicKey::new(&signature::ECDSA_P384_SHA384_FIXED, point)
                        .verify(input, sig)
                        .is_ok()
            }
            (KeyMaterial::Ed25519(x), "EdDSA") => {
                sig.len() == 64
                    && UnparsedPublicKey::new(&signature::ED25519, x)
                        .verify(input, sig)
                        .is_ok()
            }
            (KeyMaterial::Rsa { n, e }, "RS256") => signature::RsaPublicKeyComponents { n, e }
                .verify(&signature::RSA_PKCS1_2048_8192_SHA256, input, sig)
                .is_ok(),
            (KeyMaterial::Rsa { n, e }, "PS256") => signature::RsaPublicKeyComponents { n, e }
                .verify(&signature::RSA_PSS_2048_8192_SHA256, input, sig)
                .is_ok(),
            _ => false,
        }
    }
}

/// Parse a JWK Set: unusable keys are skipped; a malformed set is an error.
pub fn parse_jwks(doc: &Value) -> Result<Vec<PublicKey>, String> {
    let keys = doc
        .get("keys")
        .and_then(Value::as_array)
        .ok_or("not a JWK Set")?;
    Ok(keys
        .iter()
        .filter_map(|k| PublicKey::from_jwk(k).ok())
        .collect())
}

// ------------------------------------------------------------------------- signing

enum SignerKind {
    Ecdsa(signature::EcdsaKeyPair),
    Ed25519(signature::Ed25519KeyPair),
    Rsa(signature::RsaKeyPair, bool),
}

/// A private key used to sign Workload Authorization Grants.
pub struct SigningKey {
    kind: SignerKind,
    alg: &'static str,
    kid: Option<String>,
    public: Map<String, Value>,
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKey")
            .field("alg", &self.alg)
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

fn static_alg(alg: &str) -> Option<&'static str> {
    SUPPORTED_ALGS.iter().copied().find(|a| *a == alg)
}

impl SigningKey {
    /// The algorithm this key signs with.
    pub fn alg(&self) -> &str {
        self.alg
    }

    /// The key id put in the header, if any.
    pub fn kid(&self) -> Option<&str> {
        self.kid.as_deref()
    }

    /// Generate a fresh ES256, ES384 or EdDSA key (RSA generation is not offered).
    pub fn generate(alg: &str, kid: Option<&str>) -> Result<SigningKey, String> {
        let rng = ring::rand::SystemRandom::new();
        let (kind, public) = match alg {
            "ES256" | "ES384" => {
                let (a, crv, size) = if alg == "ES256" {
                    (&signature::ECDSA_P256_SHA256_FIXED_SIGNING, "P-256", 32)
                } else {
                    (&signature::ECDSA_P384_SHA384_FIXED_SIGNING, "P-384", 48)
                };
                let pkcs8 = signature::EcdsaKeyPair::generate_pkcs8(a, &rng)
                    .map_err(|_| "key generation failed")?;
                let kp = signature::EcdsaKeyPair::from_pkcs8(a, pkcs8.as_ref(), &rng)
                    .map_err(|_| "key generation failed")?;
                let pt = kp.public_key().as_ref().to_vec();
                let mut m = Map::new();
                m.insert("kty".into(), "EC".into());
                m.insert("crv".into(), crv.into());
                m.insert("x".into(), b64::encode(&pt[1..1 + size]).into());
                m.insert("y".into(), b64::encode(&pt[1 + size..]).into());
                (SignerKind::Ecdsa(kp), m)
            }
            "EdDSA" => {
                let pkcs8 = signature::Ed25519KeyPair::generate_pkcs8(&rng)
                    .map_err(|_| "key generation failed")?;
                let kp = signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
                    .map_err(|_| "key generation failed")?;
                let mut m = Map::new();
                m.insert("kty".into(), "OKP".into());
                m.insert("crv".into(), "Ed25519".into());
                m.insert("x".into(), b64::encode(kp.public_key().as_ref()).into());
                (SignerKind::Ed25519(kp), m)
            }
            _ => return Err(format!("cannot generate {alg} keys")),
        };
        let kid = match kid {
            Some(k) => k.to_string(),
            None => {
                let mut b = [0u8; 9];
                ring::rand::SecureRandom::fill(&rng, &mut b).map_err(|_| "rng failure")?;
                b64::encode(&b)
            }
        };
        Ok(SigningKey {
            kind,
            alg: static_alg(alg).unwrap_or("ES256"),
            kid: Some(kid),
            public,
        })
    }

    /// Load a private JWK (EC P-256/P-384, OKP Ed25519 or RSA). `alg` defaults to the JWK's.
    pub fn from_jwk(jwk: &Value, alg: Option<&str>) -> Result<SigningKey, String> {
        let j = jwk.as_object().ok_or("JWK is not an object")?;
        let public_key = PublicKey::from_jwk(&Value::Object(
            j.iter()
                .filter(|(k, _)| !PRIVATE_MEMBERS.contains(&k.as_str()))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        ))?;
        let alg = alg
            .or_else(|| j.get("alg").and_then(Value::as_str))
            .or(public_key.algs.first().copied())
            .ok_or("no algorithm")?;
        let alg = static_alg(alg).ok_or_else(|| format!("unsupported algorithm {alg}"))?;
        if !public_key.algs.contains(&alg) {
            return Err(format!("key cannot sign {alg}"));
        }
        let rng = ring::rand::SystemRandom::new();
        let kind = match &public_key.material {
            KeyMaterial::Ec { point, p384 } => {
                let a = if *p384 {
                    &signature::ECDSA_P384_SHA384_FIXED_SIGNING
                } else {
                    &signature::ECDSA_P256_SHA256_FIXED_SIGNING
                };
                let d = member(j, "d", Some(if *p384 { 48 } else { 32 }))?;
                SignerKind::Ecdsa(
                    signature::EcdsaKeyPair::from_private_key_and_public_key(a, &d, point, &rng)
                        .map_err(|_| "invalid EC private key")?,
                )
            }
            KeyMaterial::Ed25519(x) => {
                let d = member(j, "d", Some(32))?;
                SignerKind::Ed25519(
                    signature::Ed25519KeyPair::from_seed_and_public_key(&d, x)
                        .map_err(|_| "invalid Ed25519 private key")?,
                )
            }
            KeyMaterial::Rsa { n, e } => {
                let comps = ring::rsa::KeyPairComponents {
                    public_key: ring::rsa::PublicKeyComponents {
                        n: n.clone(),
                        e: e.clone(),
                    },
                    d: member(j, "d", None)?,
                    p: member(j, "p", None)?,
                    q: member(j, "q", None)?,
                    dP: member(j, "dp", None)?,
                    dQ: member(j, "dq", None)?,
                    qInv: member(j, "qi", None)?,
                };
                let kp = signature::RsaKeyPair::from_components(&comps)
                    .map_err(|_| "invalid RSA private key")?;
                SignerKind::Rsa(kp, alg == "PS256")
            }
        };
        let mut public = Map::new();
        for k in ["kty", "crv", "x", "y", "n", "e"] {
            if let Some(v) = public_key.jwk.get(k) {
                public.insert(k.into(), v.clone());
            }
        }
        Ok(SigningKey {
            kind,
            alg,
            kid: public_key.kid.clone(),
            public,
        })
    }

    /// The public JWK to publish in the issuer's JWK Set.
    pub fn public_jwk(&self) -> Value {
        let mut m = self.public.clone();
        m.insert("use".into(), "sig".into());
        m.insert("alg".into(), self.alg.into());
        if let Some(k) = &self.kid {
            m.insert("kid".into(), k.clone().into());
        }
        Value::Object(m)
    }

    pub(crate) fn sign(&self, input: &[u8]) -> Result<Vec<u8>, String> {
        let rng = ring::rand::SystemRandom::new();
        match &self.kind {
            SignerKind::Ecdsa(kp) => kp
                .sign(&rng, input)
                .map(|s| s.as_ref().to_vec())
                .map_err(|_| "signing failed".into()),
            SignerKind::Ed25519(kp) => Ok(kp.sign(input).as_ref().to_vec()),
            SignerKind::Rsa(kp, pss) => {
                let mut sig = vec![0u8; kp.public().modulus_len()];
                let enc: &'static dyn signature::RsaEncoding = if *pss {
                    &signature::RSA_PSS_SHA256
                } else {
                    &signature::RSA_PKCS1_SHA256
                };
                kp.sign(enc, &rng, input, &mut sig)
                    .map_err(|_| "signing failed")?;
                Ok(sig)
            }
        }
    }
}

pub(crate) fn encode_compact(
    header: &Value,
    payload: &Value,
    key: &SigningKey,
) -> Result<String, String> {
    let h = b64::encode(
        serde_json::to_string(header)
            .map_err(|e| e.to_string())?
            .as_bytes(),
    );
    let p = b64::encode(
        serde_json::to_string(payload)
            .map_err(|e| e.to_string())?
            .as_bytes(),
    );
    let sig = key.sign(format!("{h}.{p}").as_bytes())?;
    Ok(format!("{h}.{p}.{}", b64::encode(&sig)))
}
