//! Runs every entry in spec/vectors/idjag.json against oauth_wag::idjag.

use oauth_wag::idjag::*;
use oauth_wag::*;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

fn spec(path: &str) -> Value {
    let p = format!("{}/../spec/{path}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

struct FakeHttp {
    routes: serde_json::Map<String, Value>,
    calls: Mutex<HashMap<String, usize>>,
}

impl Fetcher for FakeHttp {
    fn get<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<HttpResponse, String>> {
        Box::pin(async move {
            let n = {
                let mut c = self.calls.lock().unwrap();
                let e = c.entry(url.to_string()).or_insert(0);
                *e += 1;
                *e
            };
            let seq = self
                .routes
                .get(url)
                .and_then(Value::as_array)
                .ok_or_else(|| format!("unexpected fetch {url}"))?;
            let r = &seq[n.min(seq.len()) - 1];
            let body = match (r.get("json"), r.get("body")) {
                (Some(j), _) => serde_json::to_vec(j).unwrap(),
                (None, Some(b)) => b.as_str().unwrap_or("").as_bytes().to_vec(),
                _ => Vec::new(),
            };
            Ok(HttpResponse {
                status: r["status"].as_u64().unwrap() as u16,
                body,
            })
        })
    }
}

struct FailingStore;
impl ReplayStore for FailingStore {
    fn insert_if_absent<'a>(&'a self, _k: &'a str, _t: u64) -> BoxFuture<'a, Result<bool, String>> {
        Box::pin(async { Err("down".to_string()) })
    }
}

fn build(case: &Value) -> Result<IdJagVerifier, ConfigError> {
    let http = Arc::new(FakeHttp {
        routes: case["http"].as_object().cloned().unwrap_or_default(),
        calls: Mutex::new(HashMap::new()),
    });
    let store: Arc<dyn ReplayStore> = if case.get("replay_store").is_some() {
        Arc::new(FailingStore)
    } else {
        Arc::new(MemoryReplayStore::default())
    };
    let cfg = IdJagVerifierConfig::from_json(&case["verifier"])?;
    let mut b = IdJagVerifier::builder(cfg)
        .fetcher(http)
        .replay_store(store);
    for r in case["registrations"].as_array().unwrap() {
        b = b.registration_json(r);
    }
    b.build()
}

#[derive(Clone, Copy, Debug)]
enum Mode {
    Verify,
    CheckConsume,
}

fn compare(i: usize, exp: &Value, out: Result<IdJagGrant, WagError>) -> Result<(), String> {
    let reasons = &spec("vectors/idjag.json")["reasons"];
    match (exp["ok"].as_bool().unwrap(), out) {
        (true, Ok(g)) => {
            let u = &exp["user"];
            if g.user.issuer != u["issuer"]
                || g.user.subject != u["subject"]
                || g.user.tenant.as_deref() != u["tenant"].as_str()
            {
                return Err(format!("step {i}: user {:?}", g.user));
            }
            if g.client_id != exp["client_id"] || g.scope != exp["scope"] {
                return Err(format!(
                    "step {i}: client {} scope {:?}",
                    g.client_id, g.scope
                ));
            }
            if Value::from(g.resources.clone()) != exp["resources"] {
                return Err(format!("step {i}: resources {:?}", g.resources));
            }
            if g.email.as_deref() != exp.get("email").and_then(Value::as_str)
                || g.email_verified != exp.get("email_verified").and_then(Value::as_bool)
                || g.aud_sub.as_deref() != exp.get("aud_sub").and_then(Value::as_str)
            {
                return Err(format!(
                    "step {i}: email {:?} {:?} aud_sub {:?}",
                    g.email, g.email_verified, g.aud_sub
                ));
            }
            for (k, v) in exp
                .get("claims")
                .and_then(Value::as_object)
                .into_iter()
                .flatten()
            {
                if g.claims.get(k) != Some(v) {
                    return Err(format!("step {i}: claim {k}"));
                }
            }
            Ok(())
        }
        (true, Err(e)) => Err(format!("step {i}: refused {e}")),
        (false, Ok(_)) => Err(format!("step {i}: accepted, expected {}", exp["reason"])),
        (false, Err(e)) => {
            let actor = &reasons[exp["reason"].as_str().unwrap()]["actor"];
            if e.reason.as_str() != exp["reason"]
                || e.error() != exp["error"]
                || e.actor().as_str() != actor
            {
                return Err(format!(
                    "step {i}: {} {} {} ({}), expected {} {} {}",
                    e.reason.as_str(),
                    e.error(),
                    e.actor().as_str(),
                    e.detail,
                    exp["reason"],
                    exp["error"],
                    actor
                ));
            }
            Ok(())
        }
    }
}

async fn run_case(case: &Value, mode: Mode) -> Result<(), String> {
    let built = build(case);
    if let Some(code) = case.get("expect_config_error").and_then(Value::as_str) {
        return match built {
            Err(e) if e.code.as_str() == code => Ok(()),
            Err(e) => Err(format!("config error {e}, expected {code}")),
            Ok(_) => Err(format!("built, expected config error {code}")),
        };
    }
    let v = built.map_err(|e| format!("unexpected config error {e}"))?;
    for (i, step) in case["steps"].as_array().unwrap().iter().enumerate() {
        let r = &step["request"];
        let req = IdJagRequest {
            client_id: r["client_id"].as_str(),
            resource: r.get("resource").and_then(Value::as_str),
            scope: r.get("scope").and_then(Value::as_str),
            actor_token: r
                .get("actor_token")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            dpop: r.get("dpop").and_then(Value::as_bool).unwrap_or(false),
            now: step["now"].as_f64(),
        };
        let assertion = r["assertion"].as_str().unwrap();
        let out = match mode {
            Mode::Verify => v.verify(assertion, &req).await,
            Mode::CheckConsume => match v.check(assertion, &req).await {
                Ok(g) => v.consume(&g, req.now).await.map(|_| g),
                Err(e) => Err(e),
            },
        };
        compare(i, &step["expect"], out)?;
    }
    Ok(())
}

#[tokio::test]
async fn idjag_vectors() {
    let v = spec("vectors/idjag.json");
    let mut failures = Vec::new();
    let mut n = 0;
    for mode in [Mode::Verify, Mode::CheckConsume] {
        for case in v["cases"].as_array().unwrap() {
            n += 1;
            if let Err(e) = run_case(case, mode).await {
                failures.push(format!("{} ({mode:?}): {e}", case["id"].as_str().unwrap()));
            }
        }
    }
    assert!(n > 0);
    assert!(
        failures.is_empty(),
        "{} failing cases:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn idjag_reason_table_matches() {
    let v = spec("vectors/idjag.json");
    let reasons = v["reasons"].as_object().unwrap();
    for (name, e) in reasons {
        let r = Reason::IDJAG
            .iter()
            .find(|r| r.as_str() == name)
            .unwrap_or_else(|| panic!("{name} missing from Reason::IDJAG"));
        let (error, actor) = r.mapping(Profile::IdJag).unwrap();
        assert_eq!(e["error"], error, "{name}");
        assert_eq!(e["actor"], actor.as_str(), "{name}");
    }
    // user_unknown is raised by applications, not by the verifier.
    for r in Reason::IDJAG {
        assert!(reasons.contains_key(r.as_str()) || *r == Reason::UserUnknown);
    }
    let config: Vec<&str> = v["config_errors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap())
        .collect();
    assert!(!config.is_empty());
}

#[test]
fn dispatch_vectors() {
    let v = spec("vectors/idjag.json");
    for c in v["dispatch"].as_array().unwrap() {
        let want = match c["expect"].as_str().unwrap() {
            "wag" => Dispatch::Wag,
            "idjag" => Dispatch::IdJag,
            _ => Dispatch::None,
        };
        assert_eq!(
            dispatch(c["assertion"].as_str().unwrap()),
            want,
            "{}",
            c["id"]
        );
    }
}

fn b64url(s: &str) -> Vec<u8> {
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let (mut out, mut buf, mut bits) = (Vec::new(), 0u32, 0);
    for c in s.bytes() {
        buf = (buf << 6) | alphabet.iter().position(|&a| a == c).unwrap() as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    out
}

fn decode(seg: &str) -> Value {
    serde_json::from_slice(&b64url(seg)).unwrap()
}

#[tokio::test]
async fn sign_vectors() {
    let v = spec("vectors/idjag.json");
    let keys: HashMap<String, Value> = spec("keys/test-keys.json")["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| (k["kid"].as_str().unwrap().to_string(), k.clone()))
        .collect();
    for case in v["sign"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let inp = &case["input"];
        let jwk = &keys[inp["key"].as_str().unwrap()];
        let key = SigningKey::from_jwk(jwk, None).unwrap();
        let s = |k: &str| inp.get(k).and_then(Value::as_str).map(str::to_string);
        let opts = IdJagSignOptions {
            issuer: s("issuer").unwrap(),
            subject: s("subject").unwrap(),
            audience: s("audience").unwrap(),
            audience_as_array: false,
            client_id: s("client_id").unwrap(),
            ttl: inp.get("ttl").and_then(Value::as_i64),
            now: inp.get("now").and_then(Value::as_i64),
            jti: s("jti"),
            scope: s("scope"),
            resource: match inp.get("resource") {
                None => Vec::new(),
                Some(Value::String(r)) => vec![r.clone()],
                Some(Value::Array(a)) => a.iter().map(|x| x.as_str().unwrap().into()).collect(),
                Some(other) => panic!("{id}: resource {other}"),
            },
            tenant: s("tenant"),
            aud_tenant: s("aud_tenant"),
            email: s("email"),
            claims: inp
                .get("claims")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default(),
        };
        let out = sign_idjag(&key, &opts);
        if case["expect"].get("error").is_some() {
            assert!(out.is_err(), "{id}: expected invalid_argument");
            continue;
        }
        let token = out.unwrap_or_else(|e| panic!("{id}: {e}"));
        let got: Vec<&str> = token.split('.').collect();
        let want: Vec<&str> = case["expect"]["token"]
            .as_str()
            .unwrap()
            .split('.')
            .collect();
        // Header and payload compared as JSON objects (member order is not part of the
        // contract; serde_json orders members by name), the signature by verifying it.
        assert_eq!(decode(got[0]), decode(want[0]), "{id} header");
        assert_eq!(decode(got[1]), decode(want[1]), "{id} payload");
        let verifier = IdJagVerifier::builder(IdJagVerifierConfig {
            max_lifetime: 3600,
            ..IdJagVerifierConfig::new(opts.audience.clone(), {
                let mut r = opts.resource.clone();
                r.push("https://unused.example/r".into());
                r
            })
        })
        .registration({
            let r = IdJagRegistration::new(
                "r",
                opts.issuer.clone(),
                KeySourceConfig::Jwks(serde_json::json!({"keys": [key.public_jwk()]})),
                IdJagPolicy::default(),
            )
            .with_algorithms(&[key.alg()]);
            match &opts.tenant {
                Some(t) => r.with_tenant(t.clone()),
                None => r,
            }
        })
        .build()
        .unwrap_or_else(|e| panic!("{id}: {e}"));
        verifier
            .verify(
                &token,
                &IdJagRequest {
                    client_id: Some(&opts.client_id),
                    now: inp["now"].as_f64(),
                    ..Default::default()
                },
            )
            .await
            .unwrap_or_else(|e| panic!("{id}: {e}"));
    }
}

#[test]
fn metadata_vectors() {
    let v = spec("vectors/idjag.json");
    for case in v["metadata"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let i = &case["input"];
        let profiles: Vec<&str> = i["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p.as_str().unwrap())
            .collect();
        let out = authorization_server_metadata_for(
            i["issuer"].as_str().unwrap(),
            i["token_endpoint"].as_str().unwrap(),
            i.get("base").and_then(Value::as_object),
            &profiles,
            i.get("cimd").and_then(Value::as_bool).unwrap_or(false),
        );
        if case["expect"].get("error").is_some() {
            assert!(out.is_err(), "{id}");
        } else {
            assert_eq!(out.unwrap(), case["expect"], "{id}");
        }
    }
}

#[tokio::test]
async fn replay_key_is_the_wag_key() {
    let v = spec("vectors/idjag.json");
    let cases = v["cases"].as_array().unwrap();
    for (id, claim, tenant) in [
        ("accept-multi-tenant", Some("tenant"), Some("t-acme")),
        ("accept-rs256", None, None),
    ] {
        let case = cases.iter().find(|c| c["id"] == id).unwrap();
        let verifier = build(case).unwrap();
        let step = &case["steps"][0];
        let g = verifier
            .check(
                step["request"]["assertion"].as_str().unwrap(),
                &IdJagRequest {
                    client_id: step["request"]["client_id"].as_str(),
                    now: step["now"].as_f64(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            idjag_replay_key(&g),
            replay_key(&g.user.issuer, claim, tenant, &g.jti)
        );
    }
}
