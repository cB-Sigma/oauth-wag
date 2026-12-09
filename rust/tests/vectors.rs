//! Runs every case in spec/vectors against the Rust implementation.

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
            let body = if let Some(j) = r.get("json") {
                serde_json::to_vec(j).unwrap()
            } else {
                r.get("body")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .as_bytes()
                    .to_vec()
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

#[tokio::test]
async fn reason_table_matches() {
    let v = spec("vectors/verify.json");
    let reasons = v["reasons"].as_object().unwrap();
    assert_eq!(reasons.len(), Reason::ALL.len());
    for r in Reason::ALL {
        let e = &reasons[r.as_str()];
        assert_eq!(e["error"], r.oauth_error(), "{}", r.as_str());
        assert_eq!(e["actor"], r.actor().as_str(), "{}", r.as_str());
    }
}

#[tokio::test]
async fn replay_keys() {
    let v = spec("vectors/verify.json");
    for k in v["replay_keys"].as_array().unwrap() {
        let key = replay_key(
            k["issuer"].as_str().unwrap(),
            k["tenant_claim"].as_str(),
            k["tenant_value"].as_str(),
            k["jti"].as_str().unwrap(),
        );
        assert_eq!(key, k["key"].as_str().unwrap());
    }
}

#[tokio::test]
async fn verify_vectors() {
    let v = spec("vectors/verify.json");
    let mut failures = Vec::new();
    for case in v["cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        if let Err(e) = run_case(case).await {
            failures.push(format!("{id}: {e}"));
        }
    }
    assert!(
        failures.is_empty(),
        "{} failing cases:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

async fn run_case(case: &Value) -> Result<(), String> {
    let http = Arc::new(FakeHttp {
        routes: case["http"].as_object().cloned().unwrap_or_default(),
        calls: Mutex::new(HashMap::new()),
    });
    let store: Arc<dyn ReplayStore> = if case.get("replay_store").is_some() {
        Arc::new(FailingStore)
    } else {
        Arc::new(MemoryReplayStore::default())
    };
    let built = VerifierConfig::from_json(&case["verifier"]).and_then(|cfg| {
        let mut b = Verifier::builder(cfg)
            .fetcher(http.clone())
            .replay_store(store);
        for r in case["registrations"].as_array().unwrap() {
            b = b.registration_json(r);
        }
        b.build()
    });
    if let Some(code) = case.get("expect_config_error").and_then(Value::as_str) {
        return match built {
            Err(e) if e.code.as_str() == code => Ok(()),
            Err(e) => Err(format!(
                "config error {} ({}), expected {code}",
                e.code.as_str(),
                e.detail
            )),
            Ok(_) => Err(format!("built, expected config error {code}")),
        };
    }
    let verifier = built.map_err(|e| format!("unexpected config error {e}"))?;
    for (i, step) in case["steps"].as_array().unwrap().iter().enumerate() {
        let req = &step["request"];
        let out = verifier
            .verify(
                req["assertion"].as_str().unwrap(),
                VerifyRequest {
                    resource: req["resource"].as_str(),
                    scope: req["scope"].as_str(),
                    now: step["now"].as_f64(),
                },
            )
            .await;
        let exp = &step["expect"];
        match (exp["ok"].as_bool().unwrap(), out) {
            (true, Ok(g)) => {
                let a = &exp["agent"];
                if g.agent.issuer != a["issuer"]
                    || g.agent.subject != a["subject"]
                    || g.agent.tenant.as_deref() != a["tenant"].as_str()
                {
                    return Err(format!("step {i}: agent {:?}", g.agent));
                }
                if g.scope != exp["scope"] {
                    return Err(format!(
                        "step {i}: scope {:?}, expected {}",
                        g.scope, exp["scope"]
                    ));
                }
                if let Some(cl) = exp.get("claims").and_then(Value::as_object) {
                    for (k, val) in cl {
                        if g.claims.get(k) != Some(val) {
                            return Err(format!("step {i}: claim {k}"));
                        }
                    }
                }
            }
            (true, Err(e)) => return Err(format!("step {i}: refused {e}")),
            (false, Ok(_)) => {
                return Err(format!("step {i}: accepted, expected {}", exp["reason"]))
            }
            (false, Err(e)) => {
                if e.reason.as_str() != exp["reason"] || e.error() != exp["error"] {
                    return Err(format!(
                        "step {i}: {} ({}), expected {}",
                        e.reason.as_str(),
                        e.detail,
                        exp["reason"]
                    ));
                }
            }
        }
    }
    if let Some(f) = case.get("expect_fetches").and_then(Value::as_object) {
        let calls = http.calls.lock().unwrap();
        for (url, n) in f {
            let got = calls.get(url).copied().unwrap_or(0);
            if got as u64 != n.as_u64().unwrap() {
                return Err(format!("{url}: {got} fetches, expected {n}"));
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn sign_vectors() {
    let v = spec("vectors/sign.json");
    let keys: HashMap<String, Value> = spec("keys/test-keys.json")["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| (k["kid"].as_str().unwrap().to_string(), k.clone()))
        .collect();
    for case in v["cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let inp = &case["input"];
        let key = SigningKey::from_jwk(&keys[inp["key"].as_str().unwrap()], None).unwrap();
        let aud = &inp["audience"];
        let opts = SignOptions {
            issuer: inp["issuer"].as_str().unwrap().into(),
            subject: inp["subject"].as_str().unwrap().into(),
            audience: match aud {
                Value::String(s) => s.clone(),
                Value::Array(a) if a.len() == 1 => a[0].as_str().unwrap().into(),
                _ => String::new(), // more than one value: not expressible, refused below
            },
            audience_as_array: aud.is_array(),
            ttl: inp.get("ttl").and_then(Value::as_i64),
            now: inp["now"].as_i64(),
            jti: inp.get("jti").and_then(Value::as_str).map(str::to_string),
            scope: inp.get("scope").and_then(Value::as_str).map(str::to_string),
            nickname: inp
                .get("nickname")
                .and_then(Value::as_str)
                .map(str::to_string),
            claims: inp
                .get("claims")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default(),
        };
        let out = sign(&key, &opts);
        if case["expect"].get("error").is_some() {
            assert!(out.is_err(), "{id}: expected an error");
            continue;
        }
        let token = out.unwrap_or_else(|e| panic!("{id}: {e}"));
        let parts: Vec<&str> = token.split('.').collect();
        let dec = |s: &str| -> Value {
            use std::io::Read;
            let _ = std::io::empty().read(&mut []);
            let bytes = base64url(s);
            serde_json::from_slice(&bytes).unwrap()
        };
        assert_eq!(dec(parts[0]), case["expect"]["header"], "{id} header");
        let mut payload = dec(parts[1]);
        if case["expect"].get("jti_generated").is_some() {
            let jti = payload.as_object_mut().unwrap().remove("jti").unwrap();
            assert!(jti.as_str().unwrap().len() >= 22, "{id}");
        }
        assert_eq!(payload, case["expect"]["payload"], "{id} payload");
        // the signature verifies under the public key
        let verifier = Verifier::builder(VerifierConfig {
            max_lifetime: 3600,
            ..VerifierConfig::new(opts.audience.clone())
        })
        .registration(
            Registration::new(
                "r",
                opts.issuer.clone(),
                KeySourceConfig::Jwks(serde_json::json!({"keys": [key.public_jwk()]})),
                Policy {
                    subjects: Some(vec![opts.subject.clone()]),
                    scopes: opts
                        .scope
                        .as_ref()
                        .map(|s| s.split(' ').map(str::to_string).collect()),
                    ..Default::default()
                },
            )
            .with_algorithms(&[key.alg()]),
        )
        .build()
        .unwrap();
        verifier
            .verify(
                &token,
                VerifyRequest {
                    now: inp["now"].as_f64(),
                    ..Default::default()
                },
            )
            .await
            .unwrap_or_else(|e| panic!("{id}: {e}"));
    }
}

fn base64url(s: &str) -> Vec<u8> {
    let mut t = s.replace('-', "+").replace('_', "/");
    while !t.len().is_multiple_of(4) {
        t.push('=');
    }
    // minimal standard base64 decoder for tests
    let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let mut buf = 0u32;
    let mut bits = 0;
    for c in t.chars() {
        if c == '=' {
            break;
        }
        buf = (buf << 6) | alphabet.find(c).unwrap() as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    out
}

#[tokio::test]
async fn metadata_vectors() {
    let v = spec("vectors/metadata.json");
    for case in v["cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let i = &case["input"];
        let out = if case["kind"] == "authorization_server" {
            authorization_server_metadata(
                i["issuer"].as_str().unwrap(),
                i["token_endpoint"].as_str().unwrap(),
                i.get("base").and_then(Value::as_object),
            )
        } else {
            let servers: Vec<&str> = i["authorization_servers"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| s.as_str().unwrap())
                .collect();
            let scopes: Option<Vec<&str>> = i
                .get("scopes_supported")
                .and_then(Value::as_array)
                .map(|a| a.iter().map(|s| s.as_str().unwrap()).collect());
            protected_resource_metadata(
                i["resource"].as_str().unwrap(),
                &servers,
                scopes.as_deref(),
                i.get("resource_name").and_then(Value::as_str),
            )
        };
        if case["expect"].get("error").is_some() {
            assert!(out.is_err(), "{id}");
        } else {
            assert_eq!(out.unwrap(), case["expect"], "{id}");
        }
    }
}
