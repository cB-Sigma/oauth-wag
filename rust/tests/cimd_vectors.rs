//! Runs every entry in spec/vectors/cimd.json against oauth_wag::cimd.

use oauth_wag::cimd::*;
use oauth_wag::*;
use serde_json::Value;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

fn spec(path: &str) -> Value {
    let p = format!("{}/../spec/{path}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

struct FakeHttp {
    routes: serde_json::Map<String, Value>,
    calls: Mutex<HashMap<String, usize>>,
}

impl MetadataFetcher for FakeHttp {
    fn fetch<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<MetadataResponse, FetchError>> {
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
                .ok_or_else(|| FetchError::Refused(format!("unexpected fetch {url}")))?;
            let r = &seq[n.min(seq.len()) - 1];
            let body = match (r.get("json"), r.get("body")) {
                (Some(j), _) => serde_json::to_vec(j).unwrap(),
                (None, Some(b)) => b.as_str().unwrap_or("").as_bytes().to_vec(),
                _ => Vec::new(),
            };
            let headers = r
                .get("headers")
                .and_then(Value::as_object)
                .map(|h| {
                    h.iter()
                        .map(|(k, v)| (k.to_ascii_lowercase(), v.as_str().unwrap().to_string()))
                        .collect()
                })
                .unwrap_or_default();
            Ok(MetadataResponse {
                status: r["status"].as_u64().unwrap() as u16,
                headers,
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

fn settings_of(entry: &Value, default: &CimdSettings) -> CimdSettings {
    match entry.get("settings") {
        Some(s) => CimdSettings::from_json(s).unwrap(),
        None => default.clone(),
    }
}

fn check_error(
    reasons: &Value,
    e: &WagError,
    reason: &str,
    error: Option<&str>,
) -> Result<(), String> {
    let want = &reasons[reason];
    let error = error.unwrap_or_else(|| want["error"].as_str().unwrap());
    if e.reason.as_str() != reason || e.error() != error || e.actor().as_str() != want["actor"] {
        return Err(format!(
            "{} {} {} ({}), expected {reason} {error} {}",
            e.reason.as_str(),
            e.error(),
            e.actor().as_str(),
            e.detail,
            want["actor"]
        ));
    }
    Ok(())
}

#[test]
fn reason_table_matches() {
    let v = spec("vectors/cimd.json");
    let reasons = v["reasons"].as_object().unwrap();
    assert_eq!(reasons.len(), Reason::CIMD.len());
    for r in Reason::CIMD {
        let (error, actor) = r.mapping(Profile::Cimd).unwrap();
        let e = &reasons[r.as_str()];
        assert_eq!(e["error"], error, "{}", r.as_str());
        assert_eq!(e["actor"], actor.as_str(), "{}", r.as_str());
    }
    assert_eq!(
        WagError::with_profile(Profile::Cimd, Reason::ClientMetadataUnavailable, "x").status_code(),
        503
    );
}

#[test]
fn default_settings_parse() {
    let v = spec("vectors/cimd.json");
    let s = CimdSettings::from_json(&v["default_settings"]).unwrap();
    let mut d = CimdSettings::new("https://as.example.com");
    d.token_endpoint = Some("https://as.example.com/token".into());
    assert_eq!(s, d);
}

#[test]
fn client_id_vectors() {
    let v = spec("vectors/cimd.json");
    let default = CimdSettings::from_json(&v["default_settings"]).unwrap();
    let mut failures = Vec::new();
    for c in v["client_id"].as_array().unwrap() {
        let url = c["url"].as_str().unwrap();
        let out = check_client_id(url, &settings_of(c, &default));
        let r = match (c["expect"].as_str().unwrap(), out) {
            ("ok", Ok(())) => Ok(()),
            ("ok", Err(e)) => Err(format!("refused {e}")),
            (want, Ok(())) => Err(format!("accepted, expected {want}")),
            (want, Err(e)) => check_error(&v["reasons"], &e, want, None),
        };
        if let Err(e) = r {
            failures.push(format!("{url}: {e}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn special_use_vectors() {
    let v = spec("vectors/cimd.json");
    let cases = v["special_use"].as_array().unwrap();
    assert!(!cases.is_empty());
    for c in cases {
        let ip: IpAddr = c["ip"].as_str().unwrap().parse().unwrap();
        assert_eq!(is_special_use(ip), c["special"].as_bool().unwrap(), "{ip}");
    }
}

#[test]
fn document_vectors() {
    let v = spec("vectors/cimd.json");
    let default = CimdSettings::from_json(&v["default_settings"]).unwrap();
    let mut failures = Vec::new();
    for c in v["documents"].as_array().unwrap() {
        let id = c["id"].as_str().unwrap();
        let exp = &c["expect"];
        let out = validate_document(
            c["client_id"].as_str().unwrap(),
            c["body"].as_str().unwrap().as_bytes(),
            &settings_of(c, &default),
        );
        let r = match (exp["ok"].as_bool().unwrap(), out) {
            (true, Ok(m)) => {
                let list = |k: &str| exp[k].clone();
                if m.client_id != exp["client_id"]
                    || m.auth_method.as_str() != exp["auth_method"]
                    || Value::from(m.grant_types.clone()) != list("grant_types")
                    || Value::from(m.response_types.clone()) != list("response_types")
                    || exp
                        .get("redirect_uris")
                        .is_some_and(|r| *r != Value::from(m.redirect_uris.clone()))
                    || exp
                        .get("jwks_uri")
                        .is_some_and(|u| u.as_str() != m.jwks_uri.as_deref())
                {
                    Err(format!("got {m:?}"))
                } else {
                    Ok(())
                }
            }
            (true, Err(e)) => Err(format!("refused {e}")),
            (false, Ok(_)) => Err(format!("accepted, expected {}", exp["reason"])),
            (false, Err(e)) => check_error(
                &v["reasons"],
                &e,
                exp["reason"].as_str().unwrap(),
                exp["error"].as_str(),
            ),
        };
        if let Err(e) = r {
            failures.push(format!("{id}: {e}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn redirect_uri_vectors() {
    let v = spec("vectors/cimd.json");
    for c in v["redirect_uris"].as_array().unwrap() {
        let registered: Vec<String> = c["redirect_uris"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap().to_string())
            .collect();
        let uri = c["uri"].as_str().unwrap();
        assert_eq!(
            matches_redirect_uri(&registered, uri),
            c["match"].as_bool().unwrap(),
            "{uri}"
        );
    }
}

#[test]
fn cache_vectors() {
    let v = spec("vectors/cimd.json");
    let default = CimdSettings::from_json(&v["default_settings"]).unwrap();
    for c in v["cache"].as_array().unwrap() {
        let headers: Vec<(String, String)> = c["headers"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
            .collect();
        assert_eq!(
            cache_ttl(headers.iter().map(|(k, v)| (k, v)), &default),
            c["ttl"].as_i64().unwrap(),
            "{}",
            c["description"]
        );
    }
}

#[test]
fn client_assertion_replay_key_vectors() {
    let v = spec("vectors/cimd.json");
    for k in v["client_assertion_replay_keys"].as_array().unwrap() {
        assert_eq!(
            client_assertion_replay_key(
                k["client_id"].as_str().unwrap(),
                k["jti"].as_str().unwrap()
            ),
            k["key"].as_str().unwrap()
        );
    }
}

#[derive(Clone, Copy, Debug)]
enum Mode {
    Authenticator,
    Function,
}

async fn run_assertion_case(v: &Value, case: &Value, mode: Mode) -> Result<(), String> {
    let http = Arc::new(FakeHttp {
        routes: case["http"].as_object().cloned().unwrap_or_default(),
        calls: Mutex::new(HashMap::new()),
    });
    let store: Arc<dyn ReplayStore> = if case.get("replay_store").is_some() {
        Arc::new(FailingStore)
    } else {
        Arc::new(MemoryReplayStore::default())
    };
    let settings = CimdSettings::from_json(&case["settings"]).map_err(|e| e.to_string())?;
    let metadata = ClientMetadata::from_json(&case["metadata"])?;
    let auth = ClientAuthenticator::new(settings.clone(), http.clone(), store.clone())
        .map_err(|e| e.to_string())?;
    for (i, step) in case["steps"].as_array().unwrap().iter().enumerate() {
        let f = &step["form"];
        let form = ClientAuthForm {
            client_id: f.get("client_id").and_then(Value::as_str),
            client_assertion_type: f.get("client_assertion_type").and_then(Value::as_str),
            client_assertion: f.get("client_assertion").and_then(Value::as_str),
            client_secret: f.get("client_secret").and_then(Value::as_str),
            authorization: f
                .get("authorization")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        };
        let now = step["now"].as_f64();
        let out = match mode {
            Mode::Authenticator => auth.authenticate(&form, &metadata, now).await,
            Mode::Function => {
                authenticate_client(
                    &form,
                    &metadata,
                    &settings,
                    http.as_ref(),
                    store.as_ref(),
                    now,
                )
                .await
            }
        };
        let exp = &step["expect"];
        match (exp["ok"].as_bool().unwrap(), out) {
            (true, Ok(c))
                if c.client_id == exp["client_id"] && exp["authenticated"] == c.authenticated => {}
            (true, Ok(c)) => return Err(format!("step {i}: got {c:?}")),
            (true, Err(e)) => return Err(format!("step {i}: refused {e}")),
            (false, Ok(_)) => {
                return Err(format!("step {i}: accepted, expected {}", exp["reason"]))
            }
            (false, Err(e)) => check_error(
                &v["reasons"],
                &e,
                exp["reason"].as_str().unwrap(),
                exp["error"].as_str(),
            )
            .map_err(|m| format!("step {i}: {m}"))?,
        }
    }
    Ok(())
}

#[tokio::test]
async fn client_assertion_vectors() {
    let v = spec("vectors/cimd.json");
    let mut failures = Vec::new();
    for mode in [Mode::Authenticator, Mode::Function] {
        for case in v["client_assertion"].as_array().unwrap() {
            if let Err(e) = run_assertion_case(&v, case, mode).await {
                failures.push(format!("{} ({mode:?}): {e}", case["id"].as_str().unwrap()));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
