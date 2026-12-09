//! ID-JAG behaviour the vectors cannot express: check/consume, expiry on consume, the builder API.

use oauth_wag::idjag::*;
use oauth_wag::*;
use serde_json::json;
use std::sync::Arc;

const AS: &str = "https://as.example.com";
const IDP: &str = "https://idp.example.com";
const RES: &str = "https://mcp.example.com/mcp";
const CLIENT: &str = "https://client.example.com/c.json";

fn verifier(key: &SigningKey, single_use: bool) -> IdJagVerifier {
    IdJagVerifier::builder(IdJagVerifierConfig {
        single_use,
        ..IdJagVerifierConfig::new(AS, vec![RES.into()])
    })
    .registration(
        IdJagRegistration::new(
            "corp",
            IDP,
            KeySourceConfig::Jwks(json!({"keys": [key.public_jwk()]})),
            IdJagPolicy {
                scopes: Some(vec!["read".into(), "write".into()]),
                ..Default::default()
            },
        )
        .trusting(true, false),
    )
    .build()
    .unwrap()
}

fn grant(key: &SigningKey, now: i64) -> String {
    sign_idjag(
        key,
        &IdJagSignOptions {
            issuer: IDP.into(),
            subject: "user-1".into(),
            audience: AS.into(),
            client_id: CLIENT.into(),
            now: Some(now),
            scope: Some("read admin".into()),
            resource: vec![RES.into()],
            email: Some("pat@corp.example".into()),
            ..Default::default()
        },
    )
    .unwrap()
}

fn req(now: f64) -> IdJagRequest<'static> {
    IdJagRequest {
        client_id: Some(CLIENT),
        now: Some(now),
        ..Default::default()
    }
}

#[tokio::test]
async fn check_does_not_consume_and_consume_does() {
    let key = SigningKey::generate("ES256", Some("k1")).unwrap();
    let v = verifier(&key, true);
    let t = grant(&key, 1000);
    let g = v.check(&t, &req(1001.0)).await.unwrap();
    assert_eq!(g.scope, "read");
    assert_eq!(g.resources, vec![RES.to_string()]);
    assert_eq!(g.email.as_deref(), Some("pat@corp.example"));
    assert_eq!(g.email_verified, Some(false));
    assert_eq!(g.aud_sub, None);
    // check again: still accepted (the jti was not spent)
    let g = v.check(&t, &req(1002.0)).await.unwrap();
    v.consume(&g, Some(1002.0)).await.unwrap();
    let e = v.consume(&g, Some(1003.0)).await.unwrap_err();
    assert_eq!(e.reason, Reason::Replay);
    let e = v.verify(&t, &req(1004.0)).await.unwrap_err();
    assert_eq!((e.reason, e.error()), (Reason::Replay, "invalid_grant"));
}

#[tokio::test]
async fn consume_ignores_changes_to_grant() {
    let key = SigningKey::generate("ES256", Some("k1")).unwrap();
    let v = verifier(&key, true);
    let mut g = v.check(&grant(&key, 1000), &req(1001.0)).await.unwrap();
    v.consume(&g, Some(1001.0)).await.unwrap();
    g.user.subject = "someone-else".into();
    g.jti = "other-jti".into();
    g.exp += 3600.0;
    let e = v.consume(&g, Some(1001.0)).await.unwrap_err();
    assert_eq!(
        e.reason,
        Reason::Replay,
        "consume must use the key fixed at check"
    );
}

#[tokio::test]
#[should_panic(expected = "did not return")]
async fn consume_refuses_grant_from_another_verifier() {
    let key = SigningKey::generate("ES256", Some("k1")).unwrap();
    let other = verifier(&key, true);
    let g = other.check(&grant(&key, 1000), &req(1001.0)).await.unwrap();
    let _ = verifier(&key, true).consume(&g, Some(1001.0)).await;
}

#[tokio::test]
async fn consume_rechecks_expiry() {
    let key = SigningKey::generate("ES256", Some("k1")).unwrap();
    let v = verifier(&key, true);
    let g = v.check(&grant(&key, 1000), &req(1001.0)).await.unwrap();
    // exp = 1300, skew 30: slow work between check and consume
    let e = v.consume(&g, Some(1330.0)).await.unwrap_err();
    assert_eq!(e.reason, Reason::Expired);
    v.consume(&g, Some(1329.0)).await.unwrap();
}

#[tokio::test]
async fn consume_rechecks_expiry_without_single_use() {
    let key = SigningKey::generate("ES256", Some("k1")).unwrap();
    let v = verifier(&key, false);
    let g = v.check(&grant(&key, 1000), &req(1001.0)).await.unwrap();
    let e = v.consume(&g, Some(1330.0)).await.unwrap_err();
    assert_eq!(e.reason, Reason::Expired);
    v.consume(&g, Some(1329.0)).await.unwrap();
}

#[tokio::test]
async fn single_use_off_and_replay_key() {
    let key = SigningKey::generate("ES256", Some("k1")).unwrap();
    let v = verifier(&key, false);
    let t = grant(&key, 1000);
    let g = v.verify(&t, &req(1001.0)).await.unwrap();
    v.verify(&t, &req(1002.0)).await.unwrap();
    assert_eq!(idjag_replay_key(&g), replay_key(IDP, None, None, &g.jti));
}

#[tokio::test]
async fn request_checks_come_first() {
    let key = SigningKey::generate("ES256", Some("k1")).unwrap();
    let v = verifier(&key, true);
    let e = v
        .verify("garbage", &IdJagRequest::default())
        .await
        .unwrap_err();
    assert_eq!(e.reason, Reason::ClientAuthRequired);
    assert_eq!((e.error(), e.actor()), ("invalid_client", Actor::Client));
    assert_eq!(e.status_code(), 400);
}

#[tokio::test]
async fn shared_store_errors_use_the_idjag_table() {
    let key = SigningKey::generate("ES256", Some("k1")).unwrap();
    let v = IdJagVerifier::builder(IdJagVerifierConfig::new(AS, vec![RES.into()]))
        .registration(IdJagRegistration::new(
            "corp",
            IDP,
            KeySourceConfig::Jwks(json!({"keys": [key.public_jwk()]})),
            IdJagPolicy {
                subjects: Some(vec!["someone-else".into()]),
                ..Default::default()
            },
        ))
        .replay_store(Arc::new(MemoryReplayStore::default()))
        .build()
        .unwrap();
    let e = v
        .verify(&grant(&key, 1000), &req(1001.0))
        .await
        .unwrap_err();
    assert_eq!(e.reason, Reason::AgentNotAllowed);
    assert_eq!(e.error(), "access_denied");
    let u = WagError::with_profile(Profile::IdJag, Reason::UserUnknown, "no account");
    assert_eq!(
        (u.error(), u.actor()),
        ("access_denied", Actor::Administrator)
    );
}

#[test]
fn programmatic_config_is_validated() {
    let key = SigningKey::generate("ES256", Some("k1")).unwrap();
    let jwks = KeySourceConfig::Jwks(json!({"keys": [key.public_jwk()]}));
    let build = |r: IdJagRegistration, res: Vec<String>| {
        IdJagVerifier::builder(IdJagVerifierConfig::new(AS, res))
            .registration(r)
            .build()
            .map(|_| ())
    };
    let base = IdJagRegistration::new("corp", IDP, jwks.clone(), IdJagPolicy::default());
    assert!(build(base.clone(), vec![RES.into()]).is_ok());
    assert_eq!(
        build(base.clone(), vec![]).unwrap_err().code,
        ConfigErrorCode::VerifierInvalid
    );
    let mut mt = base.clone();
    mt.multi_tenant = true;
    assert_eq!(
        build(mt, vec![RES.into()]).unwrap_err().code,
        ConfigErrorCode::TenantRequired
    );
    let email_policy = IdJagRegistration::new(
        "corp",
        IDP,
        jwks.clone(),
        IdJagPolicy {
            claims: Some([("email".to_string(), vec!["a@b".to_string()])].into()),
            ..Default::default()
        },
    );
    assert_eq!(
        build(email_policy.clone(), vec![RES.into()])
            .unwrap_err()
            .code,
        ConfigErrorCode::PolicyInvalid
    );
    assert!(build(email_policy.trusting(true, false), vec![RES.into()]).is_ok());
    let policy = |p: IdJagPolicy| IdJagRegistration::new("corp", IDP, jwks.clone(), p);
    for bad in [
        IdJagPolicy {
            claims: Some([("email_verified".to_string(), vec!["true".to_string()])].into()),
            ..Default::default()
        },
        IdJagPolicy {
            claims: Some([("department".to_string(), vec![])].into()),
            ..Default::default()
        },
        IdJagPolicy {
            scopes: Some(vec![]),
            ..Default::default()
        },
    ] {
        // email_verified is refused even with trust_email
        let r = build(policy(bad).trusting(true, true), vec![RES.into()]);
        assert_eq!(r.unwrap_err().code, ConfigErrorCode::PolicyInvalid);
    }
}

#[tokio::test]
async fn huge_scope_is_linear() {
    let key = SigningKey::generate("ES256", Some("k1")).unwrap();
    let v = verifier(&key, true);
    let scope: String = (0..60_000).map(|i| format!("s{i} ")).collect();
    let start = std::time::Instant::now();
    let e = v
        .check(
            &grant(&key, 1000),
            &IdJagRequest {
                scope: Some(&scope),
                ..req(1001.0)
            },
        )
        .await
        .unwrap_err();
    assert_eq!(e.reason, Reason::ScopeNotAllowed);
    assert!(start.elapsed() < std::time::Duration::from_secs(2));
}

#[test]
fn dispatch_on_typ() {
    let key = SigningKey::generate("ES256", Some("k1")).unwrap();
    assert_eq!(dispatch(&grant(&key, 1000)), Dispatch::IdJag);
    let wag = sign(
        &key,
        &SignOptions {
            issuer: IDP.into(),
            subject: "a".into(),
            audience: AS.into(),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(dispatch(&wag), Dispatch::Wag);
    assert_eq!(dispatch("x.y"), Dispatch::None);
}
