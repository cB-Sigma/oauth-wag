use oauth_wag::*;
use serde_json::json;
use std::sync::Arc;

const AS: &str = "https://as.example.com";
const WIP: &str = "https://wip.example.com";

fn verifier(key: &SigningKey, store: Option<Arc<dyn ReplayStore>>) -> Verifier {
    let mut b = Verifier::builder(VerifierConfig::new(AS)).registration(Registration::new(
        "acme",
        WIP,
        KeySourceConfig::Jwks(json!({"keys": [key.public_jwk()]})),
        Policy {
            subject_prefix: Some("agent/".into()),
            scopes: Some(vec!["read".into()]),
            default_scope: Some("read".into()),
            ..Default::default()
        },
    ));
    if let Some(s) = store {
        b = b.replay_store(s);
    }
    b.build().unwrap()
}

fn grant(key: &SigningKey, sub: &str) -> String {
    sign(
        key,
        &SignOptions {
            issuer: WIP.into(),
            subject: sub.into(),
            audience: AS.into(),
            nickname: Some("Helper".into()),
            ..Default::default()
        },
    )
    .unwrap()
}

#[tokio::test]
async fn round_trip_and_replay() {
    let key = SigningKey::generate("ES256", Some("k1")).unwrap();
    let v = verifier(&key, None);
    let t = grant(&key, "agent/1");
    let g = v.verify(&t, VerifyRequest::default()).await.unwrap();
    assert_eq!(
        g.agent,
        AgentKey {
            issuer: WIP.into(),
            tenant: None,
            subject: "agent/1".into()
        }
    );
    assert_eq!(g.scope, "read");
    assert_eq!(g.nickname(), Some("Helper"));
    let e = v.verify(&t, VerifyRequest::default()).await.unwrap_err();
    assert_eq!(e.reason, Reason::Replay);
    assert_eq!(e.status_code(), 400);
    assert_eq!(e.to_oauth_json()["error"], "invalid_grant");
}

#[tokio::test]
async fn generated_keys_round_trip() {
    for alg in ["ES256", "ES384", "EdDSA"] {
        let key = SigningKey::generate(alg, None).unwrap();
        let v = Verifier::builder(VerifierConfig::new(AS))
            .registration(
                Registration::new(
                    "r",
                    WIP,
                    KeySourceConfig::Jwks(json!({"keys": [key.public_jwk()]})),
                    Policy {
                        subjects: Some(vec!["a".into()]),
                        ..Default::default()
                    },
                )
                .with_algorithms(&[alg]),
            )
            .build()
            .unwrap();
        let t = sign(
            &key,
            &SignOptions {
                issuer: WIP.into(),
                subject: "a".into(),
                audience: AS.into(),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            v.verify(&t, VerifyRequest::default())
                .await
                .unwrap()
                .agent
                .subject,
            "a"
        );
    }
}

#[tokio::test]
async fn policy_callback_and_claude_tag() {
    let key = SigningKey::generate("ES256", Some("k1")).unwrap();
    let pol = Policy {
        subject_prefix: Some("agent/".into()),
        check: Some(Arc::new(|g: &VerifiedGrant| {
            g.claims.get("team") == Some(&json!("db"))
        })),
        ..Default::default()
    };
    let v = Verifier::builder(VerifierConfig::new(AS))
        .registration(Registration::new(
            "acme",
            WIP,
            KeySourceConfig::Jwks(json!({"keys": [key.public_jwk()]})),
            pol,
        ))
        .registration(Registration::claude_tag(
            "org_1",
            Policy {
                scopes: Some(vec!["x".into()]),
                ..Default::default()
            },
        ))
        .build()
        .unwrap();
    let mut claims = serde_json::Map::new();
    claims.insert("team".into(), json!("web"));
    let t = sign(
        &key,
        &SignOptions {
            issuer: WIP.into(),
            subject: "agent/1".into(),
            audience: AS.into(),
            claims,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        v.verify(&t, VerifyRequest::default())
            .await
            .unwrap_err()
            .reason,
        Reason::AgentNotAllowed
    );
}

#[tokio::test]
async fn config_errors() {
    let e = Verifier::builder(VerifierConfig::new("http://as.example.com"))
        .build()
        .unwrap_err();
    assert_eq!(e.code, ConfigErrorCode::IssuerInvalid);
    assert!(
        Verifier::builder(VerifierConfig::new("http://localhost:8080"))
            .build()
            .is_ok()
    );
    assert!(Verifier::builder(VerifierConfig::new("http://[::1]"))
        .build()
        .is_ok());
    let e = Verifier::builder(VerifierConfig {
        clock_skew: 61,
        ..VerifierConfig::new(AS)
    })
    .build()
    .unwrap_err();
    assert_eq!(e.code, ConfigErrorCode::VerifierInvalid);
}

#[tokio::test]
async fn redis_store() {
    #[cfg(feature = "redis")]
    {
        let Ok(url) = std::env::var("OAUTH_WAG_REDIS_URL") else {
            return;
        };
        let client = redis::Client::open(url).unwrap();
        let conn = client.get_multiplexed_async_connection().await.unwrap();
        let key = SigningKey::generate("ES256", Some("k1")).unwrap();
        let v = verifier(&key, Some(Arc::new(RedisReplayStore::new(conn))));
        let t = grant(&key, "agent/redis");
        v.verify(&t, VerifyRequest::default()).await.unwrap();
        assert_eq!(
            v.verify(&t, VerifyRequest::default())
                .await
                .unwrap_err()
                .reason,
            Reason::Replay
        );
    }
}

#[tokio::test]
async fn a_changed_registration_is_validated_again() {
    let key = SigningKey::generate("ES256", Some("k1")).unwrap();
    let mut r = Registration::from_json(&json!({
        "id": "acme", "issuer": WIP, "jwks": {"keys": [key.public_jwk()]},
        "policy": {"subject_prefix": "agent/"}
    }))
    .unwrap();
    r.policy = Some(Policy {
        scopes: Some(vec!["read".into()]),
        ..Default::default()
    });
    let e = Verifier::builder(VerifierConfig::new(AS))
        .registration(r)
        .build()
        .unwrap_err();
    assert_eq!(e.code, ConfigErrorCode::PolicyIssuerOnly);
    let mut ct = Registration::from_json(&json!({"id": "ct", "profile": "claude_tag",
        "tenant": {"claim": "tenant", "value": "org_1"}, "policy": {"scopes": ["x"]}}))
    .unwrap();
    assert!(Verifier::builder(VerifierConfig::new(AS))
        .registration(ct.clone())
        .build()
        .is_ok());
    ct.keys = Some(KeySourceConfig::JwksUri("https://evil.example/jwks".into()));
    assert_eq!(
        Verifier::builder(VerifierConfig::new(AS))
            .registration(ct)
            .build()
            .unwrap_err()
            .code,
        ConfigErrorCode::PolicyInvalid
    );
}
