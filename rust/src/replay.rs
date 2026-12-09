//! Single-use `jti` stores: one atomic "insert if absent with TTL" operation.

use crate::keys::BoxFuture;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

/// A replay store. `insert_if_absent` returns `Ok(true)` if inserted, `Ok(false)` if the key was
/// present; an `Err` makes the verifier fail closed (`replay_unavailable`).
pub trait ReplayStore: Send + Sync {
    fn insert_if_absent<'a>(
        &'a self,
        key: &'a str,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<bool, String>>;
}

/// Store key for (issuer, tenant pin, jti), identical in every oauth-wag language:
/// `"oauth-wag:jti:" + hex(SHA-256(n(issuer) + n(claim) + n(value) + n(jti)))`, where `n(x)` is the
/// netstring `"<UTF-8 byte length>:" + bytes + ","` and `"~"` for an absent tenant.
pub fn replay_key(
    issuer: &str,
    tenant_claim: Option<&str>,
    tenant_value: Option<&str>,
    jti: &str,
) -> String {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    for part in [Some(issuer), tenant_claim, tenant_value, Some(jti)] {
        match part {
            None => ctx.update(b"~"),
            Some(p) => {
                ctx.update(format!("{}:", p.len()).as_bytes());
                ctx.update(p.as_bytes());
                ctx.update(b",");
            }
        }
    }
    let digest = ctx.finish();
    let mut out = String::from("oauth-wag:jti:");
    for b in digest.as_ref() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// In-process store; correct only when one process verifies grants. Refuses when full.
#[derive(Debug)]
pub struct MemoryReplayStore {
    max_entries: usize,
    entries: Mutex<HashMap<String, Instant>>,
}

impl Default for MemoryReplayStore {
    fn default() -> Self {
        Self::new(1_000_000)
    }
}

impl MemoryReplayStore {
    pub fn new(max_entries: usize) -> Self {
        MemoryReplayStore {
            max_entries,
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn insert_now(&self, key: &str, ttl_secs: u64, now: Instant) -> Result<bool, String> {
        let mut m = self
            .entries
            .lock()
            .map_err(|_| "replay store lock poisoned")?;
        if m.len() >= self.max_entries || m.len() % 1024 == 0 {
            m.retain(|_, exp| *exp > now);
        }
        if m.get(key).is_some_and(|exp| *exp > now) {
            return Ok(false);
        }
        if m.len() >= self.max_entries {
            return Err("replay store is full".into());
        }
        m.insert(
            key.to_string(),
            now + std::time::Duration::from_secs(ttl_secs.max(1)),
        );
        Ok(true)
    }
}

impl ReplayStore for MemoryReplayStore {
    fn insert_if_absent<'a>(
        &'a self,
        key: &'a str,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<bool, String>> {
        Box::pin(async move { self.insert_now(key, ttl_secs, Instant::now()) })
    }
}

#[cfg(feature = "redis")]
pub use redis_store::RedisReplayStore;

#[cfg(feature = "redis")]
mod redis_store {
    use super::*;

    /// Redis store using `SET key 1 NX EX ttl` over a multiplexed async connection.
    #[derive(Clone)]
    #[allow(missing_debug_implementations)]
    pub struct RedisReplayStore {
        conn: redis::aio::MultiplexedConnection,
    }

    impl RedisReplayStore {
        pub fn new(conn: redis::aio::MultiplexedConnection) -> Self {
            RedisReplayStore { conn }
        }
    }

    impl ReplayStore for RedisReplayStore {
        fn insert_if_absent<'a>(
            &'a self,
            key: &'a str,
            ttl_secs: u64,
        ) -> BoxFuture<'a, Result<bool, String>> {
            Box::pin(async move {
                let mut conn = self.conn.clone();
                let r: Option<String> = redis::cmd("SET")
                    .arg(key)
                    .arg("1")
                    .arg("NX")
                    .arg("EX")
                    .arg(ttl_secs.max(1))
                    .query_async(&mut conn)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(r.as_deref() == Some("OK"))
            })
        }
    }
}
