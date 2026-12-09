# Issue grants (Workload Identity Provider)

If you run agents and want them to reach other services without shared
secrets, you are the Workload Identity Provider.

1. Pick an issuer URL you control (https, no query or fragment), e.g.
   `https://agents.acme.example`.
2. Publish your keys as a JWK Set and, ideally, an OIDC discovery document at
   `<issuer>/.well-known/openid-configuration` whose `issuer` is exactly your
   issuer and whose `jwks_uri` points at the set. Rotate by adding the new key
   first, signing with it later, and removing the old key after its grants
   expired.
3. Give each agent an opaque, never-reused identifier (`sub`).
4. Sign a short-lived grant per token request:

=== "Python"

    ```python
    from oauth_wag import SigningKey, sign

    key = SigningKey.from_jwk(private_jwk)
    assertion = sign(key, issuer="https://agents.acme.example", subject="agent/7f3d9as3",
                     audience="https://auth.example.com", ttl=60, scope="tickets:read",
                     nickname="Database Migration helper")
    ```

=== "TypeScript"

    ```ts
    const key = await SigningKey.fromJwk(privateJwk);
    const assertion = await sign(key, { issuer: "https://agents.acme.example", subject: "agent/7f3d9as3",
      audience: "https://auth.example.com", ttl: 60, scope: "tickets:read" });
    ```

`audience` is the authorization server's issuer identifier, which the agent
learns from the resource's protected resource metadata and the authorization
server's metadata. Grants get `typ: oauth-wag+jwt`, your key's `alg` and `kid`,
and a random 128-bit `jti`.

If several customers share your issuer, add a tenant claim (`claims={"tenant": ...}`)
and tell each authorization server which value is theirs.
