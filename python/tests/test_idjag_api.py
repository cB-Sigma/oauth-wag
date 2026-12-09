"""ID-JAG behaviour beyond the vectors: check/consume, construction from objects, signer round trip."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from oauth_wag import ConfigError, MemoryReplayStore, SignError, SigningKey, WagError, sign
from oauth_wag.idjag import IdJagPolicy, IdJagRegistration, IdJagVerifier, dispatch, sign_idjag

AS = "https://as.example.com"
IDP = "https://idp.example.com"
MCP = "https://mcp.example.com/mcp"
CLIENT = "https://client.example.com/client.json"
KEY = SigningKey.generate("ES256", kid="k1")


def verifier(**kw: Any) -> IdJagVerifier:
    reg = IdJagRegistration(id="corp", issuer=IDP, jwks={"keys": [KEY.public_jwk()]}, policy=IdJagPolicy(), **kw)
    return IdJagVerifier(issuer=AS, resources=[MCP], registrations=[reg], clock=lambda: 1000.0)


def grant(**kw: Any) -> str:
    args: dict[str, Any] = {"issuer": IDP, "subject": "u1", "audience": AS, "client_id": CLIENT, "now": 1000}
    args.update(kw)
    return sign_idjag(KEY, **args)


def test_round_trip_and_check_does_not_spend_the_jti() -> None:
    v = verifier(trust_email=True)
    token = grant(resource=MCP, scope="a b", email="p@corp.example", claims={"email_verified": True})
    g = v.check(token, client_id=CLIENT)
    assert (g.user.subject, g.resources, g.scopes, g.email, g.email_verified) == (
        "u1",
        (MCP,),
        ["a", "b"],
        "p@corp.example",
        True,
    )
    assert v.check(token, client_id=CLIENT) == g  # not consumed yet
    v.consume(g)
    with pytest.raises(WagError) as info:
        v.consume(g)
    assert (info.value.reason, info.value.error, info.value.actor) == ("replay", "invalid_grant", "platform")
    with pytest.raises(WagError):
        v.verify(token, client_id=CLIENT)


def test_async_check_consume() -> None:
    v = verifier()
    token = grant()

    async def run() -> None:
        g = await v.acheck(token, client_id=CLIENT)
        await v.aconsume(g)
        with pytest.raises(WagError):
            await v.averify(token, client_id=CLIENT)

    asyncio.run(run())


def test_async_only_store_needs_averify() -> None:
    class AsyncOnly:
        async def ainsert_if_absent(self, key: str, ttl: int) -> bool:
            return True

    reg = IdJagRegistration(id="corp", issuer=IDP, jwks={"keys": [KEY.public_jwk()]}, policy=IdJagPolicy())
    v = IdJagVerifier(issuer=AS, resources=[MCP], registrations=[reg], replay_store=AsyncOnly())
    with pytest.raises(TypeError):
        v.verify(grant(), client_id=CLIENT, now=1000)
    assert asyncio.run(v.averify(grant(), client_id=CLIENT, now=1000)).client_id == CLIENT


def test_errors_carry_the_idjag_mapping() -> None:
    v = verifier()
    with pytest.raises(WagError) as info:
        v.verify(grant(), client_id=None)
    e = info.value
    assert (e.reason, e.error, e.actor, e.status_code) == ("client_auth_required", "invalid_client", "client", 400)
    assert e.to_oauth()["error"] == "invalid_client"


def test_shared_replay_store_with_wag() -> None:
    store = MemoryReplayStore()
    reg = IdJagRegistration(id="corp", issuer=IDP, jwks={"keys": [KEY.public_jwk()]}, policy=IdJagPolicy())
    v = IdJagVerifier(issuer=AS, resources=[MCP], registrations=[reg], replay_store=store)
    v.verify(grant(jti="j1"), client_id=CLIENT, now=1000)
    assert len(store) == 1


def test_config_checks_verifier_before_registrations() -> None:
    with pytest.raises(ConfigError) as info:
        IdJagVerifier.from_config({"issuer": AS, "resources": []}, [{"id": "x"}])
    assert info.value.code == "verifier_invalid"


@pytest.mark.parametrize(
    "reg, code",
    [
        ({"tenant": "t1"}, "policy_invalid"),  # a tenant pin without multi_tenant would be ignored
        ({"multi_tenant": "yes", "tenant": "t1"}, "policy_invalid"),
        ({"policy": {"clients": []}}, "policy_invalid"),
        ({"policy": {"unknown": 1}}, "policy_invalid"),
        ({"max_lifetime": 0}, "policy_invalid"),
        ({"discovery": "saml"}, "keys_missing"),
        ({"algorithms": ["none"]}, "alg_forbidden"),
    ],
)
def test_registration_config_errors(reg: dict[str, Any], code: str) -> None:
    base: dict[str, Any] = {"id": "corp", "issuer": IDP, "jwks": {"keys": [KEY.public_jwk()]}, "policy": {}}
    base.update(reg)
    with pytest.raises(ConfigError) as info:
        IdJagVerifier.from_config({"issuer": AS, "resources": [MCP]}, [base])
    assert info.value.code == code


def test_verifier_is_frozen() -> None:
    v = verifier()
    with pytest.raises(AttributeError):
        v.single_use = False  # type: ignore[misc]


def test_dispatch_and_signer_details() -> None:
    assert dispatch(grant()) == "idjag"
    assert dispatch(sign(KEY, issuer=IDP, subject="a", audience=AS)) == "wag"
    with pytest.raises(SignError):
        grant(resource=[MCP, MCP])
    with pytest.raises(SignError):
        grant(claims={"aud_tenant": "x"})
    with pytest.raises(SignError):
        grant(audience=[AS, MCP])
