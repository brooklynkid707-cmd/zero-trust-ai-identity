from __future__ import annotations

import base64
import json
import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from icp.auth.dev_issuer import DevTokenIssuer
from icp.auth.tokens import DEV_ISSUER, AuthError, TokenValidator, claims_challenge
from icp.config import Settings

AUDIENCE = "api://identity-control-plane"


@pytest.fixture
def dev() -> DevTokenIssuer:
    return DevTokenIssuer(AUDIENCE)


@pytest.fixture
def validator(dev: DevTokenIssuer) -> TokenValidator:
    return TokenValidator(Settings(), dev_public_key=dev.public_key)


def test_valid_user_token(dev: DevTokenIssuer, validator: TokenValidator) -> None:
    principal = validator.validate(f"Bearer {dev.user_token('admin')}")
    assert principal.has_role("Identity.Admin")
    assert "access_as_user" in principal.scopes
    assert not principal.is_workload
    assert principal.auth_contexts == frozenset()


def test_step_up_token_carries_auth_context(dev: DevTokenIssuer, validator: TokenValidator) -> None:
    principal = validator.validate(f"Bearer {dev.user_token('admin', step_up=True)}")
    assert "c1" in principal.auth_contexts


def test_workload_token_is_detected(dev: DevTokenIssuer, validator: TokenValidator) -> None:
    token = dev.workload_token(
        client_id="a55e056d-5e31-5e9a-98a2-f4ed031ee110",
        object_id="aaf1e7a9-9915-561c-9e80-f53a448ecac2",
        display_name="app-agent-helpdesk-copilot",
    )
    principal = validator.validate(f"Bearer {token}")
    assert principal.is_workload
    assert principal.client_app_id == "a55e056d-5e31-5e9a-98a2-f4ed031ee110"
    assert principal.roles == frozenset({"Agent.Invoke"})


@pytest.mark.parametrize("header", [None, "", "Basic abc", "Bearer ", "token-without-scheme"])
def test_malformed_headers_rejected(validator: TokenValidator, header: str | None) -> None:
    with pytest.raises(AuthError) as err:
        validator.validate(header)
    assert err.value.status == 401


def test_expired_token_rejected(dev: DevTokenIssuer, validator: TokenValidator) -> None:
    token = dev.user_token("analyst", lifetime_seconds=-600)
    with pytest.raises(AuthError, match="expired"):
        validator.validate(f"Bearer {token}")


def test_wrong_audience_rejected(validator: TokenValidator) -> None:
    other = DevTokenIssuer("api://some-other-api")
    # Same issuer string, different key: must fail on signature before audience.
    with pytest.raises(AuthError):
        validator.validate(f"Bearer {other.user_token('analyst')}")


def test_audience_checked_with_correct_key(dev: DevTokenIssuer, validator: TokenValidator) -> None:
    token = dev.raw_token({"oid": "x", "aud": "api://not-this-one"})
    with pytest.raises(AuthError, match="audience"):
        validator.validate(f"Bearer {token}")


def test_forged_signature_rejected(validator: TokenValidator) -> None:
    attacker_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = int(time.time())
    forged = jwt.encode(
        {"iss": DEV_ISSUER, "aud": AUDIENCE, "oid": "x", "iat": now, "exp": now + 600, "roles": ["Identity.Admin"]},
        attacker_key,
        algorithm="RS256",
    )
    with pytest.raises(AuthError, match="validation failed"):
        validator.validate(f"Bearer {forged}")


def test_alg_none_rejected(validator: TokenValidator) -> None:
    now = int(time.time())
    unsigned = jwt.encode(
        {"iss": DEV_ISSUER, "aud": AUDIENCE, "oid": "x", "iat": now, "exp": now + 600},
        key=None,
        algorithm="none",
    )
    with pytest.raises(AuthError):
        validator.validate(f"Bearer {unsigned}")


def test_wrong_issuer_rejected(dev: DevTokenIssuer, validator: TokenValidator) -> None:
    token = dev.raw_token({"oid": "x", "iss": "https://evil.example/v2.0"})
    with pytest.raises(AuthError, match="issuer"):
        validator.validate(f"Bearer {token}")


def test_missing_oid_rejected(dev: DevTokenIssuer, validator: TokenValidator) -> None:
    with pytest.raises(AuthError):
        validator.validate(f"Bearer {dev.raw_token({'roles': ['Identity.Reader']})}")


def test_claims_challenge_matches_entra_format() -> None:
    decoded = json.loads(base64.b64decode(claims_challenge("c1")))
    assert decoded == {"access_token": {"acrs": {"essential": True, "value": "c1"}}}


def test_www_authenticate_header_includes_claims() -> None:
    err = AuthError(401, "insufficient_claims", "step-up", claims=claims_challenge("c1"))
    assert err.www_authenticate.startswith("Bearer ")
    assert 'error="insufficient_claims"' in err.www_authenticate
    assert 'claims="' in err.www_authenticate
