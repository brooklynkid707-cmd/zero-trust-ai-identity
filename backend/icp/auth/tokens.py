"""Bearer-token validation for users and AI-agent workload identities.

In production (AUTH_MODE=entra) tokens are Microsoft Entra ID v2.0 access tokens
validated against the tenant's published signing keys. In development
(AUTH_MODE=dev) tokens are minted by icp.auth.dev_issuer with a local RSA key and
carry the same claim shapes, so every authorization path is exercised the same way.

Nothing here trusts a claim it has not verified: signature, issuer, audience,
expiry and tenant are all checked before a Principal is built.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field
from typing import Any

import jwt
from jwt import PyJWKClient

from icp.config import Settings

DEV_ISSUER = "https://dev.identity-control-plane.local/v2.0"
ALGORITHMS = ["RS256"]
LEEWAY_SECONDS = 60


class AuthError(Exception):
    """Raised when a request cannot be authenticated or authorized."""

    def __init__(
        self,
        status: int,
        error: str,
        description: str,
        *,
        claims: str | None = None,
    ) -> None:
        super().__init__(description)
        self.status = status
        self.error = error
        self.description = description
        self.claims = claims

    @property
    def www_authenticate(self) -> str:
        parts = [f'error="{self.error}"', f'error_description="{self.description}"']
        if self.claims:
            parts.append(f'claims="{self.claims}"')
        return "Bearer " + ", ".join(parts)


def claims_challenge(auth_context_id: str) -> str:
    """Build the base64 claims challenge Entra ID expects for a Conditional Access
    authentication context step-up (see "insufficient_claims" in the Entra docs)."""
    payload = {"access_token": {"acrs": {"essential": True, "value": auth_context_id}}}
    raw = json.dumps(payload, separators=(",", ":")).encode()
    return base64.b64encode(raw).decode()


@dataclass(frozen=True)
class Principal:
    object_id: str
    tenant_id: str
    display_name: str
    roles: frozenset[str]
    scopes: frozenset[str]
    auth_contexts: frozenset[str]
    is_workload: bool
    client_app_id: str
    claims: dict[str, Any] = field(repr=False, compare=False, hash=False)

    def has_role(self, role: str) -> bool:
        return role in self.roles

    @classmethod
    def from_claims(cls, claims: dict[str, Any]) -> Principal:
        scopes = frozenset(str(claims.get("scp", "")).split()) if claims.get("scp") else frozenset()
        roles = frozenset(str(r) for r in claims.get("roles", []) or [])
        acrs = frozenset(str(a) for a in claims.get("acrs", []) or [])
        # v2 tokens: idtyp=app for app-only tokens. Fall back to "roles but no scp".
        is_workload = claims.get("idtyp") == "app" or (not scopes and bool(roles) and "upn" not in claims)
        name = (
            claims.get("name")
            or claims.get("preferred_username")
            or claims.get("app_displayname")
            or claims.get("azp")
            or "unknown"
        )
        return cls(
            object_id=str(claims.get("oid", "")),
            tenant_id=str(claims.get("tid", "")),
            display_name=str(name),
            roles=roles,
            scopes=scopes,
            auth_contexts=acrs,
            is_workload=bool(is_workload),
            client_app_id=str(claims.get("azp") or claims.get("appid") or ""),
            claims=claims,
        )


class TokenValidator:
    def __init__(self, settings: Settings, dev_public_key: Any | None = None) -> None:
        self._settings = settings
        self._dev_public_key = dev_public_key
        self._jwks: PyJWKClient | None = None
        if settings.auth_mode == "entra":
            self._jwks = PyJWKClient(settings.entra_jwks_uri, cache_keys=True, lifespan=3600)

    @property
    def audiences(self) -> list[str]:
        values = [self._settings.api_audience]
        if self._settings.api_client_id:
            values.append(self._settings.api_client_id)
        return values

    def validate(self, authorization_header: str | None) -> Principal:
        token = self._extract_bearer(authorization_header)
        claims = self._decode(token)
        expected_tid = self._settings.tenant_id
        if self._settings.auth_mode == "entra" and claims.get("tid") != expected_tid:
            raise AuthError(401, "invalid_token", "token was issued for a different tenant")
        principal = Principal.from_claims(claims)
        if not principal.object_id:
            raise AuthError(401, "invalid_token", "token has no oid claim")
        return principal

    @staticmethod
    def _extract_bearer(header: str | None) -> str:
        if not header:
            raise AuthError(401, "invalid_request", "missing bearer token")
        scheme, _, token = header.partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            raise AuthError(401, "invalid_request", "authorization header must use the Bearer scheme")
        return token.strip()

    def _decode(self, token: str) -> dict[str, Any]:
        try:
            if self._settings.auth_mode == "entra":
                assert self._jwks is not None
                key = self._jwks.get_signing_key_from_jwt(token).key
                issuer = self._settings.entra_issuer
            else:
                if self._dev_public_key is None:
                    raise AuthError(500, "server_error", "dev signing key not initialised")
                key = self._dev_public_key
                issuer = DEV_ISSUER
            decoded: dict[str, Any] = jwt.decode(
                token,
                key=key,
                algorithms=ALGORITHMS,
                audience=self.audiences,
                issuer=issuer,
                leeway=LEEWAY_SECONDS,
                options={"require": ["exp", "iat", "iss", "aud", "oid"]},
            )
            return decoded
        except AuthError:
            raise
        except jwt.ExpiredSignatureError as exc:
            raise AuthError(401, "invalid_token", "token has expired") from exc
        except jwt.InvalidAudienceError as exc:
            raise AuthError(401, "invalid_token", "token audience is not this API") from exc
        except jwt.InvalidIssuerError as exc:
            raise AuthError(401, "invalid_token", "token issuer is not trusted") from exc
        except jwt.PyJWTError as exc:
            raise AuthError(401, "invalid_token", "token validation failed") from exc
