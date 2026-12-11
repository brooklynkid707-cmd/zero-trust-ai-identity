"""Local token issuer for development and tests.

Mints RS256 tokens whose claims mirror Entra ID v2.0 access tokens: delegated
user tokens (scp, roles, acrs) and app-only workload tokens (idtyp=app, azp).
The key pair is generated in memory at start-up and never written to disk.
This module is only wired into the app when AUTH_MODE=dev.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass
from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from icp.auth.tokens import DEV_ISSUER

DEV_TENANT_ID = "00000000-0000-0000-0000-0000000f4b21"


@dataclass(frozen=True)
class Persona:
    key: str
    display_name: str
    upn: str
    object_id: str
    roles: tuple[str, ...]
    auth_contexts: tuple[str, ...] = ()


PERSONAS: dict[str, Persona] = {
    "analyst": Persona(
        key="analyst",
        display_name="Riley Chen (SOC Analyst)",
        upn="riley.chen@fabrikam.example",
        object_id="5d1a6f0e-2b4c-4c47-9a51-0c3b2f7a1001",
        roles=("Identity.Reader",),
    ),
    "admin": Persona(
        key="admin",
        display_name="Jordan Patel (Identity Admin)",
        upn="jordan.patel@fabrikam.example",
        object_id="5d1a6f0e-2b4c-4c47-9a51-0c3b2f7a1002",
        roles=("Identity.Reader", "Identity.Admin"),
    ),
}


class DevTokenIssuer:
    def __init__(self, audience: str, step_up_context: str = "c1") -> None:
        self._private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self._kid = uuid.uuid4().hex
        self.audience = audience
        self.step_up_context = step_up_context

    @property
    def public_key(self) -> Any:
        return self._private_key.public_key()

    def _sign(self, claims: dict[str, Any], lifetime_seconds: int) -> str:
        now = int(time.time())
        body = {
            "iss": DEV_ISSUER,
            "aud": self.audience,
            "tid": DEV_TENANT_ID,
            "iat": now,
            "nbf": now,
            "exp": now + lifetime_seconds,
            "ver": "2.0",
            "uti": uuid.uuid4().hex[:22],
            **claims,
        }
        return jwt.encode(body, self._private_key, algorithm="RS256", headers={"kid": self._kid})

    def user_token(self, persona_key: str, *, step_up: bool = False, lifetime_seconds: int = 3600) -> str:
        persona = PERSONAS[persona_key]
        acrs = list(persona.auth_contexts)
        if step_up:
            acrs.append(self.step_up_context)
            lifetime_seconds = min(lifetime_seconds, 900)
        return self._sign(
            {
                "oid": persona.object_id,
                "sub": persona.object_id,
                "name": persona.display_name,
                "preferred_username": persona.upn,
                "upn": persona.upn,
                "scp": "access_as_user",
                "roles": list(persona.roles),
                "acrs": acrs,
                "amr": ["pwd", "mfa"] if step_up else ["pwd"],
                "azp": "11111111-2222-3333-4444-555555555555",
                "idtyp": "user",
            },
            lifetime_seconds,
        )

    def workload_token(
        self,
        *,
        client_id: str,
        object_id: str,
        display_name: str,
        roles: tuple[str, ...] = ("Agent.Invoke",),
        lifetime_seconds: int = 3600,
    ) -> str:
        return self._sign(
            {
                "oid": object_id,
                "sub": object_id,
                "azp": client_id,
                "appid": client_id,
                "app_displayname": display_name,
                "roles": list(roles),
                "idtyp": "app",
            },
            lifetime_seconds,
        )

    def raw_token(self, claims: dict[str, Any], lifetime_seconds: int = 3600) -> str:
        """Sign arbitrary claims. Used by tests to build malformed or hostile tokens."""
        return self._sign(claims, lifetime_seconds)
