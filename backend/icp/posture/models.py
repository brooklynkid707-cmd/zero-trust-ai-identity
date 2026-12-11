"""Tenant snapshot: the identity facts the posture engine reasons over.

Conditional Access policies are kept in their native Microsoft Graph shape so
the same JSON exported from a tenant (scripts/powershell/Export-ConditionalAccess.ps1)
can be loaded without translation.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field

PHISHING_RESISTANT_METHODS = frozenset({"fido2", "windowsHelloForBusiness", "passKeyDeviceBound", "x509Certificate"})


class Loose(BaseModel):
    model_config = ConfigDict(extra="ignore", populate_by_name=True)


class TenantInfo(Loose):
    id: str
    display_name: str
    collected_at: str
    source: str = "fixture"


class User(Loose):
    id: str
    upn: str
    display_name: str
    account_enabled: bool = True
    user_type: str = "Member"
    mfa_registered: bool = False
    methods: list[str] = Field(default_factory=list)
    risk_level: str = "none"
    risk_state: str = "none"

    @property
    def phishing_resistant(self) -> bool:
        return bool(PHISHING_RESISTANT_METHODS.intersection(self.methods))


class RoleAssignment(Loose):
    principal_id: str
    principal_type: str = "user"
    role_template_id: str
    role_name: str
    assignment_type: str = "Assigned"  # "Assigned" (standing) or "Activated" (PIM just-in-time)
    end_date_time: str | None = None

    @property
    def is_standing(self) -> bool:
        return self.assignment_type == "Assigned" and self.end_date_time is None


class RoleEligibility(Loose):
    principal_id: str
    principal_type: str = "user"
    role_template_id: str
    role_name: str


class ServicePrincipal(Loose):
    id: str
    app_id: str
    display_name: str
    service_principal_type: str = "Application"
    account_enabled: bool = True
    graph_permissions: list[str] = Field(default_factory=list)


class TenantSnapshot(Loose):
    tenant: TenantInfo
    break_glass_upns: list[str] = Field(default_factory=list)
    users: list[User] = Field(default_factory=list)
    conditional_access_policies: list[dict[str, Any]] = Field(default_factory=list)
    role_assignments: list[RoleAssignment] = Field(default_factory=list)
    role_eligibilities: list[RoleEligibility] = Field(default_factory=list)
    service_principals: list[ServicePrincipal] = Field(default_factory=list)

    def break_glass_ids(self) -> set[str]:
        wanted = {u.lower() for u in self.break_glass_upns}
        return {u.id for u in self.users if u.upn.lower() in wanted}

    def user_by_id(self) -> dict[str, User]:
        return {u.id: u for u in self.users}
