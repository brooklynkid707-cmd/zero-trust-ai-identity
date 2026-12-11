"""Build a TenantSnapshot from Microsoft Graph.

Required application permissions (read-only) for the control plane identity:
    User.Read.All, AuditLog.Read.All, Policy.Read.All,
    RoleManagement.Read.Directory, IdentityRiskyUser.Read.All, Application.Read.All
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from icp.graph.client import GraphClient
from icp.posture.models import (
    RoleAssignment,
    RoleEligibility,
    ServicePrincipal,
    TenantInfo,
    TenantSnapshot,
    User,
)

MICROSOFT_GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"
AGENT_IDENTITY_PREFIX = "app-agent-"


def collect_snapshot(graph: GraphClient, tenant_id: str, break_glass_upns: list[str]) -> TenantSnapshot:
    org: dict[str, Any] = next(iter(graph.get("/organization", {"$select": "id,displayName"}).get("value", [])), {})

    registration = {
        r["id"]: r
        for r in graph.get_all(
            "/reports/authenticationMethods/userRegistrationDetails",
            {"$select": "id,isMfaRegistered,methodsRegistered"},
        )
    }
    risky = {
        r["id"]: r
        for r in graph.get_all("/identityProtection/riskyUsers", {"$filter": "riskState eq 'atRisk'"})
    }
    users = []
    for raw in graph.get_all(
        "/users", {"$select": "id,userPrincipalName,displayName,accountEnabled,userType", "$top": "999"}
    ):
        reg = registration.get(raw["id"], {})
        risk = risky.get(raw["id"], {})
        users.append(
            User(
                id=raw["id"],
                upn=raw.get("userPrincipalName", ""),
                display_name=raw.get("displayName", ""),
                account_enabled=bool(raw.get("accountEnabled", True)),
                user_type=raw.get("userType") or "Member",
                mfa_registered=bool(reg.get("isMfaRegistered", False)),
                methods=list(reg.get("methodsRegistered", [])),
                risk_level=risk.get("riskLevel", "none"),
                risk_state=risk.get("riskState", "none"),
            )
        )

    roles = {
        r["id"]: r
        for r in graph.get_all(
            "/roleManagement/directory/roleDefinitions", {"$select": "id,displayName,templateId"}
        )
    }

    def role_fields(role_definition_id: str) -> dict[str, str]:
        role = roles.get(role_definition_id, {})
        return {
            "role_template_id": role.get("templateId") or role_definition_id,
            "role_name": role.get("displayName") or role_definition_id,
        }

    assignments = [
        RoleAssignment(
            principal_id=a["principalId"],
            principal_type=_principal_type(a),
            assignment_type=a.get("assignmentType", "Assigned"),
            end_date_time=a.get("endDateTime"),
            **role_fields(a["roleDefinitionId"]),
        )
        for a in graph.get_all("/roleManagement/directory/roleAssignmentScheduleInstances")
    ]
    eligibilities = [
        RoleEligibility(
            principal_id=e["principalId"],
            principal_type=_principal_type(e),
            **role_fields(e["roleDefinitionId"]),
        )
        for e in graph.get_all("/roleManagement/directory/roleEligibilityScheduleInstances")
    ]

    graph_sp = graph.get(f"/servicePrincipals(appId='{MICROSOFT_GRAPH_APP_ID}')", {"$select": "id,appRoles"})
    graph_roles = {r["id"]: r["value"] for r in graph_sp.get("appRoles", [])}
    service_principals = []
    for sp in graph.get_all(
        "/servicePrincipals",
        {
            "$filter": f"startswith(displayName,'{AGENT_IDENTITY_PREFIX}')",
            "$select": "id,appId,displayName,accountEnabled,servicePrincipalType",
        },
    ):
        permissions: list[str] = []
        for grant in graph.get_all(f"/servicePrincipals/{sp['id']}/appRoleAssignments"):
            if grant.get("resourceId") == graph_sp.get("id") and grant.get("appRoleId") in graph_roles:
                permissions.append(graph_roles[grant["appRoleId"]])
        service_principals.append(
            ServicePrincipal(
                id=sp["id"],
                app_id=sp["appId"],
                display_name=sp.get("displayName", ""),
                service_principal_type=sp.get("servicePrincipalType", "Application"),
                account_enabled=bool(sp.get("accountEnabled", True)),
                graph_permissions=sorted(permissions),
            )
        )

    return TenantSnapshot(
        tenant=TenantInfo(
            id=org.get("id", tenant_id),
            display_name=org.get("displayName", tenant_id),
            collected_at=datetime.now(UTC).isoformat(),
            source="graph",
        ),
        break_glass_upns=break_glass_upns,
        users=users,
        conditional_access_policies=list(graph.get_all("/identity/conditionalAccess/policies")),
        role_assignments=assignments,
        role_eligibilities=eligibilities,
        service_principals=service_principals,
    )


def _principal_type(instance: dict[str, Any]) -> str:
    odata = str((instance.get("principal") or {}).get("@odata.type", ""))
    return odata.rsplit(".", 1)[-1] if odata else "user"
