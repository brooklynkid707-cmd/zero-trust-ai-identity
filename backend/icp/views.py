"""Read models for the dashboard, built from the snapshot and the agent registry."""

from __future__ import annotations

from datetime import date
from typing import Any

from icp.agents.broker import AgentStateStore
from icp.agents.policy import AgentRegistry
from icp.posture.engine import AGENT_IDENTITY_PREFIX, PRIVILEGED_ROLES
from icp.posture.models import TenantSnapshot

STATE_LABEL = {
    "enabled": "On",
    "disabled": "Off",
    "enabledForReportingButNotEnforced": "Report-only",
}


def conditional_access_view(snapshot: TenantSnapshot) -> list[dict[str, Any]]:
    rows = []
    for policy in sorted(snapshot.conditional_access_policies, key=lambda p: str(p.get("displayName"))):
        cond = policy.get("conditions") or {}
        users = cond.get("users") or {}
        apps = cond.get("applications") or {}
        grant = policy.get("grantControls") or {}
        workload = (cond.get("clientApplications") or {}).get("includeServicePrincipals") or []

        if workload:
            target = f"{len(workload)} workload identities"
        elif "All" in (users.get("includeUsers") or []):
            target = "All users"
        elif users.get("includeRoles"):
            target = f"{len(users['includeRoles'])} admin roles"
        else:
            target = "Selected users"

        controls = list(grant.get("builtInControls") or [])
        strength = (grant.get("authenticationStrength") or {}).get("displayName")
        if strength:
            controls.append(strength)

        conditions = []
        if cond.get("signInRiskLevels"):
            conditions.append("sign-in risk: " + "/".join(cond["signInRiskLevels"]))
        if cond.get("userRiskLevels"):
            conditions.append("user risk: " + "/".join(cond["userRiskLevels"]))
        if cond.get("servicePrincipalRiskLevels"):
            conditions.append("workload risk: " + "/".join(cond["servicePrincipalRiskLevels"]))
        if set(cond.get("clientAppTypes") or []) >= {"exchangeActiveSync", "other"}:
            conditions.append("legacy clients")
        if cond.get("locations"):
            conditions.append("outside trusted locations")
        if apps.get("includeAuthenticationContextClassReferences"):
            conditions.append("auth context " + ",".join(apps["includeAuthenticationContextClassReferences"]))

        rows.append(
            {
                "id": policy.get("id"),
                "name": policy.get("displayName"),
                "state": STATE_LABEL.get(str(policy.get("state")), str(policy.get("state"))),
                "target": target,
                "conditions": conditions,
                "controls": controls,
                "excludes_break_glass": bool(set(users.get("excludeUsers") or []) & snapshot.break_glass_ids()),
            }
        )
    return rows


def privileged_access_view(snapshot: TenantSnapshot) -> dict[str, Any]:
    by_id = snapshot.user_by_id()
    break_glass = snapshot.break_glass_ids()

    def who(principal_id: str) -> str:
        user = by_id.get(principal_id)
        return user.upn if user else principal_id

    standing: list[dict[str, Any]] = []
    active_jit: list[dict[str, Any]] = []
    for a in snapshot.role_assignments:
        if a.role_template_id not in PRIVILEGED_ROLES:
            continue
        row = {
            "principal": who(a.principal_id),
            "role": a.role_name,
            "break_glass": a.principal_id in break_glass,
            "ends": a.end_date_time,
        }
        (standing if a.is_standing else active_jit).append(row)
    eligible = [
        {"principal": who(e.principal_id), "role": e.role_name}
        for e in snapshot.role_eligibilities
        if e.role_template_id in PRIVILEGED_ROLES
    ]
    return {
        "standing": sorted(standing, key=lambda r: (r["break_glass"], r["role"])),
        "active_jit": active_jit,
        "eligible": sorted(eligible, key=lambda r: (r["role"], r["principal"])),
    }


def agents_view(
    registry: AgentRegistry,
    state: AgentStateStore,
    snapshot: TenantSnapshot,
    today: date | None = None,
) -> dict[str, Any]:
    today = today or date.today()
    sps = {sp.app_id.lower(): sp for sp in snapshot.service_principals}
    registered = []
    for agent in registry.agents:
        sp = sps.get(agent.workload_identity.client_id)
        suspension = state.suspension(agent.id)
        if suspension:
            status = "suspended"
        elif not agent.enabled:
            status = "disabled"
        elif agent.attestation_expired(today):
            status = "attestation_expired"
        else:
            status = "active"
        registered.append(
            {
                "id": agent.id,
                "display_name": agent.display_name,
                "description": agent.description,
                "owner": agent.owner,
                "risk_tier": agent.risk_tier.value,
                "review_by": agent.review_by.isoformat(),
                "status": status,
                "suspension": suspension,
                "identity": {
                    "client_id": agent.workload_identity.client_id,
                    "display_name": sp.display_name if sp else None,
                    "graph_permissions": sp.graph_permissions if sp else [],
                    "found_in_tenant": sp is not None,
                },
                "egress_allowlist": list(agent.egress_allowlist),
                "tools": [
                    {
                        "name": name,
                        "description": grant.description,
                        "requires_approval": grant.requires_approval,
                        "max_calls_per_hour": grant.max_calls_per_hour,
                        "args": {
                            arg: {
                                "max_len": rule.max_len,
                                "pattern": rule.pattern,
                                "allow": list(rule.allow) if rule.allow else None,
                            }
                            for arg, rule in grant.args.items()
                        },
                    }
                    for name, grant in agent.tools.items()
                ],
            }
        )
    registered_clients = {a.workload_identity.client_id for a in registry.agents}
    unregistered = [
        {
            "display_name": sp.display_name,
            "client_id": sp.app_id,
            "graph_permissions": sp.graph_permissions,
        }
        for sp in snapshot.service_principals
        if sp.display_name.startswith(AGENT_IDENTITY_PREFIX) and sp.app_id.lower() not in registered_clients
    ]
    return {"registered": registered, "unregistered": unregistered}
