#!/usr/bin/env python3
"""Generate the synthetic "Fabrikam" demo tenant used in development and tests.

The output is deterministic (fixed seed, uuid5 IDs) so the committed fixture
only changes when this script changes. All names, domains and IDs are fictional.

The tenant is modelled mid-rollout: most controls are in place, and a handful of
deliberate gaps exercise every posture rule (an unregistered "shadow" agent
identity, one standing admin, two users without MFA, a report-only policy, ...).

    python scripts/dev/generate_demo_tenant.py > backend/icp/posture/fixtures/demo_tenant.json
"""

from __future__ import annotations

import json
import random
import sys
import uuid
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
NS = uuid.UUID("6f1c0d8e-4b2a-4f3e-9d17-5a6b7c8d9e10")
DOMAIN = "fabrikam.example"

ROLE = {
    "ga": ("62e90394-69f5-4237-9190-012177145e10", "Global Administrator"),
    "pra": ("e8611ab8-c189-46e8-94e1-60213ab1f814", "Privileged Role Administrator"),
    "sec": ("194ae4cb-b126-40b2-bd5b-6091b380977d", "Security Administrator"),
    "caa": ("b1be1c3e-b65d-4f19-8427-f6fa0d97feb9", "Conditional Access Administrator"),
    "app": ("9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3", "Application Administrator"),
    "usr": ("fe930be7-5e62-47db-91af-98c3a49a38b1", "User Administrator"),
    "exo": ("29232cdf-9323-42fd-ade2-1d097af3e4de", "Exchange Administrator"),
    "secr": ("5d6b6bb7-de71-4623-b4af-96380a352509", "Security Reader"),
}

FIRST = [
    "Avery", "Blake", "Casey", "Dana", "Elliot", "Finley", "Gray", "Harper", "Indy", "Jules",
    "Kai", "Logan", "Morgan", "Noel", "Oakley", "Parker", "Quinn", "Reese", "Sage", "Taylor",
    "Umar", "Val", "Wren", "Xavi", "Yael", "Zion", "Alex", "Brook", "Cam", "Drew",
    "Emery", "Frankie", "Gale", "Hayden", "Ira", "Jordan", "Kendall", "Lane", "Marley", "Nico",
    "Ollie", "Peyton", "Remy", "Shay", "Tatum", "Rowan",
]
LAST = [
    "Nguyen", "Garcia", "Okafor", "Silva", "Kowalski", "Haddad", "Larsen", "Moreau", "Tanaka", "Ibrahim",
    "Fischer", "Rossi", "Murphy", "Ortega", "Chen", "Patel", "Novak", "Dubois", "Kim", "Adeyemi",
]


def gid(label: str) -> str:
    return str(uuid.uuid5(NS, label))


def main() -> None:
    rng = random.Random(20260901)
    registry = yaml.safe_load((ROOT / "policies/agents/agents.yaml").read_text(encoding="utf-8"))

    users = []
    break_glass = [f"bg-admin-01@{DOMAIN}", f"bg-admin-02@{DOMAIN}"]
    for upn in break_glass:
        users.append(
            {
                "id": gid(upn),
                "upn": upn,
                "display_name": f"Break Glass {upn[9:11]}",
                "mfa_registered": True,
                "methods": ["fido2"],
            }
        )

    for i, first in enumerate(FIRST):
        last = LAST[i % len(LAST)]
        upn = f"{first.lower()}.{last.lower()}@{DOMAIN}"
        methods = rng.choice(
            [
                ["microsoftAuthenticatorPush", "softwareOneTimePasscode"],
                ["microsoftAuthenticatorPush", "windowsHelloForBusiness"],
                ["microsoftAuthenticatorPasswordless", "microsoftAuthenticatorPush"],
                ["fido2", "microsoftAuthenticatorPush"],
            ]
        )
        users.append(
            {
                "id": gid(upn),
                "upn": upn,
                "display_name": f"{first} {last}",
                "mfa_registered": True,
                "methods": methods,
            }
        )

    by_upn = {u["upn"]: u for u in users}
    # Deliberate gaps for the posture rules.
    for upn in (f"remy.okafor@{DOMAIN}", f"shay.silva@{DOMAIN}"):
        by_upn[upn].update({"mfa_registered": False, "methods": []})
    by_upn[f"tatum.kowalski@{DOMAIN}"].update({"risk_level": "high", "risk_state": "atRisk"})
    by_upn[f"rowan.haddad@{DOMAIN}"]["account_enabled"] = False

    admins = {
        "it_director": f"avery.nguyen@{DOMAIN}",
        "cloud_lead": f"blake.garcia@{DOMAIN}",
        "secops_lead": f"casey.okafor@{DOMAIN}",
        "secops_analyst": f"dana.silva@{DOMAIN}",
        "identity_eng": f"elliot.kowalski@{DOMAIN}",
        "dev_lead": f"finley.haddad@{DOMAIN}",
        "helpdesk_lead": f"gray.larsen@{DOMAIN}",
        "helpdesk_2": f"harper.moreau@{DOMAIN}",
        "messaging": f"indy.tanaka@{DOMAIN}",
    }
    for key, upn in admins.items():
        if key in {"it_director", "cloud_lead", "secops_lead", "identity_eng", "secops_analyst"}:
            by_upn[upn]["methods"] = ["fido2", "microsoftAuthenticatorPush"]
    # One eligible admin still on push-only MFA (MFA-002).
    by_upn[admins["messaging"]]["methods"] = ["microsoftAuthenticatorPush", "softwareOneTimePasscode"]

    guests = [
        {
            "id": gid(f"guest-{n}"),
            "upn": f"partner{n}_contoso.example#EXT#@{DOMAIN}",
            "display_name": f"Partner {n} (Guest)",
            "user_type": "Guest",
            "mfa_registered": n != 3,
            "methods": ["microsoftAuthenticatorPush"] if n != 3 else [],
        }
        for n in (1, 2, 3)
    ]

    def uid(upn: str) -> str:
        return by_upn[upn]["id"]

    role_assignments = [
        {"principal_id": uid(bg), "role_template_id": ROLE["ga"][0], "role_name": ROLE["ga"][1]}
        for bg in break_glass
    ]
    # Residual standing assignment found late in the engagement (PIM-001).
    role_assignments.append(
        {"principal_id": uid(admins["dev_lead"]), "role_template_id": ROLE["app"][0], "role_name": ROLE["app"][1]}
    )
    # A just-in-time activation in progress (not standing).
    role_assignments.append(
        {
            "principal_id": uid(admins["secops_lead"]),
            "role_template_id": ROLE["sec"][0],
            "role_name": ROLE["sec"][1],
            "assignment_type": "Activated",
            "end_date_time": "2026-12-10T22:00:00Z",
        }
    )
    eligibility_plan = [
        ("it_director", "ga"),
        ("cloud_lead", "ga"),
        ("identity_eng", "pra"),
        ("identity_eng", "caa"),
        ("secops_lead", "sec"),
        ("secops_analyst", "secr"),
        ("helpdesk_lead", "usr"),
        ("helpdesk_2", "usr"),
        ("messaging", "exo"),
        ("dev_lead", "app"),
    ]
    role_eligibilities = [
        {"principal_id": uid(admins[who]), "role_template_id": ROLE[r][0], "role_name": ROLE[r][1]}
        for who, r in eligibility_plan
    ]

    service_principals = [
        {
            "id": gid("sp:" + a["id"]),
            "app_id": a["workload_identity"]["client_id"],
            "display_name": f"app-agent-{a['id']}",
            "service_principal_type": "Application",
            "graph_permissions": ["User.Read.All"] if a["id"] in {"helpdesk-copilot", "hr-onboarding-agent"} else [],
        }
        for a in registry["agents"]
    ]
    shadow = {
        "id": gid("sp:marketing-content-bot"),
        "app_id": gid("client:marketing-content-bot"),
        "display_name": "app-agent-marketing-content-bot",
        "service_principal_type": "Application",
        "graph_permissions": ["Files.ReadWrite.All", "Mail.Send"],
    }
    service_principals.append(shadow)
    service_principals += [
        {
            "id": gid("sp:identity-control-plane"),
            "app_id": gid("client:identity-control-plane"),
            "display_name": "mi-identity-control-plane",
            "service_principal_type": "ManagedIdentity",
            "graph_permissions": [
                "Application.Read.All",
                "AuditLog.Read.All",
                "IdentityRiskyUser.Read.All",
                "Policy.Read.All",
                "RoleManagement.Read.Directory",
                "User.Read.All",
            ],
        },
        {
            "id": gid("sp:backup-automation"),
            "app_id": gid("client:backup-automation"),
            "display_name": "mi-backup-automation",
            "service_principal_type": "ManagedIdentity",
            "graph_permissions": [],
        },
    ]

    bg_ids = [uid(u) for u in break_glass]
    privileged_role_ids = [ROLE[k][0] for k in ("ga", "pra", "sec", "caa", "app", "usr", "exo")]
    registered_agent_sps = [sp["id"] for sp in service_principals[: len(registry["agents"])]]
    trusted_location = gid("named-location:fabrikam-azure-egress")

    def policy(pid: str, name: str, state: str, conditions: dict, grant: dict | None, session: dict | None = None):
        return {
            "id": gid("ca:" + pid),
            "displayName": f"{pid} - {name}",
            "state": state,
            "conditions": conditions,
            "grantControls": grant,
            "sessionControls": session,
        }

    all_users = {"includeUsers": ["All"], "excludeUsers": bg_ids}
    all_apps = {"includeApplications": ["All"]}
    mfa_strength = {"id": "00000000-0000-0000-0000-000000000002", "displayName": "Multifactor authentication"}
    phish_strength = {"id": "00000000-0000-0000-0000-000000000004", "displayName": "Phishing-resistant MFA"}

    policies = [
        policy(
            "CA001", "Require MFA for all users", "enabled",
            {"users": all_users, "applications": all_apps, "clientAppTypes": ["all"]},
            {"operator": "OR", "builtInControls": [], "authenticationStrength": mfa_strength},
        ),
        policy(
            "CA002", "Block legacy authentication", "enabled",
            {"users": all_users, "applications": all_apps, "clientAppTypes": ["exchangeActiveSync", "other"]},
            {"operator": "OR", "builtInControls": ["block"]},
        ),
        policy(
            "CA003", "Admins require phishing-resistant MFA", "enabled",
            {
                "users": {"includeRoles": privileged_role_ids, "excludeUsers": bg_ids},
                "applications": all_apps,
                "clientAppTypes": ["all"],
            },
            {"operator": "OR", "builtInControls": [], "authenticationStrength": phish_strength},
            {"signInFrequency": {"value": 4, "type": "hours", "isEnabled": True}},
        ),
        policy(
            "CA004", "Block high sign-in risk", "enabled",
            {"users": all_users, "applications": all_apps, "clientAppTypes": ["all"], "signInRiskLevels": ["high"]},
            {"operator": "OR", "builtInControls": ["block"]},
        ),
        policy(
            "CA005", "Require MFA for medium sign-in risk", "enabled",
            {"users": all_users, "applications": all_apps, "clientAppTypes": ["all"], "signInRiskLevels": ["medium"]},
            {"operator": "OR", "builtInControls": [], "authenticationStrength": mfa_strength},
            {"signInFrequency": {"frequencyInterval": "everyTime", "isEnabled": True}},
        ),
        policy(
            "CA006", "High user risk requires secure password change", "enabled",
            {"users": all_users, "applications": all_apps, "clientAppTypes": ["all"], "userRiskLevels": ["high"]},
            {"operator": "AND", "builtInControls": ["mfa", "passwordChange"]},
        ),
        policy(
            "CA007", "Admin portals require compliant device", "enabledForReportingButNotEnforced",
            {
                "users": {"includeRoles": privileged_role_ids, "excludeUsers": bg_ids},
                "applications": {"includeApplications": ["MicrosoftAdminPortals"]},
                "clientAppTypes": ["all"],
            },
            {"operator": "OR", "builtInControls": ["compliantDevice"]},
        ),
        policy(
            "CA008", "Step-up for privileged actions (auth context c1)", "enabled",
            {
                "users": all_users,
                "applications": {"includeAuthenticationContextClassReferences": ["c1"]},
                "clientAppTypes": ["all"],
            },
            {"operator": "OR", "builtInControls": [], "authenticationStrength": phish_strength},
            {"signInFrequency": {"frequencyInterval": "everyTime", "isEnabled": True}},
        ),
        policy(
            "CA009", "Agents - allowed locations only (workload identities)", "enabled",
            {
                "users": {"includeUsers": ["None"]},
                "applications": all_apps,
                "clientApplications": {"includeServicePrincipals": registered_agent_sps},
                "locations": {"includeLocations": ["All"], "excludeLocations": [trusted_location]},
                "clientAppTypes": ["all"],
            },
            {"operator": "OR", "builtInControls": ["block"]},
        ),
        policy(
            "CA010", "Block risky agent identities", "enabled",
            {
                "users": {"includeUsers": ["None"]},
                "applications": all_apps,
                "clientApplications": {"includeServicePrincipals": registered_agent_sps},
                "servicePrincipalRiskLevels": ["high", "medium"],
                "clientAppTypes": ["all"],
            },
            {"operator": "OR", "builtInControls": ["block"]},
        ),
    ]

    snapshot = {
        "tenant": {
            "id": "00000000-0000-0000-0000-0000000f4b21",
            "display_name": "Fabrikam (synthetic demo tenant)",
            "collected_at": "2026-12-10T15:00:00Z",
            "source": "fixture",
        },
        "break_glass_upns": break_glass,
        "users": users + guests,
        "conditional_access_policies": policies,
        "role_assignments": role_assignments,
        "role_eligibilities": role_eligibilities,
        "service_principals": service_principals,
    }
    json.dump(snapshot, sys.stdout, indent=2)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
