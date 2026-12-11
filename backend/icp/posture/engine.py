"""Identity posture engine.

Turns a TenantSnapshot plus the agent registry into metrics, findings and a
0-100 score. Rules map to the controls in the architecture:

    MFA-*    authentication strength for the workforce
    CA-*     Conditional Access coverage, legacy auth, risk, workload identities
    PIM-*    least privilege and just-in-time admin
    AGENT-*  AI agent identities: registration, permissions, attestation
    RISK-*   Entra ID Protection risk that has not been remediated
"""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import date
from typing import Any

from icp.agents.policy import AgentRegistry
from icp.posture.models import TenantSnapshot

AGENT_IDENTITY_PREFIX = "app-agent-"

PRIVILEGED_ROLES: dict[str, str] = {
    "62e90394-69f5-4237-9190-012177145e10": "Global Administrator",
    "e8611ab8-c189-46e8-94e1-60213ab1f814": "Privileged Role Administrator",
    "194ae4cb-b126-40b2-bd5b-6091b380977d": "Security Administrator",
    "b1be1c3e-b65d-4f19-8427-f6fa0d97feb9": "Conditional Access Administrator",
    "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3": "Application Administrator",
    "158c047a-c907-4556-b7ef-446551a6b5f7": "Cloud Application Administrator",
    "fe930be7-5e62-47db-91af-98c3a49a38b1": "User Administrator",
    "29232cdf-9323-42fd-ade2-1d097af3e4de": "Exchange Administrator",
    "7be44c8a-adaf-4e2a-84d6-ab2649e08a13": "Privileged Authentication Administrator",
}
GLOBAL_ADMIN = "62e90394-69f5-4237-9190-012177145e10"

HIGH_RISK_GRAPH_PERMISSIONS = frozenset(
    {
        "Directory.ReadWrite.All",
        "RoleManagement.ReadWrite.Directory",
        "AppRoleAssignment.ReadWrite.All",
        "Application.ReadWrite.All",
        "User.ReadWrite.All",
        "Group.ReadWrite.All",
        "Mail.ReadWrite",
        "Mail.Send",
        "Sites.FullControl.All",
        "Files.ReadWrite.All",
        "Policy.ReadWrite.ConditionalAccess",
    }
)

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    title: str
    detail: str
    entity: str
    remediation: str


@dataclass(frozen=True)
class Control:
    """One scored control. `passing` is the fraction of the population that meets it."""

    key: str
    label: str
    weight: int
    passing: float

    @property
    def points(self) -> float:
        return round(self.weight * max(0.0, min(1.0, self.passing)), 1)


@dataclass
class PostureReport:
    tenant: dict[str, Any]
    score: int
    metrics: dict[str, Any]
    controls: list[Control] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        counts = Counter(f.severity for f in self.findings)
        return {
            "tenant": self.tenant,
            "score": self.score,
            "metrics": self.metrics,
            "controls": [
                {"key": c.key, "label": c.label, "weight": c.weight, "points": c.points} for c in self.controls
            ],
            "finding_counts": {s: counts.get(s, 0) for s in SEVERITY_ORDER},
            "findings": [asdict(f) for f in self.findings],
        }


# ---------------------------------------------------------------- CA helpers
def _enabled(policy: dict[str, Any]) -> bool:
    return policy.get("state") == "enabled"


def _cond(policy: dict[str, Any], *path: str) -> Any:
    node: Any = policy.get("conditions") or {}
    for key in path:
        node = (node or {}).get(key)
    return node


def _targets_all_users(policy: dict[str, Any]) -> bool:
    return "All" in (_cond(policy, "users", "includeUsers") or [])


def _grant(policy: dict[str, Any]) -> dict[str, Any]:
    return policy.get("grantControls") or {}


def _requires_mfa(policy: dict[str, Any]) -> bool:
    grant = _grant(policy)
    return "mfa" in (grant.get("builtInControls") or []) or bool(grant.get("authenticationStrength"))


def _is_mfa_baseline(policy: dict[str, Any]) -> bool:
    """An unconditional all-users, all-apps MFA policy. Risk-based policies do not count."""
    unconditional = not (
        _cond(policy, "signInRiskLevels") or _cond(policy, "userRiskLevels") or _cond(policy, "locations")
    )
    all_apps = "All" in (_cond(policy, "applications", "includeApplications") or [])
    return _targets_all_users(policy) and all_apps and unconditional and _requires_mfa(policy)


def _blocks(policy: dict[str, Any]) -> bool:
    return "block" in (_grant(policy).get("builtInControls") or [])


def _is_legacy_auth_block(policy: dict[str, Any]) -> bool:
    apps = set(_cond(policy, "clientAppTypes") or [])
    return _blocks(policy) and {"exchangeActiveSync", "other"}.issubset(apps)


def _workload_targets(policy: dict[str, Any]) -> set[str]:
    return set(_cond(policy, "clientApplications", "includeServicePrincipals") or [])


# ------------------------------------------------------------------ engine
def evaluate(snapshot: TenantSnapshot, registry: AgentRegistry, today: date | None = None) -> PostureReport:
    today = today or date.today()
    findings: list[Finding] = []
    break_glass = snapshot.break_glass_ids()
    users = [u for u in snapshot.users if u.account_enabled and u.user_type == "Member"]
    people = [u for u in users if u.id not in break_glass]
    policies = snapshot.conditional_access_policies
    enabled = [p for p in policies if _enabled(p)]

    # ---- MFA
    unregistered = [u for u in people if not u.mfa_registered]
    for user in unregistered:
        findings.append(
            Finding(
                "MFA-001",
                "high",
                "User has no MFA method registered",
                f"{user.upn} can only sign in with a password.",
                user.upn,
                "Require registration via the Authentication methods registration campaign; "
                "issue a Temporary Access Pass for passwordless onboarding.",
            )
        )

    privileged_ids = {
        a.principal_id for a in snapshot.role_assignments if a.role_template_id in PRIVILEGED_ROLES
    } | {e.principal_id for e in snapshot.role_eligibilities if e.role_template_id in PRIVILEGED_ROLES}
    by_id = snapshot.user_by_id()
    privileged_people = privileged_ids - break_glass
    weak_admins = 0
    for pid in sorted(privileged_people):
        admin = by_id.get(pid)
        if admin and not admin.phishing_resistant:
            weak_admins += 1
            findings.append(
                Finding(
                    "MFA-002",
                    "medium",
                    "Privileged user lacks phishing-resistant MFA",
                    f"{admin.upn} holds or is eligible for an admin role but has no FIDO2, "
                    "Windows Hello or certificate-based method.",
                    admin.upn,
                    "Register a FIDO2 key or Windows Hello for Business and enforce the "
                    "'Phishing-resistant MFA' authentication strength for admin roles.",
                )
            )

    # ---- Conditional Access
    if not any(_is_mfa_baseline(p) for p in enabled):
        findings.append(
            Finding(
                "CA-001",
                "critical",
                "No enabled policy requires MFA for all users",
                "At least one user can authenticate with a single factor.",
                "Conditional Access",
                "Enable a policy that targets All users and All resources with an MFA "
                "authentication strength, excluding only break-glass accounts.",
            )
        )
    if not any(_is_legacy_auth_block(p) for p in enabled):
        findings.append(
            Finding(
                "CA-002",
                "high",
                "Legacy authentication is not blocked",
                "Basic-auth protocols bypass MFA and are the main password-spray target.",
                "Conditional Access",
                "Enable a block policy for client app types exchangeActiveSync and other.",
            )
        )
    for policy in policies:
        if policy.get("state") == "enabledForReportingButNotEnforced":
            findings.append(
                Finding(
                    "CA-003",
                    "low",
                    "Policy is still in report-only mode",
                    f"'{policy.get('displayName')}' is evaluated but not enforced.",
                    str(policy.get("displayName")),
                    "Review sign-in logs for impact (Report-only tab), then switch to On.",
                )
            )
    if break_glass:
        for policy in enabled:
            if _targets_all_users(policy):
                excluded = set(_cond(policy, "users", "excludeUsers") or [])
                missing = break_glass - excluded
                if missing:
                    findings.append(
                        Finding(
                            "CA-004",
                            "medium",
                            "Break-glass account not excluded from an all-users policy",
                            f"'{policy.get('displayName')}' could lock out emergency access.",
                            str(policy.get("displayName")),
                            "Exclude both break-glass accounts and alert on any sign-in by them.",
                        )
                    )
    agent_sps = [sp for sp in snapshot.service_principals if sp.display_name.startswith(AGENT_IDENTITY_PREFIX)]
    covered = set().union(*(_workload_targets(p) for p in enabled)) if enabled else set()
    uncovered = [sp for sp in agent_sps if sp.id not in covered and "ServicePrincipalsInMyTenant" not in covered]
    for sp in uncovered:
        findings.append(
            Finding(
                "CA-005",
                "high",
                "Agent identity not covered by a workload-identity policy",
                f"{sp.display_name} can obtain tokens from any network location.",
                sp.display_name,
                "Add the identity to the 'Agents - allowed locations only' workload identity policy.",
            )
        )
    if not any(_enabled(p) and _cond(p, "signInRiskLevels") for p in policies):
        findings.append(
            Finding(
                "CA-006",
                "medium",
                "No sign-in risk policy",
                "Risky sign-ins detected by Entra ID Protection are not challenged.",
                "Conditional Access",
                "Require MFA for medium sign-in risk and block high sign-in risk.",
            )
        )
    if not any(
        _cond(p, "applications", "includeAuthenticationContextClassReferences") for p in enabled
    ):
        findings.append(
            Finding(
                "CA-007",
                "medium",
                "No authentication context for privileged actions",
                "Approving agent actions and suspending agents do not trigger step-up authentication.",
                "Conditional Access",
                "Publish authentication context c1 and bind it to a phishing-resistant MFA policy.",
            )
        )

    # ---- Privileged access
    standing = [
        a
        for a in snapshot.role_assignments
        if a.role_template_id in PRIVILEGED_ROLES and a.is_standing and a.principal_id not in break_glass
    ]
    for assignment in standing:
        who = by_id[assignment.principal_id].upn if assignment.principal_id in by_id else assignment.principal_id
        findings.append(
            Finding(
                "PIM-001",
                "high",
                "Standing privileged role assignment",
                f"{who} is permanently assigned {assignment.role_name}.",
                who,
                "Convert to a PIM eligible assignment with approval and a 4-hour activation limit.",
            )
        )
    ga_principals = {
        a.principal_id for a in snapshot.role_assignments if a.role_template_id == GLOBAL_ADMIN
    } | {e.principal_id for e in snapshot.role_eligibilities if e.role_template_id == GLOBAL_ADMIN}
    if len(ga_principals) > 5:
        findings.append(
            Finding(
                "PIM-002",
                "medium",
                "Too many Global Administrators",
                f"{len(ga_principals)} principals hold or can activate Global Administrator.",
                "Global Administrator",
                "Keep Global Administrator to fewer than five principals including break-glass; "
                "move day-to-day work to scoped roles.",
            )
        )

    # ---- AI agent identities
    registered_clients = {a.workload_identity.client_id for a in registry.agents}
    tenant_clients = {sp.app_id.lower() for sp in snapshot.service_principals}
    for sp in agent_sps:
        risky = sorted(HIGH_RISK_GRAPH_PERMISSIONS.intersection(sp.graph_permissions))
        if risky:
            findings.append(
                Finding(
                    "AGENT-001",
                    "critical",
                    "Agent identity holds high-privilege Graph permissions",
                    f"{sp.display_name} has {', '.join(risky)}. A prompt-injected agent could use these directly.",
                    sp.display_name,
                    "Remove the app role assignments and route the capability through a broker tool "
                    "with argument constraints.",
                )
            )
        if sp.app_id.lower() not in registered_clients:
            findings.append(
                Finding(
                    "AGENT-002",
                    "high",
                    "Unregistered agent identity",
                    f"{sp.display_name} follows the agent naming convention but has no owner or policy "
                    "in the agent registry.",
                    sp.display_name,
                    "Register it with an accountable owner and least-privilege tools, or delete the identity.",
                )
            )
    for agent in registry.agents:
        if agent.workload_identity.client_id not in tenant_clients:
            findings.append(
                Finding(
                    "AGENT-003",
                    "low",
                    "Registry entry has no identity in the tenant",
                    f"{agent.id} is registered but its workload identity was not found in the tenant.",
                    agent.id,
                    "Remove the stale entry or redeploy the identity.",
                )
            )
        if agent.attestation_expired(today):
            findings.append(
                Finding(
                    "AGENT-004",
                    "medium",
                    "Agent owner attestation overdue",
                    f"{agent.id} was due for owner review on {agent.review_by}; the broker now denies its calls.",
                    agent.id,
                    "Owner re-attests scope and purpose, then bump review_by in agents.yaml.",
                )
            )

    current_clients = {a.workload_identity.client_id for a in registry.agents if not a.attestation_expired(today)}
    agents_current = sum(1 for sp in agent_sps if sp.app_id.lower() in current_clients)
    overprivileged = sum(1 for sp in agent_sps if HIGH_RISK_GRAPH_PERMISSIONS.intersection(sp.graph_permissions))

    # ---- Identity Protection
    for user in people:
        if user.risk_level == "high" and user.risk_state == "atRisk":
            findings.append(
                Finding(
                    "RISK-001",
                    "high",
                    "High-risk user not remediated",
                    f"Entra ID Protection rates {user.upn} as high risk.",
                    user.upn,
                    "Revoke sessions, require secure password change, and investigate sign-ins.",
                )
            )

    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.rule, f.entity))

    eligible_privileged = {
        e.principal_id for e in snapshot.role_eligibilities if e.role_template_id in PRIVILEGED_ROLES
    }
    metrics = {
        "users": len(people),
        "mfa_registered_pct": _pct(len(people) - len(unregistered), len(people)),
        "phishing_resistant_pct": _pct(sum(1 for u in people if u.phishing_resistant), len(people)),
        "ca_policies_enabled": len(enabled),
        "ca_policies_report_only": sum(1 for p in policies if p.get("state") == "enabledForReportingButNotEnforced"),
        "legacy_auth_blocked": any(_is_legacy_auth_block(p) for p in enabled),
        "privileged_standing": len(standing),
        "privileged_eligible": len(eligible_privileged - break_glass),
        "break_glass_accounts": len(break_glass),
        "global_admin_principals": len(ga_principals),
        "agent_identities": len(agent_sps),
        "agents_registered": len(registry.agents),
        "agents_overprivileged": overprivileged,
        "high_risk_users": sum(1 for u in people if u.risk_level == "high" and u.risk_state == "atRisk"),
    }
    rules_hit = {f.rule for f in findings}
    standing_people = {a.principal_id for a in standing}
    privileged_total = len(privileged_people | standing_people)
    controls = [
        Control("mfa", "Workforce MFA registration", 15, _frac(len(people) - len(unregistered), len(people))),
        Control(
            "admin_phish_resistant",
            "Phishing-resistant MFA for admins",
            10,
            _frac(len(privileged_people) - weak_admins, len(privileged_people)),
        ),
        Control("ca_mfa_baseline", "MFA required for all users", 15, 0.0 if "CA-001" in rules_hit else 1.0),
        Control("legacy_auth", "Legacy authentication blocked", 10, 0.0 if "CA-002" in rules_hit else 1.0),
        Control("risk_policies", "Sign-in risk policies", 5, 0.0 if "CA-006" in rules_hit else 1.0),
        Control("step_up", "Step-up for privileged actions", 5, 0.0 if "CA-007" in rules_hit else 1.0),
        Control(
            "workload_ca",
            "Agent identities under workload CA",
            10,
            _frac(len(agent_sps) - len(uncovered), len(agent_sps)),
        ),
        Control(
            "jit_admin",
            "Just-in-time admin (no standing access)",
            10,
            _frac(len(privileged_people - standing_people), privileged_total),
        ),
        Control(
            "agent_least_privilege",
            "Agent least privilege",
            10,
            _frac(len(agent_sps) - overprivileged, len(agent_sps)),
        ),
        Control("agent_governance", "Agents registered and attested", 5, _frac(agents_current, len(agent_sps))),
        Control("risk_remediation", "High-risk users remediated", 5, 0.0 if metrics["high_risk_users"] else 1.0),
    ]
    return PostureReport(
        tenant=snapshot.tenant.model_dump(),
        score=round(sum(c.points for c in controls)),
        metrics=metrics,
        controls=controls,
        findings=findings,
    )


def _pct(part: int, whole: int) -> float:
    return round(100.0 * part / whole, 1) if whole else 100.0


def _frac(part: float, whole: float) -> float:
    return part / whole if whole else 1.0
