from __future__ import annotations

import copy

from icp.agents.policy import AgentRegistry
from icp.posture.engine import evaluate
from icp.posture.models import TenantSnapshot

from .conftest import TODAY


def rules(snapshot: TenantSnapshot, registry: AgentRegistry) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for finding in evaluate(snapshot, registry, TODAY).findings:
        out.setdefault(finding.rule, []).append(finding.entity)
    return out


def test_demo_tenant_findings(snapshot: TenantSnapshot, registry: AgentRegistry) -> None:
    found = rules(snapshot, registry)
    assert found["AGENT-001"] == ["app-agent-marketing-content-bot"]
    assert found["AGENT-002"] == ["app-agent-marketing-content-bot"]
    assert found["CA-005"] == ["app-agent-marketing-content-bot"]
    assert sorted(found["MFA-001"]) == ["remy.okafor@fabrikam.example", "shay.silva@fabrikam.example"]
    assert found["PIM-001"] == ["finley.haddad@fabrikam.example"]
    assert found["AGENT-004"] == ["legal-research-agent"]
    assert found["RISK-001"] == ["tatum.kowalski@fabrikam.example"]
    # Controls that are in place produce no findings.
    for rule in ("CA-001", "CA-002", "CA-004", "CA-006", "CA-007", "PIM-002", "AGENT-003"):
        assert rule not in found, rule


def test_break_glass_is_never_a_finding(snapshot: TenantSnapshot, registry: AgentRegistry) -> None:
    report = evaluate(snapshot, registry, TODAY)
    assert not [f for f in report.findings if f.entity.startswith("bg-admin")]
    assert report.metrics["break_glass_accounts"] == 2


def test_disabled_and_guest_users_excluded_from_mfa_metric(snapshot: TenantSnapshot, registry: AgentRegistry) -> None:
    report = evaluate(snapshot, registry, TODAY)
    members = [u for u in snapshot.users if u.user_type == "Member" and u.account_enabled]
    assert report.metrics["users"] == len(members) - 2  # minus break-glass


def test_score_and_controls(snapshot: TenantSnapshot, registry: AgentRegistry) -> None:
    report = evaluate(snapshot, registry, TODAY)
    assert sum(c.weight for c in report.controls) == 100
    assert 0 <= report.score <= 100
    assert report.score == round(sum(c.points for c in report.controls))
    data = report.to_dict()
    assert data["finding_counts"]["critical"] == 1


def test_missing_baseline_policies_detected(snapshot: TenantSnapshot, registry: AgentRegistry) -> None:
    stripped = copy.deepcopy(snapshot)
    removed = ("CA001", "CA002", "CA004", "CA005", "CA008")
    stripped.conditional_access_policies = [
        p for p in stripped.conditional_access_policies if not str(p["displayName"]).startswith(removed)
    ]
    found = rules(stripped, registry)
    for rule in ("CA-001", "CA-002", "CA-006", "CA-007"):
        assert rule in found, rule
    assert evaluate(stripped, registry, TODAY).score < evaluate(snapshot, registry, TODAY).score


def test_report_only_policy_does_not_count_as_enforced(snapshot: TenantSnapshot, registry: AgentRegistry) -> None:
    changed = copy.deepcopy(snapshot)
    for policy in changed.conditional_access_policies:
        if str(policy["displayName"]).startswith("CA002"):
            policy["state"] = "enabledForReportingButNotEnforced"
    assert "CA-002" in rules(changed, registry)


def test_break_glass_not_excluded_is_flagged(snapshot: TenantSnapshot, registry: AgentRegistry) -> None:
    changed = copy.deepcopy(snapshot)
    changed.conditional_access_policies[0]["conditions"]["users"]["excludeUsers"] = []
    assert "CA-004" in rules(changed, registry)


def test_too_many_global_admins(snapshot: TenantSnapshot, registry: AgentRegistry) -> None:
    changed = copy.deepcopy(snapshot)
    extra = [u for u in changed.users if u.upn.startswith(("kai.", "logan.", "morgan."))]
    ga = changed.role_eligibilities[0]
    for user in extra:
        changed.role_eligibilities.append(ga.model_copy(update={"principal_id": user.id}))
    assert "PIM-002" in rules(changed, registry)
