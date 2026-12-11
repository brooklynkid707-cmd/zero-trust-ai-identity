"""Static checks for the Sentinel content in /detections.

Terraform turns each analytics YAML into an azurerm_sentinel_alert_rule_scheduled,
so these tests catch the mistakes that would otherwise only surface at deploy time.
"""

from __future__ import annotations

import re
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml

from icp.config import REPO_ROOT

ANALYTICS = sorted((REPO_ROOT / "detections" / "analytics").glob("*.yaml"))
HUNTING = sorted((REPO_ROOT / "detections" / "hunting").glob("*.kql"))

REQUIRED = {
    "id", "name", "description", "severity", "frequency", "period",
    "trigger_operator", "trigger_threshold", "tactics", "techniques", "query",
}
SEVERITIES = {"High", "Medium", "Low", "Informational"}
TACTICS = {
    "Reconnaissance", "ResourceDevelopment", "InitialAccess", "Execution", "Persistence", "PrivilegeEscalation",
    "DefenseEvasion", "CredentialAccess", "Discovery", "LateralMovement", "Collection", "CommandAndControl",
    "Exfiltration", "Impact",
}
KNOWN_TABLES = {
    "AgentAuthz_CL", "AuditLogs", "SigninLogs", "AADServicePrincipalSignInLogs",
    "AADManagedIdentitySignInLogs", "AADNonInteractiveUserSignInLogs",
}
ISO = re.compile(r"^P(?:(?P<d>\d+)D)?(?:T(?:(?P<h>\d+)H)?(?:(?P<m>\d+)M)?)?$")


def duration(value: str) -> timedelta:
    match = ISO.match(value)
    assert match and value not in {"P", "PT"}, f"not an ISO 8601 duration: {value}"
    return timedelta(
        days=int(match["d"] or 0), hours=int(match["h"] or 0), minutes=int(match["m"] or 0)
    )


def load(path: Path) -> dict[str, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def balanced(query: str) -> bool:
    stack: list[str] = []
    pairs = {")": "(", "]": "[", "}": "{"}
    in_string: str | None = None
    for ch in query:
        if in_string:
            if ch == in_string:
                in_string = None
            continue
        if ch in "\"'":
            in_string = ch
        elif ch in "([{":
            stack.append(ch)
        elif ch in pairs:
            if not stack or stack.pop() != pairs[ch]:
                return False
    return not stack and in_string is None


def test_there_are_detections() -> None:
    assert len(ANALYTICS) >= 10
    assert len(HUNTING) >= 3


@pytest.mark.parametrize("path", ANALYTICS, ids=lambda p: p.stem)
def test_analytics_rule_schema(path: Path) -> None:
    rule = load(path)
    assert REQUIRED <= rule.keys(), REQUIRED - rule.keys()
    assert path.name.startswith(rule["id"] + "-")
    assert rule["severity"] in SEVERITIES
    assert rule["trigger_operator"] in {"gt", "lt", "eq", "ne"}
    assert set(rule["tactics"]) <= TACTICS
    assert all(re.fullmatch(r"T\d{4}", t) for t in rule["techniques"])
    frequency, period = duration(rule["frequency"]), duration(rule["period"])
    assert timedelta(minutes=5) <= frequency <= timedelta(days=14)
    assert frequency <= period <= timedelta(days=14)


@pytest.mark.parametrize("path", ANALYTICS, ids=lambda p: p.stem)
def test_analytics_query_sanity(path: Path) -> None:
    query = load(path)["query"].replace("__PIPELINE_IDENTITIES__", '["sp-pipeline"]')
    assert balanced(query), "unbalanced brackets or quotes"
    tables = set(re.findall(r"\b([A-Za-z]+(?:_CL)?)\b(?=\s*\n?\s*\|)", query)) & (KNOWN_TABLES | {"AgentAuthz_CL"})
    assert tables, "query should read from a known table"
    assert "__" not in query, "unreplaced template placeholder"


def test_rule_ids_unique() -> None:
    ids = [load(p)["id"] for p in ANALYTICS]
    assert len(ids) == len(set(ids))


@pytest.mark.parametrize("path", HUNTING, ids=lambda p: p.stem)
def test_hunting_queries(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    body = "\n".join(line for line in text.splitlines() if not line.strip().startswith("//"))
    assert body.strip()
    assert balanced(body)


def test_agent_table_columns_match_broker_events() -> None:
    """Every field the broker emits must exist in the AgentAuthz_CL schema in Terraform."""
    tf = (REPO_ROOT / "infra" / "terraform" / "modules" / "sentinel" / "main.tf").read_text(encoding="utf-8")
    declared = set(re.findall(r'\{ name = "(\w+)", type = "\w+" \}', tf))
    broker = (REPO_ROOT / "backend" / "icp" / "agents" / "broker.py").read_text(encoding="utf-8")
    emitted = set(re.findall(r'"([A-Z][A-Za-z]+)":', broker))
    assert emitted <= declared, emitted - declared
