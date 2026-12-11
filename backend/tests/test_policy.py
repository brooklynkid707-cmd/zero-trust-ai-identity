from __future__ import annotations

from datetime import date
from typing import Any

import pytest
from pydantic import ValidationError

from icp.agents.policy import AgentRegistry, ArgRule

from .conftest import AGENTS


def _agent(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "id": "test-agent",
        "display_name": "Test",
        "owner": "owner@fabrikam.example",
        "workload_identity": {
            "client_id": "11111111-1111-1111-1111-111111111111",
            "object_id": "22222222-2222-2222-2222-222222222222",
        },
        "risk_tier": "low",
        "review_by": "2027-01-01",
        "tools": {"directory.user.read": {}},
    }
    base.update(overrides)
    return base


def test_repo_registry_is_valid() -> None:
    import yaml

    registry = AgentRegistry.model_validate(yaml.safe_load(AGENTS.read_text(encoding="utf-8")))
    assert len(registry.agents) >= 4
    assert registry.by_id("helpdesk-copilot") is not None


def test_client_id_lookup_is_case_insensitive(registry: AgentRegistry) -> None:
    agent = registry.by_id("helpdesk-copilot")
    assert agent is not None
    assert registry.by_client_id(agent.workload_identity.client_id.upper()) == agent


def test_duplicate_agent_ids_rejected() -> None:
    second = _agent(workload_identity={
        "client_id": "33333333-3333-3333-3333-333333333333",
        "object_id": "44444444-4444-4444-4444-444444444444",
    })
    with pytest.raises(ValidationError, match="unique"):
        AgentRegistry.model_validate({"agents": [_agent(), second]})


def test_shared_workload_identity_rejected() -> None:
    with pytest.raises(ValidationError, match="own workload identity"):
        AgentRegistry.model_validate({"agents": [_agent(), _agent(id="other-agent")]})


def test_high_risk_write_tool_needs_approval() -> None:
    bad = _agent(risk_tier="high", tools={"directory.group.add_member": {}})
    with pytest.raises(ValidationError, match="without approval"):
        AgentRegistry.model_validate({"agents": [bad]})
    good = _agent(risk_tier="high", tools={"directory.group.add_member": {"requires_approval": True}})
    AgentRegistry.model_validate({"agents": [good]})


@pytest.mark.parametrize(
    "overrides",
    [
        {"id": "Not_A_Slug"},
        {"owner": "nobody"},
        {"tools": {}},
        {"tools": {"badname": {}}},
        {"workload_identity": {"client_id": "not-a-guid", "object_id": "22222222-2222-2222-2222-222222222222"}},
        {"unexpected_field": True},
    ],
)
def test_invalid_agents_rejected(overrides: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        AgentRegistry.model_validate({"agents": [_agent(**overrides)]})


def test_attestation_expiry() -> None:
    registry = AgentRegistry.model_validate({"agents": [_agent(review_by="2026-11-30")]})
    agent = registry.agents[0]
    assert agent.attestation_expired(date(2026, 12, 1))
    assert not agent.attestation_expired(date(2026, 11, 30))


def test_arg_rule_checks() -> None:
    rule = ArgRule(max_len=20, pattern=r"^[a-z]+@fabrikam\.example$")
    assert rule.check("ana@fabrikam.example") is None
    assert rule.check("ana@evil.example") == "does not match the required pattern"
    assert rule.check("x" * 21) == "longer than 20 characters"
    assert rule.check({"nested": "object"}) == "value must be a scalar"
    assert ArgRule(allow=("low", "high")).check("medium") == "not in the allowed set"


def test_invalid_regex_rejected() -> None:
    with pytest.raises(ValidationError):
        ArgRule(pattern="([unclosed")
