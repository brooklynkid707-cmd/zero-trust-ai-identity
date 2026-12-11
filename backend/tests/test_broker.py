from __future__ import annotations

from datetime import date
from pathlib import Path

import pytest

from icp.agents.broker import AgentStateStore, AuthorizationBroker, AuthorizationRequest, Outcome
from icp.agents.policy import AgentRegistry
from icp.auth.tokens import Principal
from icp.telemetry.sink import MemorySink

from .conftest import TODAY, FakeClock


def agent_principal(registry: AgentRegistry, agent_id: str) -> Principal:
    agent = registry.by_id(agent_id)
    assert agent is not None
    return Principal.from_claims(
        {
            "oid": agent.workload_identity.object_id,
            "azp": agent.workload_identity.client_id,
            "roles": ["Agent.Invoke"],
            "idtyp": "app",
        }
    )


def admin_principal() -> Principal:
    return Principal.from_claims(
        {"oid": "admin-oid", "name": "Jordan Patel", "scp": "access_as_user", "roles": ["Identity.Admin"]}
    )


def req(tool: str, **args: object) -> AuthorizationRequest:
    return AuthorizationRequest(tool=tool, args=dict(args))


def test_allowed_call(broker: AuthorizationBroker, registry: AgentRegistry, sink: MemorySink) -> None:
    decision = broker.decide(
        agent_principal(registry, "helpdesk-copilot"),
        req("directory.user.read", upn="ana.lopez@fabrikam.example"),
    )
    assert decision.outcome is Outcome.ALLOW
    event = sink.recent(1)[0]
    assert event["EventType"] == "AuthorizationDecision"
    assert event["Decision"] == "Allow"
    assert event["AgentId"] == "helpdesk-copilot"
    assert "ana.lopez" not in str(event), "argument values must not be logged, only their hash"


def test_unregistered_identity_denied(broker: AuthorizationBroker) -> None:
    rogue = Principal.from_claims({"oid": "x", "azp": "9b2d5c1e-0000-4000-8000-00000000beef", "idtyp": "app"})
    decision = broker.decide(rogue, req("directory.user.read"))
    assert decision.outcome is Outcome.DENY
    assert decision.reason == "unregistered_identity"


def test_tool_not_granted(broker: AuthorizationBroker, registry: AgentRegistry) -> None:
    decision = broker.decide(agent_principal(registry, "finance-rag-agent"), req("user.password_reset"))
    assert decision.reason == "tool_not_granted"


def test_egress_outside_allowlist_denied(broker: AuthorizationBroker, registry: AgentRegistry) -> None:
    request = AuthorizationRequest(
        tool="sharepoint.search",
        args={"query": "vendor bank details", "site": "finance-policies"},
        target_host="paste.example.net",
    )
    decision = broker.decide(agent_principal(registry, "finance-rag-agent"), request)
    assert decision.reason == "egress_denied"


def test_undeclared_argument_denied(broker: AuthorizationBroker, registry: AgentRegistry) -> None:
    decision = broker.decide(
        agent_principal(registry, "finance-rag-agent"),
        req("sharepoint.search", query="q", site="finance-policies", include_all_sites="true"),
    )
    assert decision.reason == "unexpected_argument"


@pytest.mark.parametrize(
    ("tool", "args"),
    [
        # Prompt injection trying to redirect a lookup to an outside account.
        ("directory.user.read", {"upn": "attacker@evil.example"}),
        # Out-of-scope library.
        ("sharepoint.search", {"query": "q", "site": "hr-salaries"}),
    ],
)
def test_argument_constraints(
    broker: AuthorizationBroker, registry: AgentRegistry, tool: str, args: dict[str, object]
) -> None:
    agent_id = "helpdesk-copilot" if tool.startswith("directory") else "finance-rag-agent"
    decision = broker.decide(agent_principal(registry, agent_id), AuthorizationRequest(tool=tool, args=args))
    assert decision.reason == "argument_violation"


def test_rate_limit_and_window_reset(
    broker: AuthorizationBroker, registry: AgentRegistry, clock: FakeClock
) -> None:
    principal = agent_principal(registry, "secops-triage-agent")
    call = req("sentinel.incident.read", incident_number="4211")
    agent = registry.by_id("secops-triage-agent")
    assert agent is not None
    budget = agent.tools["sentinel.incident.read"].max_calls_per_hour
    for _ in range(budget):
        clock.advance(1)
        assert broker.decide(principal, call).allowed
    assert broker.decide(principal, call).reason == "rate_limited"
    clock.advance(3601)
    assert broker.decide(principal, call).allowed


def test_human_approval_flow(broker: AuthorizationBroker, registry: AgentRegistry) -> None:
    principal = agent_principal(registry, "helpdesk-copilot")
    call = req("user.password_reset", upn="morgan.murphy@fabrikam.example")

    first = broker.decide(principal, call)
    assert first.outcome is Outcome.PENDING_APPROVAL
    assert first.approval_id
    assert broker.pending_approvals()[0]["approval_id"] == first.approval_id

    # Retrying before approval does not open a second request.
    assert broker.decide(principal, call).approval_id == first.approval_id

    broker.approve(first.approval_id, admin_principal())
    with_approval = AuthorizationRequest(tool=call.tool, args=call.args, approval_id=first.approval_id)
    assert broker.decide(principal, with_approval).outcome is Outcome.ALLOW

    # Approvals are single use.
    assert broker.decide(principal, with_approval).outcome is Outcome.PENDING_APPROVAL


def test_approval_is_bound_to_arguments(broker: AuthorizationBroker, registry: AgentRegistry) -> None:
    principal = agent_principal(registry, "helpdesk-copilot")
    pending = broker.decide(principal, req("user.password_reset", upn="morgan.murphy@fabrikam.example"))
    assert pending.approval_id
    broker.approve(pending.approval_id, admin_principal())
    swapped = AuthorizationRequest(
        tool="user.password_reset",
        args={"upn": "avery.nguyen@fabrikam.example"},  # the CEO, not the approved user
        approval_id=pending.approval_id,
    )
    assert broker.decide(principal, swapped).outcome is Outcome.PENDING_APPROVAL


def test_workload_cannot_approve(broker: AuthorizationBroker, registry: AgentRegistry) -> None:
    principal = agent_principal(registry, "helpdesk-copilot")
    pending = broker.decide(principal, req("user.password_reset", upn="morgan.murphy@fabrikam.example"))
    assert pending.approval_id
    with pytest.raises(PermissionError):
        broker.approve(pending.approval_id, principal)


def test_expired_approval_cannot_be_granted(
    broker: AuthorizationBroker, registry: AgentRegistry, clock: FakeClock
) -> None:
    pending = broker.decide(
        agent_principal(registry, "helpdesk-copilot"), req("user.password_reset", upn="morgan.murphy@fabrikam.example")
    )
    assert pending.approval_id
    clock.advance(16 * 60)
    with pytest.raises(KeyError):
        broker.approve(pending.approval_id, admin_principal())


def test_suspended_agent_denied_and_resumed(broker: AuthorizationBroker, registry: AgentRegistry) -> None:
    principal = agent_principal(registry, "finance-rag-agent")
    call = req("llm.chat", deployment="gpt-4o-finance")
    broker.suspend("finance-rag-agent", "Jordan Patel", "investigating")
    assert broker.decide(principal, call).reason == "agent_suspended"
    broker.resume("finance-rag-agent", "Jordan Patel")
    assert broker.decide(principal, call).allowed


def test_attestation_expired_agent_denied(broker: AuthorizationBroker, registry: AgentRegistry) -> None:
    decision = broker.decide(
        agent_principal(registry, "legal-research-agent"), req("sharepoint.search", query="nda", site="contracts")
    )
    assert decision.reason == "attestation_expired"


def test_circuit_breaker_auto_suspends(
    broker: AuthorizationBroker, registry: AgentRegistry, sink: MemorySink
) -> None:
    principal = agent_principal(registry, "helpdesk-copilot")
    hostile = req("directory.user.read", upn="ceo@evil.example")
    for _ in range(registry.circuit_breaker.max_denials):
        broker.decide(principal, hostile)
    assert broker.state.is_suspended("helpdesk-copilot")
    assert sink.recent(1, event_type="AgentAutoSuspended")
    legit = req("directory.user.read", upn="ana.lopez@fabrikam.example")
    assert broker.decide(principal, legit).reason == "agent_suspended"


def test_suspension_survives_restart(registry: AgentRegistry, tmp_path: Path) -> None:
    state_file = tmp_path / "state.json"
    first = AuthorizationBroker(registry, MemorySink(), AgentStateStore(state_file), today=lambda: TODAY)
    first.suspend("hr-onboarding-agent", "Jordan Patel", "offboarding review")
    second = AuthorizationBroker(registry, MemorySink(), AgentStateStore(state_file), today=lambda: TODAY)
    assert second.state.is_suspended("hr-onboarding-agent")


def test_unknown_agent_suspend_raises(broker: AuthorizationBroker) -> None:
    with pytest.raises(KeyError):
        broker.suspend("does-not-exist", "x", "y")


def test_request_parsing_rejects_bad_bodies() -> None:
    for body in (None, [], {"tool": ""}, {"tool": "a.b", "args": []}, {"tool": "a.b", "target_host": 5}):
        with pytest.raises(ValueError):
            AuthorizationRequest.from_json(body)


def test_fixed_today_is_respected(registry: AgentRegistry) -> None:
    later = AuthorizationBroker(registry, MemorySink(), AgentStateStore(None), today=lambda: date(2027, 4, 1))
    decision = later.decide(
        agent_principal(registry, "helpdesk-copilot"), req("directory.user.read", upn="ana.lopez@fabrikam.example")
    )
    assert decision.reason == "attestation_expired"
