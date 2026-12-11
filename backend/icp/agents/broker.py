"""Authorization broker for AI-agent tool calls.

Agents never hold standing permissions to business systems. Before every tool
call an agent presents its own Entra workload-identity token to the broker and
asks for a decision. The broker checks, in order:

    1. the identity is a registered agent            (unregistered_identity)
    2. the agent is enabled and not suspended         (agent_suspended)
    3. the agent's owner attestation is current       (attestation_expired)
    4. the tool is granted to this agent              (tool_not_granted)
    5. the destination host is on its allowlist       (egress_denied)
    6. every argument is declared and within policy   (unexpected_argument / argument_violation)
    7. the per-tool hourly budget is not exhausted    (rate_limited)
    8. tools marked requires_approval have a valid,
       single-use human approval bound to this call   (pending_approval)

Every decision is emitted as a structured event to the configured sinks
(Microsoft Sentinel via the Logs Ingestion API in production). Repeated denials
trip a circuit breaker that suspends the agent automatically.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
import uuid
from collections import defaultdict, deque
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import UTC, date, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any

from icp.agents.policy import AgentPolicy, AgentRegistry
from icp.auth.tokens import Principal
from icp.telemetry.sink import EventSink

APPROVAL_TTL_SECONDS = 15 * 60
HOUR = 3600


class Outcome(StrEnum):
    ALLOW = "Allow"
    DENY = "Deny"
    PENDING_APPROVAL = "PendingApproval"


@dataclass(frozen=True)
class AuthorizationRequest:
    tool: str
    args: dict[str, Any] = field(default_factory=dict)
    target_host: str | None = None
    approval_id: str | None = None
    correlation_id: str | None = None

    @classmethod
    def from_json(cls, body: Any) -> AuthorizationRequest:
        if not isinstance(body, dict):
            raise ValueError("request body must be a JSON object")
        tool = body.get("tool")
        if not isinstance(tool, str) or not tool:
            raise ValueError("'tool' is required")
        args = body.get("args")
        if args is None:
            args = {}
        if not isinstance(args, dict):
            raise ValueError("'args' must be an object")
        return cls(
            tool=tool[:128],
            args=args,
            target_host=_opt_str(body.get("target_host"), 253),
            approval_id=_opt_str(body.get("approval_id"), 64),
            correlation_id=_opt_str(body.get("correlation_id"), 64),
        )

    def fingerprint(self) -> str:
        canonical = json.dumps({"tool": self.tool, "args": self.args}, sort_keys=True, default=str)
        return hashlib.sha256(canonical.encode()).hexdigest()


def _opt_str(value: Any, limit: int) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("expected a string")
    return value[:limit]


@dataclass(frozen=True)
class Decision:
    decision_id: str
    outcome: Outcome
    reason: str
    detail: str
    agent_id: str | None
    tool: str
    approval_id: str | None = None
    timestamp: str = field(default_factory=lambda: datetime.now(UTC).isoformat())

    @property
    def allowed(self) -> bool:
        return self.outcome is Outcome.ALLOW

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["outcome"] = self.outcome.value
        data["allowed"] = self.allowed
        return data


@dataclass
class Approval:
    approval_id: str
    agent_id: str
    tool: str
    fingerprint: str
    args_preview: dict[str, Any]
    requested_at: float
    approved_by: str | None = None
    approved_at: float | None = None
    consumed: bool = False

    def expired(self, now: float) -> bool:
        return now - self.requested_at > APPROVAL_TTL_SECONDS

    def public(self) -> dict[str, Any]:
        return {
            "approval_id": self.approval_id,
            "agent_id": self.agent_id,
            "tool": self.tool,
            "args": self.args_preview,
            "requested_at": datetime.fromtimestamp(self.requested_at, UTC).isoformat(),
            "approved_by": self.approved_by,
            "status": "approved" if self.approved_by else "pending",
        }


class AgentStateStore:
    """Suspension state, persisted so a restart never silently re-enables an agent."""

    def __init__(self, path: Path | None) -> None:
        self._path = path
        self._suspended: dict[str, dict[str, Any]] = {}
        if path and path.exists():
            self._suspended = json.loads(path.read_text(encoding="utf-8")).get("suspended", {})

    def is_suspended(self, agent_id: str) -> bool:
        return agent_id in self._suspended

    def suspension(self, agent_id: str) -> dict[str, Any] | None:
        return self._suspended.get(agent_id)

    def suspend(self, agent_id: str, by: str, reason: str) -> None:
        self._suspended[agent_id] = {
            "by": by,
            "reason": reason,
            "at": datetime.now(UTC).isoformat(),
        }
        self._flush()

    def resume(self, agent_id: str) -> bool:
        existed = self._suspended.pop(agent_id, None) is not None
        self._flush()
        return existed

    def _flush(self) -> None:
        if not self._path:
            return
        self._path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"suspended": self._suspended}, indent=2), encoding="utf-8")
        tmp.replace(self._path)


class AuthorizationBroker:
    def __init__(
        self,
        registry: AgentRegistry,
        sink: EventSink,
        state: AgentStateStore,
        clock: Callable[[], float] = time.time,
        today: Callable[[], date] = date.today,
    ) -> None:
        self._registry = registry
        self._sink = sink
        self._state = state
        self._clock = clock
        self._today = today
        self._lock = threading.Lock()
        self._calls: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self._denials: dict[str, deque[float]] = defaultdict(deque)
        self._approvals: dict[str, Approval] = {}

    @property
    def registry(self) -> AgentRegistry:
        return self._registry

    @property
    def state(self) -> AgentStateStore:
        return self._state

    # ----------------------------------------------------------------- decisions
    def decide(self, principal: Principal, request: AuthorizationRequest) -> Decision:
        with self._lock:
            agent = self._registry.by_client_id(principal.client_app_id)
            decision = self._evaluate(agent, request)
            self._record(principal, agent, request, decision)
            if decision.outcome is Outcome.DENY and agent is not None:
                self._trip_breaker_if_needed(agent)
            return decision

    def _evaluate(self, agent: AgentPolicy | None, req: AuthorizationRequest) -> Decision:
        if agent is None:
            return self._deny(None, req, "unregistered_identity", "workload identity is not a registered agent")
        if not agent.enabled or self._state.is_suspended(agent.id):
            return self._deny(agent, req, "agent_suspended", "agent is disabled or suspended")
        if agent.attestation_expired(self._today()):
            return self._deny(agent, req, "attestation_expired", f"owner review was due {agent.review_by}")
        grant = agent.tools.get(req.tool)
        if grant is None:
            return self._deny(agent, req, "tool_not_granted", f"{req.tool} is not granted to {agent.id}")
        if req.target_host is not None and req.target_host.lower() not in agent.egress_allowlist:
            return self._deny(agent, req, "egress_denied", f"{req.target_host} is not on the egress allowlist")
        for name, value in req.args.items():
            rule = grant.args.get(name)
            if rule is None:
                return self._deny(agent, req, "unexpected_argument", f"argument {name!r} is not declared")
            problem = rule.check(value)
            if problem:
                return self._deny(agent, req, "argument_violation", f"argument {name!r} {problem}")
        now = self._clock()
        window = self._calls[(agent.id, req.tool)]
        while window and now - window[0] > HOUR:
            window.popleft()
        if len(window) >= grant.max_calls_per_hour:
            return self._deny(agent, req, "rate_limited", f"hourly budget of {grant.max_calls_per_hour} reached")
        if grant.requires_approval:
            approval = self._consume_approval(agent, req, now)
            if approval is None:
                pending = self._open_approval(agent, req, now)
                return Decision(
                    decision_id=uuid.uuid4().hex,
                    outcome=Outcome.PENDING_APPROVAL,
                    reason="approval_required",
                    detail="a human approver must approve this call",
                    agent_id=agent.id,
                    tool=req.tool,
                    approval_id=pending.approval_id,
                )
        window.append(now)
        return Decision(
            decision_id=uuid.uuid4().hex,
            outcome=Outcome.ALLOW,
            reason="policy_match",
            detail="allowed by agent policy",
            agent_id=agent.id,
            tool=req.tool,
            approval_id=req.approval_id if grant.requires_approval else None,
        )

    @staticmethod
    def _deny(agent: AgentPolicy | None, req: AuthorizationRequest, reason: str, detail: str) -> Decision:
        return Decision(
            decision_id=uuid.uuid4().hex,
            outcome=Outcome.DENY,
            reason=reason,
            detail=detail,
            agent_id=agent.id if agent else None,
            tool=req.tool,
        )

    # ----------------------------------------------------------------- approvals
    def _open_approval(self, agent: AgentPolicy, req: AuthorizationRequest, now: float) -> Approval:
        fp = req.fingerprint()
        for existing in self._approvals.values():
            if (
                existing.agent_id == agent.id
                and existing.fingerprint == fp
                and not existing.consumed
                and not existing.expired(now)
            ):
                return existing
        approval = Approval(
            approval_id=uuid.uuid4().hex,
            agent_id=agent.id,
            tool=req.tool,
            fingerprint=fp,
            args_preview={k: str(v)[:80] for k, v in req.args.items()},
            requested_at=now,
        )
        self._approvals[approval.approval_id] = approval
        return approval

    def _consume_approval(self, agent: AgentPolicy, req: AuthorizationRequest, now: float) -> Approval | None:
        if not req.approval_id:
            return None
        approval = self._approvals.get(req.approval_id)
        if (
            approval is None
            or approval.agent_id != agent.id
            or approval.fingerprint != req.fingerprint()
            or approval.approved_by is None
            or approval.consumed
            or approval.expired(now)
        ):
            return None
        approval.consumed = True
        return approval

    def approve(self, approval_id: str, approver: Principal) -> Approval:
        with self._lock:
            approval = self._approvals.get(approval_id)
            if approval is None or approval.consumed or approval.expired(self._clock()):
                raise KeyError(approval_id)
            if approver.is_workload:
                raise PermissionError("workload identities cannot approve agent actions")
            approval.approved_by = approver.display_name
            approval.approved_at = self._clock()
            self._sink.emit(
                {
                    "EventType": "ApprovalGranted",
                    "ApprovalId": approval.approval_id,
                    "AgentId": approval.agent_id,
                    "Tool": approval.tool,
                    "Actor": approver.display_name,
                    "ActorObjectId": approver.object_id,
                }
            )
            return approval

    def pending_approvals(self) -> list[dict[str, Any]]:
        now = self._clock()
        with self._lock:
            return [
                a.public()
                for a in self._approvals.values()
                if not a.consumed and not a.expired(now)
            ]

    # --------------------------------------------------------- suspend / resume
    def suspend(self, agent_id: str, actor: str, reason: str) -> None:
        with self._lock:
            if self._registry.by_id(agent_id) is None:
                raise KeyError(agent_id)
            self._state.suspend(agent_id, actor, reason)
            self._sink.emit({"EventType": "AgentSuspended", "AgentId": agent_id, "Actor": actor, "Reason": reason})

    def resume(self, agent_id: str, actor: str) -> bool:
        with self._lock:
            if self._registry.by_id(agent_id) is None:
                raise KeyError(agent_id)
            resumed = self._state.resume(agent_id)
            self._denials.pop(agent_id, None)
            self._sink.emit({"EventType": "AgentResumed", "AgentId": agent_id, "Actor": actor})
            return resumed

    def _trip_breaker_if_needed(self, agent: AgentPolicy) -> None:
        cfg = self._registry.circuit_breaker
        now = self._clock()
        window = self._denials[agent.id]
        window.append(now)
        while window and now - window[0] > cfg.window_seconds:
            window.popleft()
        if len(window) >= cfg.max_denials and not self._state.is_suspended(agent.id):
            reason = f"{len(window)} denied calls in {cfg.window_seconds}s"
            self._state.suspend(agent.id, "circuit-breaker", reason)
            self._sink.emit(
                {"EventType": "AgentAutoSuspended", "AgentId": agent.id, "Actor": "circuit-breaker", "Reason": reason}
            )

    # ------------------------------------------------------------------ events
    def _record(
        self,
        principal: Principal,
        agent: AgentPolicy | None,
        req: AuthorizationRequest,
        decision: Decision,
    ) -> None:
        self._sink.emit(
            {
                "EventType": "AuthorizationDecision",
                "DecisionId": decision.decision_id,
                "AgentId": agent.id if agent else "",
                "AgentObjectId": principal.object_id,
                "ClientAppId": principal.client_app_id,
                "Tool": req.tool,
                "Decision": decision.outcome.value,
                "Reason": decision.reason,
                "Detail": decision.detail,
                "RiskTier": agent.risk_tier.value if agent else "",
                "TargetHost": req.target_host or "",
                "ArgsHash": req.fingerprint(),
                "ApprovalId": decision.approval_id or "",
                "CorrelationId": req.correlation_id or "",
            }
        )
