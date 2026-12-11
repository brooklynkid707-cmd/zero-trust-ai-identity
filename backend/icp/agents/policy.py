"""Agent registry: the single source of truth for which AI agents exist, which
Entra workload identity each one runs as, and exactly what each may do.

The registry is deny-by-default. An agent can call a tool only if the tool is
listed under that agent, every argument it sends is declared and passes its
constraint, and the destination host is on the agent's egress allowlist.
"""

from __future__ import annotations

import re
from datetime import date
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

GUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
SLUG = re.compile(r"^[a-z][a-z0-9-]{2,62}$")
TOOL = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$")


class RiskTier(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ArgRule(Strict):
    max_len: Annotated[int, Field(gt=0, le=4096)] = 256
    pattern: str | None = None
    allow: tuple[str, ...] | None = None

    @field_validator("pattern")
    @classmethod
    def _compiles(cls, value: str | None) -> str | None:
        if value is not None:
            try:
                re.compile(value)
            except re.error as exc:
                raise ValueError(f"invalid regular expression: {exc}") from exc
        return value

    def check(self, value: object) -> str | None:
        """Return a violation message, or None when the value is acceptable."""
        if not isinstance(value, (str, int, float, bool)):
            return "value must be a scalar"
        text = str(value)
        if len(text) > self.max_len:
            return f"longer than {self.max_len} characters"
        if self.allow is not None and text not in self.allow:
            return "not in the allowed set"
        if self.pattern is not None and not re.fullmatch(self.pattern, text):
            return "does not match the required pattern"
        return None


class ToolGrant(Strict):
    description: str = ""
    requires_approval: bool = False
    max_calls_per_hour: Annotated[int, Field(gt=0, le=10_000)] = 60
    args: dict[str, ArgRule] = Field(default_factory=dict)


class WorkloadIdentity(Strict):
    """The agent's single-tenant app registration (authenticates with a federated credential, no secret)."""

    client_id: str
    object_id: str

    @field_validator("client_id", "object_id")
    @classmethod
    def _guid(cls, value: str) -> str:
        if not GUID.match(value):
            raise ValueError("must be a GUID")
        return value.lower()


class AgentPolicy(Strict):
    id: str
    display_name: str
    description: str = ""
    owner: str
    workload_identity: WorkloadIdentity
    risk_tier: RiskTier
    review_by: date
    enabled: bool = True
    egress_allowlist: tuple[str, ...] = ()
    tools: dict[str, ToolGrant]

    @field_validator("id")
    @classmethod
    def _slug(cls, value: str) -> str:
        if not SLUG.match(value):
            raise ValueError("agent id must be a lowercase slug")
        return value

    @field_validator("owner")
    @classmethod
    def _owner(cls, value: str) -> str:
        if "@" not in value:
            raise ValueError("owner must be an accountable mailbox or UPN")
        return value

    @field_validator("tools")
    @classmethod
    def _tool_names(cls, value: dict[str, ToolGrant]) -> dict[str, ToolGrant]:
        if not value:
            raise ValueError("an agent must be granted at least one tool")
        for name in value:
            if not TOOL.match(name):
                raise ValueError(f"tool name {name!r} must look like 'domain.action'")
        return value

    @model_validator(mode="after")
    def _high_risk_needs_approval(self) -> AgentPolicy:
        if self.risk_tier is RiskTier.HIGH:
            writes = [n for n, g in self.tools.items() if _is_write(n) and not g.requires_approval]
            if writes:
                raise ValueError(f"high-risk agent {self.id} has write tools without approval: {writes}")
        return self

    def attestation_expired(self, today: date | None = None) -> bool:
        return (today or date.today()) > self.review_by


def _is_write(tool_name: str) -> bool:
    verb = tool_name.rsplit(".", 1)[-1]
    return not verb.startswith(("read", "list", "get", "search", "query"))


class CircuitBreaker(Strict):
    max_denials: Annotated[int, Field(gt=0)] = 5
    window_seconds: Annotated[int, Field(gt=0)] = 600


class AgentRegistry(Strict):
    version: int = 1
    circuit_breaker: CircuitBreaker = CircuitBreaker()
    agents: tuple[AgentPolicy, ...]

    @model_validator(mode="after")
    def _unique(self) -> AgentRegistry:
        ids = [a.id for a in self.agents]
        clients = [a.workload_identity.client_id for a in self.agents]
        if len(ids) != len(set(ids)):
            raise ValueError("agent ids must be unique")
        if len(clients) != len(set(clients)):
            raise ValueError("each agent must run as its own workload identity")
        return self

    def by_id(self, agent_id: str) -> AgentPolicy | None:
        return next((a for a in self.agents if a.id == agent_id), None)

    def by_client_id(self, client_id: str) -> AgentPolicy | None:
        wanted = client_id.lower()
        return next((a for a in self.agents if a.workload_identity.client_id == wanted), None)


def load_registry(path: Path) -> AgentRegistry:
    with path.open(encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    return AgentRegistry.model_validate(data)
