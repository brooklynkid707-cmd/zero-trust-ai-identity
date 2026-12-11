from __future__ import annotations

from collections.abc import Iterator
from datetime import date
from pathlib import Path

import pytest
from flask import Flask
from flask.testing import FlaskClient

from icp.agents.broker import AgentStateStore, AuthorizationBroker
from icp.agents.policy import AgentRegistry, load_registry
from icp.app import create_app
from icp.auth.dev_issuer import DevTokenIssuer
from icp.config import REPO_ROOT, Settings
from icp.posture.models import TenantSnapshot
from icp.telemetry.sink import MemorySink

# Tests run against a fixed calendar day so attestation dates in agents.yaml
# do not make the suite time-dependent.
TODAY = date(2026, 12, 10)
FIXTURE = REPO_ROOT / "backend" / "icp" / "posture" / "fixtures" / "demo_tenant.json"
AGENTS = REPO_ROOT / "policies" / "agents" / "agents.yaml"


class FakeClock:
    def __init__(self, start: float = 1_800_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture
def registry() -> AgentRegistry:
    return load_registry(AGENTS)


@pytest.fixture
def snapshot() -> TenantSnapshot:
    return TenantSnapshot.model_validate_json(FIXTURE.read_text(encoding="utf-8"))


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def sink() -> MemorySink:
    return MemorySink(1000)


@pytest.fixture
def broker(registry: AgentRegistry, sink: MemorySink, clock: FakeClock, tmp_path: Path) -> AuthorizationBroker:
    return AuthorizationBroker(
        registry,
        sink,
        AgentStateStore(tmp_path / "agent_state.json"),
        clock=clock,
        today=lambda: TODAY,
    )


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(state_dir=tmp_path, frontend_dist=tmp_path / "no-dist")


@pytest.fixture
def app(settings: Settings, broker: AuthorizationBroker, sink: MemorySink) -> Iterator[Flask]:
    application = create_app(settings, broker=broker, memory_sink=sink)
    application.testing = True
    yield application


@pytest.fixture
def client(app: Flask) -> FlaskClient:
    return app.test_client()


@pytest.fixture
def issuer(app: Flask) -> DevTokenIssuer:
    found = app.extensions["icp"]["dev_issuer"]
    assert isinstance(found, DevTokenIssuer)
    return found


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}
