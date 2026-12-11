from __future__ import annotations

import base64
import json

from flask.testing import FlaskClient

from icp.agents.policy import AgentRegistry
from icp.app import create_app
from icp.auth.dev_issuer import DevTokenIssuer
from icp.config import Settings

from .conftest import bearer


def user(issuer: DevTokenIssuer, persona: str = "analyst", step_up: bool = False) -> dict[str, str]:
    return bearer(issuer.user_token(persona, step_up=step_up))


def agent(issuer: DevTokenIssuer, registry: AgentRegistry, agent_id: str) -> dict[str, str]:
    a = registry.by_id(agent_id)
    assert a is not None
    return bearer(
        issuer.workload_token(
            client_id=a.workload_identity.client_id,
            object_id=a.workload_identity.object_id,
            display_name=f"app-agent-{a.id}",
        )
    )


def test_health_and_public_config(client: FlaskClient) -> None:
    assert client.get("/healthz").get_json()["status"] == "ok"
    config = client.get("/api/config").get_json()
    assert config["auth_mode"] == "dev"
    assert config["step_up_auth_context"] == "c1"


def test_api_requires_token(client: FlaskClient) -> None:
    response = client.get("/api/posture")
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"].startswith("Bearer ")


def test_reader_can_view_dashboard(client: FlaskClient, issuer: DevTokenIssuer) -> None:
    headers = user(issuer)
    for path in ("/api/me", "/api/posture", "/api/conditional-access", "/api/privileged-access", "/api/agents",
                 "/api/agents/events", "/api/approvals"):
        response = client.get(path, headers=headers)
        assert response.status_code == 200, path
    posture = client.get("/api/posture", headers=headers).get_json()
    assert {"score", "metrics", "controls", "findings"} <= posture.keys()


def test_reader_cannot_use_admin_actions(client: FlaskClient, issuer: DevTokenIssuer) -> None:
    response = client.post("/api/agents/finance-rag-agent/suspend", headers=user(issuer, step_up=True))
    assert response.status_code == 403
    assert "Identity.Admin" in response.get_json()["error_description"]


def test_admin_without_step_up_gets_claims_challenge(client: FlaskClient, issuer: DevTokenIssuer) -> None:
    response = client.post("/api/agents/finance-rag-agent/suspend", headers=user(issuer, "admin"))
    assert response.status_code == 401
    body = response.get_json()
    assert body["error"] == "insufficient_claims"
    challenge = json.loads(base64.b64decode(body["claims"]))
    assert challenge["access_token"]["acrs"]["value"] == "c1"
    assert 'error="insufficient_claims"' in response.headers["WWW-Authenticate"]


def test_admin_with_step_up_can_suspend_and_resume(client: FlaskClient, issuer: DevTokenIssuer) -> None:
    headers = user(issuer, "admin", step_up=True)
    response = client.post("/api/agents/finance-rag-agent/suspend", headers=headers, json={"reason": "test"})
    assert response.status_code == 200
    agents = client.get("/api/agents", headers=headers).get_json()["registered"]
    assert next(a for a in agents if a["id"] == "finance-rag-agent")["status"] == "suspended"
    assert client.post("/api/agents/finance-rag-agent/resume", headers=headers).status_code == 200
    assert client.post("/api/agents/nope/suspend", headers=headers).status_code == 404


def test_workload_token_rejected_on_user_routes(
    client: FlaskClient, issuer: DevTokenIssuer, registry: AgentRegistry
) -> None:
    response = client.get("/api/posture", headers=agent(issuer, registry, "helpdesk-copilot"))
    assert response.status_code == 403


def test_user_token_rejected_on_broker(client: FlaskClient, issuer: DevTokenIssuer) -> None:
    response = client.post("/api/broker/authorize", headers=user(issuer, "admin"), json={"tool": "a.b"})
    assert response.status_code == 403


def test_workload_without_agent_role_rejected(client: FlaskClient, issuer: DevTokenIssuer) -> None:
    token = issuer.workload_token(client_id="x", object_id="y", display_name="z", roles=())
    response = client.post("/api/broker/authorize", headers=bearer(token), json={"tool": "a.b"})
    assert response.status_code == 403


def test_broker_end_to_end_with_approval(
    client: FlaskClient, issuer: DevTokenIssuer, registry: AgentRegistry
) -> None:
    agent_headers = agent(issuer, registry, "secops-triage-agent")
    call = {
        "tool": "defender.device.isolate",
        "args": {"device_id": "a" * 40, "comment": "ransomware note found"},
        "target_host": "api.securitycenter.microsoft.com",
    }
    pending = client.post("/api/broker/authorize", headers=agent_headers, json=call).get_json()
    assert pending["outcome"] == "PendingApproval"

    admin = user(issuer, "admin", step_up=True)
    queue = client.get("/api/approvals", headers=admin).get_json()["approvals"]
    assert queue[0]["approval_id"] == pending["approval_id"]
    assert client.post(f"/api/approvals/{pending['approval_id']}/approve", headers=admin).status_code == 200

    allowed = client.post(
        "/api/broker/authorize", headers=agent_headers, json={**call, "approval_id": pending["approval_id"]}
    ).get_json()
    assert allowed["outcome"] == "Allow"

    events = client.get("/api/agents/events", headers=admin).get_json()["events"]
    types = [e["EventType"] for e in events]
    assert "ApprovalGranted" in types and types.count("AuthorizationDecision") == 2


def test_broker_rejects_malformed_body(
    client: FlaskClient, issuer: DevTokenIssuer, registry: AgentRegistry
) -> None:
    response = client.post(
        "/api/broker/authorize", headers=agent(issuer, registry, "helpdesk-copilot"), json={"args": {}}
    )
    assert response.status_code == 400


def test_security_headers(client: FlaskClient) -> None:
    headers = client.get("/healthz").headers
    assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["X-Request-ID"]
    assert client.get("/api/config").headers["Cache-Control"] == "no-store"


def test_dev_endpoints_issue_tokens(client: FlaskClient) -> None:
    assert client.post("/dev/token", json={"persona": "admin"}).status_code == 200
    assert client.post("/dev/token", json={"persona": "root"}).status_code == 400
    assert client.post("/dev/agent-token", json={"agent_id": "helpdesk-copilot"}).status_code == 200
    assert client.post("/dev/agent-token", json={"agent_id": "shadow"}).status_code == 200


def test_dev_endpoints_absent_in_entra_mode(tmp_path: object) -> None:
    settings = Settings(
        auth_mode="entra",
        tenant_id="00000000-0000-0000-0000-000000000001",
        state_dir=tmp_path,  # type: ignore[arg-type]
    )
    entra = create_app(settings).test_client()
    assert entra.post("/dev/token", json={"persona": "admin"}).status_code in (404, 405)
    assert entra.get("/api/config").get_json()["dev_personas"] == []


def test_production_refuses_dev_auth() -> None:
    import pytest

    with pytest.raises(ValueError, match="not allowed"):
        Settings(environment="production", auth_mode="dev").validate()
