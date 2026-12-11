from __future__ import annotations

from typing import Any

import pytest

from icp.graph.client import GRAPH_ROOT, GraphClient, GraphError
from icp.graph.collector import MICROSOFT_GRAPH_APP_ID, collect_snapshot
from icp.posture.engine import GLOBAL_ADMIN


class StaticTokens:
    def get_token(self, scope: str) -> str:
        assert scope == "https://graph.microsoft.com/.default"
        return "token"


class FakeResponse:
    def __init__(self, status: int, body: dict[str, Any], headers: dict[str, str] | None = None) -> None:
        self.status_code = status
        self._body = body
        self.headers = headers or {}

    def json(self) -> dict[str, Any]:
        return self._body


class FakeSession:
    def __init__(self, routes: dict[str, list[FakeResponse]]) -> None:
        self.routes = routes
        self.calls: list[str] = []

    def get(self, url: str, params: dict[str, str] | None = None, **_: Any) -> FakeResponse:
        path = url.replace(GRAPH_ROOT, "")
        self.calls.append(path)
        queue = self.routes[path]
        return queue.pop(0) if len(queue) > 1 else queue[0]


def ok(value: list[dict[str, Any]], next_link: str | None = None) -> FakeResponse:
    body: dict[str, Any] = {"value": value}
    if next_link:
        body["@odata.nextLink"] = next_link
    return FakeResponse(200, body)


def test_paging_follows_next_link() -> None:
    session = FakeSession(
        {
            "/users": [ok([{"id": "1"}], f"{GRAPH_ROOT}/users?$skiptoken=abc")],
            "/users?$skiptoken=abc": [ok([{"id": "2"}])],
        }
    )
    client = GraphClient(StaticTokens(), session=session)  # type: ignore[arg-type]
    assert [u["id"] for u in client.get_all("/users")] == ["1", "2"]


def test_retries_on_throttling() -> None:
    sleeps: list[float] = []
    session = FakeSession({"/organization": [FakeResponse(429, {}, {"Retry-After": "3"}), ok([{"id": "t"}])]})
    client = GraphClient(StaticTokens(), session=session, sleep=sleeps.append)  # type: ignore[arg-type]
    assert client.get("/organization")["value"][0]["id"] == "t"
    assert sleeps == [3.0]


def test_errors_raise() -> None:
    session = FakeSession({"/organization": [FakeResponse(403, {"error": {}})]})
    with pytest.raises(GraphError):
        GraphClient(StaticTokens(), session=session).get("/organization")  # type: ignore[arg-type]


def test_refuses_non_graph_urls() -> None:
    with pytest.raises(GraphError):
        GraphClient(StaticTokens(), session=FakeSession({})).get("https://evil.example/steal")  # type: ignore[arg-type]


def test_collect_snapshot_maps_graph_shapes() -> None:
    graph_sp_id = "graph-sp"
    agent_sp = {
        "id": "sp-1",
        "appId": "a55e056d-5e31-5e9a-98a2-f4ed031ee110",
        "displayName": "app-agent-helpdesk-copilot",
        "accountEnabled": True,
        "servicePrincipalType": "Application",
    }
    routes = {
        "/organization": [ok([{"id": "tenant-1", "displayName": "Fabrikam"}])],
        "/reports/authenticationMethods/userRegistrationDetails": [
            ok([{"id": "u1", "isMfaRegistered": True, "methodsRegistered": ["fido2"]}])
        ],
        "/identityProtection/riskyUsers": [ok([])],
        "/users": [
            ok([{"id": "u1", "userPrincipalName": "a@fabrikam.example", "displayName": "A", "accountEnabled": True}])
        ],
        "/roleManagement/directory/roleDefinitions": [
            ok([{"id": "rd1", "displayName": "Global Administrator", "templateId": GLOBAL_ADMIN}])
        ],
        "/roleManagement/directory/roleAssignmentScheduleInstances": [
            ok(
                [
                    {
                        "principalId": "u1",
                        "roleDefinitionId": "rd1",
                        "assignmentType": "Activated",
                        "endDateTime": "2026-12-10T22:00:00Z",
                    }
                ]
            )
        ],
        "/roleManagement/directory/roleEligibilityScheduleInstances": [
            ok([{"principalId": "u1", "roleDefinitionId": "rd1"}])
        ],
        f"/servicePrincipals(appId='{MICROSOFT_GRAPH_APP_ID}')": [
            FakeResponse(200, {"id": graph_sp_id, "appRoles": [{"id": "r1", "value": "User.Read.All"}]})
        ],
        "/servicePrincipals": [ok([agent_sp])],
        "/servicePrincipals/sp-1/appRoleAssignments": [ok([{"resourceId": graph_sp_id, "appRoleId": "r1"}])],
        "/identity/conditionalAccess/policies": [ok([{"id": "p1", "displayName": "CA001", "state": "enabled"}])],
    }
    client = GraphClient(StaticTokens(), session=FakeSession(routes))  # type: ignore[arg-type]
    snap = collect_snapshot(client, "tenant-1", ["bg@fabrikam.example"])
    assert snap.tenant.display_name == "Fabrikam"
    assert snap.users[0].phishing_resistant
    assert snap.role_assignments[0].role_name == "Global Administrator"
    assert not snap.role_assignments[0].is_standing
    assert snap.service_principals[0].graph_permissions == ["User.Read.All"]
    assert snap.conditional_access_policies[0]["displayName"] == "CA001"
