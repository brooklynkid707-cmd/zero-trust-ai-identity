"""Identity Control Plane API (Flask).

Route map
---------
GET  /healthz                                   liveness
GET  /api/config                                public SPA bootstrap settings
GET  /api/me                                    the signed-in principal
GET  /api/posture                               score, metrics, findings           Identity.Reader
GET  /api/conditional-access                    policy inventory                   Identity.Reader
GET  /api/privileged-access                     standing / JIT / eligible roles    Identity.Reader
GET  /api/agents                                agent registry + shadow identities Identity.Reader
GET  /api/agents/events                         recent broker events               Identity.Reader
GET  /api/approvals                             pending human approvals            Identity.Reader
POST /api/approvals/<id>/approve                approve an agent action            Identity.Admin + step-up (c1)
POST /api/agents/<id>/suspend                   kill switch                        Identity.Admin + step-up (c1)
POST /api/agents/<id>/resume                                                       Identity.Admin + step-up (c1)
POST /api/broker/authorize                      agent asks for a tool decision     workload token, Agent.Invoke
POST /dev/token, /dev/agent-token               local token minting (AUTH_MODE=dev only)
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Callable
from functools import wraps
from typing import Any, TypeVar, cast

from flask import Flask, Response, g, jsonify, request, send_from_directory
from werkzeug.exceptions import HTTPException

from icp.agents.broker import AgentStateStore, AuthorizationBroker, AuthorizationRequest
from icp.agents.policy import load_registry
from icp.auth.dev_issuer import PERSONAS, DevTokenIssuer
from icp.auth.tokens import AuthError, Principal, TokenValidator, claims_challenge
from icp.config import Settings, load_settings
from icp.posture.engine import evaluate
from icp.posture.provider import SnapshotProvider, fixture_loader, graph_loader
from icp.telemetry.sink import CompositeSink, EventSink, JsonlSink, LogsIngestionSink, MemorySink
from icp.views import agents_view, conditional_access_view, privileged_access_view

log = logging.getLogger("icp")
F = TypeVar("F", bound=Callable[..., Any])

READER = "Identity.Reader"
ADMIN = "Identity.Admin"
AGENT_INVOKE = "Agent.Invoke"
USER_SCOPE = "access_as_user"
BEARER = "Bearer"


def create_app(
    settings: Settings | None = None,
    *,
    snapshot_provider: SnapshotProvider | None = None,
    broker: AuthorizationBroker | None = None,
    memory_sink: MemorySink | None = None,
) -> Flask:
    settings = settings or load_settings()
    settings.validate()
    app = Flask(__name__, static_folder=None)
    app.config["MAX_CONTENT_LENGTH"] = 64 * 1024
    app.json.sort_keys = False  # type: ignore[attr-defined]

    dev_issuer = None
    if settings.auth_mode == "dev":
        dev_issuer = DevTokenIssuer(settings.api_audience, settings.step_up_auth_context)
    validator = TokenValidator(settings, dev_public_key=dev_issuer.public_key if dev_issuer else None)

    memory = memory_sink or MemorySink(settings.decision_buffer_size)
    sinks: list[EventSink] = [memory, JsonlSink(settings.state_dir / "events.jsonl")]
    if settings.logs_ingestion_endpoint and settings.logs_dcr_immutable_id:
        from icp.azure.identity import ManagedIdentityCredential

        sinks.append(
            LogsIngestionSink(
                settings.logs_ingestion_endpoint,
                settings.logs_dcr_immutable_id,
                settings.logs_stream_name,
                ManagedIdentityCredential(settings.managed_identity_client_id),
            )
        )

    if broker is None:
        registry = load_registry(settings.agent_policy_path)
        broker = AuthorizationBroker(
            registry, CompositeSink(*sinks), AgentStateStore(settings.state_dir / "agent_state.json")
        )
    active_broker = broker

    if snapshot_provider is None:
        loader = fixture_loader(settings.fixture_path) if settings.data_source == "fixture" else graph_loader(settings)
        snapshot_provider = SnapshotProvider(loader, settings.snapshot_ttl_seconds)
    snapshots = snapshot_provider

    app.extensions["icp"] = {
        "settings": settings,
        "broker": active_broker,
        "memory_sink": memory,
        "dev_issuer": dev_issuer,
        "snapshots": snapshots,
    }

    # ------------------------------------------------------------ auth guard
    def requires(*roles: str, step_up: bool = False, workload: bool = False) -> Callable[[F], F]:
        def decorator(fn: F) -> F:
            @wraps(fn)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                principal = validator.validate(request.headers.get("Authorization"))
                if workload and not principal.is_workload:
                    raise AuthError(403, "insufficient_scope", "this endpoint accepts workload identity tokens only")
                if not workload:
                    if principal.is_workload:
                        raise AuthError(403, "insufficient_scope", "this endpoint accepts user tokens only")
                    if USER_SCOPE not in principal.scopes:
                        raise AuthError(403, "insufficient_scope", f"token is missing the {USER_SCOPE} scope")
                for role in roles:
                    if not principal.has_role(role):
                        raise AuthError(403, "insufficient_scope", f"requires the {role} app role")
                if step_up and settings.step_up_auth_context not in principal.auth_contexts:
                    raise AuthError(
                        401,
                        "insufficient_claims",
                        "this action requires step-up authentication",
                        claims=claims_challenge(settings.step_up_auth_context),
                    )
                g.principal = principal
                return fn(*args, **kwargs)

            return cast(F, wrapper)

        return decorator

    def current() -> Principal:
        return cast(Principal, g.principal)

    # --------------------------------------------------------- error handling
    @app.errorhandler(AuthError)
    def _auth_error(exc: AuthError) -> tuple[Response, int]:
        body: dict[str, Any] = {"error": exc.error, "error_description": exc.description}
        if exc.claims:
            body["claims"] = exc.claims
        response = jsonify(body)
        response.headers["WWW-Authenticate"] = exc.www_authenticate
        return response, exc.status

    @app.errorhandler(HTTPException)
    def _http_error(exc: HTTPException) -> tuple[Response, int]:
        body = {"error": exc.name.lower().replace(" ", "_"), "error_description": exc.description}
        return jsonify(body), exc.code or 500

    @app.errorhandler(Exception)
    def _unhandled(exc: Exception) -> tuple[Response, int]:
        log.exception("unhandled error request_id=%s", g.get("request_id"))
        return jsonify({"error": "server_error", "request_id": g.get("request_id")}), 500

    @app.before_request
    def _request_id() -> None:
        incoming = request.headers.get("X-Request-ID", "")
        g.request_id = incoming if 8 <= len(incoming) <= 64 and incoming.isalnum() else uuid.uuid4().hex

    @app.after_request
    def _security_headers(response: Response) -> Response:
        response.headers["X-Request-ID"] = g.get("request_id", "")
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "connect-src 'self' https://login.microsoftonline.com; frame-src https://login.microsoftonline.com; "
            "frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        )
        if settings.is_production:
            response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
        if request.path.startswith(("/api/", "/dev/")):
            response.headers["Cache-Control"] = "no-store"
        origin = request.headers.get("Origin")
        if origin and origin in settings.allowed_origins:
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type, X-Request-ID"
            response.headers["Access-Control-Expose-Headers"] = "WWW-Authenticate, X-Request-ID"
            response.headers["Vary"] = "Origin"
        return response

    # ----------------------------------------------------------------- public
    @app.get("/healthz")
    def healthz() -> Response:
        return jsonify({"status": "ok", "auth_mode": settings.auth_mode, "data_source": settings.data_source})

    @app.get("/api/config")
    def public_config() -> Response:
        return jsonify(
            {
                "auth_mode": settings.auth_mode,
                "tenant_id": settings.tenant_id,
                "spa_client_id": settings.spa_client_id,
                "api_scope": f"{settings.api_audience}/{USER_SCOPE}",
                "step_up_auth_context": settings.step_up_auth_context,
                "dev_personas": sorted(PERSONAS) if settings.auth_mode == "dev" else [],
            }
        )

    # ------------------------------------------------------------- dashboard
    @app.get("/api/me")
    @requires()
    def me() -> Response:
        p = current()
        return jsonify(
            {
                "object_id": p.object_id,
                "display_name": p.display_name,
                "roles": sorted(p.roles),
                "auth_contexts": sorted(p.auth_contexts),
                "can_admin": p.has_role(ADMIN),
                "stepped_up": settings.step_up_auth_context in p.auth_contexts,
            }
        )

    @app.get("/api/posture")
    @requires(READER)
    def posture() -> Response:
        return jsonify(evaluate(snapshots.get(), active_broker.registry).to_dict())

    @app.get("/api/conditional-access")
    @requires(READER)
    def conditional_access() -> Response:
        return jsonify({"policies": conditional_access_view(snapshots.get())})

    @app.get("/api/privileged-access")
    @requires(READER)
    def privileged_access() -> Response:
        return jsonify(privileged_access_view(snapshots.get()))

    @app.get("/api/agents")
    @requires(READER)
    def agents() -> Response:
        return jsonify(agents_view(active_broker.registry, active_broker.state, snapshots.get()))

    @app.get("/api/agents/events")
    @requires(READER)
    def agent_events() -> Response:
        limit = min(max(request.args.get("limit", 50, type=int) or 50, 1), 200)
        return jsonify({"events": memory.recent(limit)})

    @app.get("/api/approvals")
    @requires(READER)
    def approvals() -> Response:
        return jsonify({"approvals": active_broker.pending_approvals()})

    # ---------------------------------------------------- privileged actions
    @app.post("/api/approvals/<approval_id>/approve")
    @requires(ADMIN, step_up=True)
    def approve(approval_id: str) -> tuple[Response, int] | Response:
        try:
            approval = active_broker.approve(approval_id, current())
        except KeyError:
            return jsonify({"error": "not_found", "error_description": "approval not found or expired"}), 404
        return jsonify(approval.public())

    @app.post("/api/agents/<agent_id>/suspend")
    @requires(ADMIN, step_up=True)
    def suspend(agent_id: str) -> tuple[Response, int] | Response:
        body = request.get_json(silent=True) or {}
        reason = str(body.get("reason") or "manual suspension")[:300]
        try:
            active_broker.suspend(agent_id, current().display_name, reason)
        except KeyError:
            return jsonify({"error": "not_found", "error_description": "unknown agent"}), 404
        return jsonify({"agent_id": agent_id, "status": "suspended"})

    @app.post("/api/agents/<agent_id>/resume")
    @requires(ADMIN, step_up=True)
    def resume(agent_id: str) -> tuple[Response, int] | Response:
        try:
            active_broker.resume(agent_id, current().display_name)
        except KeyError:
            return jsonify({"error": "not_found", "error_description": "unknown agent"}), 404
        return jsonify({"agent_id": agent_id, "status": "active"})

    # ----------------------------------------------------------- agent broker
    @app.post("/api/broker/authorize")
    @requires(AGENT_INVOKE, workload=True)
    def authorize() -> tuple[Response, int] | Response:
        try:
            req = AuthorizationRequest.from_json(request.get_json(silent=True))
        except ValueError as exc:
            return jsonify({"error": "invalid_request", "error_description": str(exc)}), 400
        decision = active_broker.decide(current(), req)
        return jsonify(decision.to_dict())

    # -------------------------------------------------------------- dev only
    if dev_issuer is not None:
        issuer = dev_issuer

        @app.post("/dev/token")
        def dev_token() -> tuple[Response, int] | Response:
            body = request.get_json(silent=True) or {}
            persona = str(body.get("persona", "analyst"))
            if persona not in PERSONAS:
                return jsonify({"error": "invalid_request", "error_description": "unknown persona"}), 400
            token = issuer.user_token(persona, step_up=bool(body.get("step_up")))
            return jsonify({"access_token": token, "token_type": BEARER})

        @app.post("/dev/agent-token")
        def dev_agent_token() -> tuple[Response, int] | Response:
            body = request.get_json(silent=True) or {}
            agent_id = str(body.get("agent_id", ""))
            if agent_id == "shadow":
                token = issuer.workload_token(
                    client_id="9b2d5c1e-0000-4000-8000-00000000beef",
                    object_id="9b2d5c1e-0000-4000-8000-00000000cafe",
                    display_name="app-agent-marketing-content-bot",
                )
                return jsonify({"access_token": token, "token_type": BEARER})
            agent = active_broker.registry.by_id(agent_id)
            if agent is None:
                return jsonify({"error": "invalid_request", "error_description": "unknown agent"}), 400
            token = issuer.workload_token(
                client_id=agent.workload_identity.client_id,
                object_id=agent.workload_identity.object_id,
                display_name=f"app-agent-{agent.id}",
            )
            return jsonify({"access_token": token, "token_type": BEARER})

    # ---------------------------------------------------------------- SPA
    dist = settings.frontend_dist
    if dist.exists():

        @app.get("/")
        @app.get("/<path:path>")
        def spa(path: str = "") -> tuple[Response, int] | Response:
            if path.startswith(("api/", "dev/")):
                return jsonify({"error": "not_found"}), 404
            target = dist / path
            if path and target.is_file() and dist.resolve() in target.resolve().parents:
                return send_from_directory(dist, path)
            return send_from_directory(dist, "index.html")

    return app
