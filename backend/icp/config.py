"""Runtime configuration, read once from environment variables.

Every setting has a safe default for local development. Production deployments
set AUTH_MODE=entra and DATA_SOURCE=graph; the app refuses to start in dev auth
mode when ICP_ENV=production.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def _env_int(name: str, default: int) -> int:
    raw = _env(name)
    return int(raw) if raw else default


@dataclass(frozen=True)
class Settings:
    environment: str = "development"
    auth_mode: str = "dev"  # "dev" (local signing key) or "entra" (Microsoft Entra ID JWKS)
    tenant_id: str = ""
    api_audience: str = "api://identity-control-plane"
    api_client_id: str = ""
    spa_client_id: str = ""
    step_up_auth_context: str = "c1"  # Conditional Access authentication context for privileged actions
    data_source: str = "fixture"  # "fixture" or "graph"
    fixture_path: Path = REPO_ROOT / "backend" / "icp" / "posture" / "fixtures" / "demo_tenant.json"
    agent_policy_path: Path = REPO_ROOT / "policies" / "agents" / "agents.yaml"
    state_dir: Path = REPO_ROOT / ".state"
    frontend_dist: Path = REPO_ROOT / "frontend" / "dist"
    managed_identity_client_id: str = ""
    logs_ingestion_endpoint: str = ""  # https://<dce>.<region>.ingest.monitor.azure.com
    logs_dcr_immutable_id: str = ""
    logs_stream_name: str = "Custom-AgentAuthz_CL"
    snapshot_ttl_seconds: int = 300
    decision_buffer_size: int = 500
    allowed_origins: tuple[str, ...] = field(default_factory=tuple)
    break_glass_upns: tuple[str, ...] = field(default_factory=tuple)

    @property
    def is_production(self) -> bool:
        return self.environment.lower() == "production"

    @property
    def entra_issuer(self) -> str:
        return f"https://login.microsoftonline.com/{self.tenant_id}/v2.0"

    @property
    def entra_jwks_uri(self) -> str:
        return f"https://login.microsoftonline.com/{self.tenant_id}/discovery/v2.0/keys"

    def validate(self) -> None:
        if self.auth_mode not in {"dev", "entra"}:
            raise ValueError(f"AUTH_MODE must be 'dev' or 'entra', got {self.auth_mode!r}")
        if self.data_source not in {"fixture", "graph"}:
            raise ValueError(f"DATA_SOURCE must be 'fixture' or 'graph', got {self.data_source!r}")
        if self.is_production and self.auth_mode == "dev":
            raise ValueError("AUTH_MODE=dev is not allowed when ICP_ENV=production")
        if self.auth_mode == "entra" and not self.tenant_id:
            raise ValueError("AUTH_MODE=entra requires ENTRA_TENANT_ID")
        if self.data_source == "graph" and not self.tenant_id:
            raise ValueError("DATA_SOURCE=graph requires ENTRA_TENANT_ID")


def load_settings() -> Settings:
    origins = tuple(o.strip() for o in _env("ICP_ALLOWED_ORIGINS").split(",") if o.strip())
    break_glass = tuple(u.strip() for u in _env("BREAK_GLASS_UPNS").split(",") if u.strip())
    defaults = Settings()
    settings = Settings(
        environment=_env("ICP_ENV", defaults.environment),
        auth_mode=_env("AUTH_MODE", defaults.auth_mode).lower(),
        tenant_id=_env("ENTRA_TENANT_ID"),
        api_audience=_env("API_AUDIENCE", defaults.api_audience),
        api_client_id=_env("API_CLIENT_ID"),
        spa_client_id=_env("SPA_CLIENT_ID"),
        step_up_auth_context=_env("STEP_UP_AUTH_CONTEXT", defaults.step_up_auth_context),
        data_source=_env("DATA_SOURCE", defaults.data_source).lower(),
        fixture_path=Path(_env("FIXTURE_PATH") or defaults.fixture_path),
        agent_policy_path=Path(_env("AGENT_POLICY_PATH") or defaults.agent_policy_path),
        state_dir=Path(_env("STATE_DIR") or defaults.state_dir),
        frontend_dist=Path(_env("FRONTEND_DIST") or defaults.frontend_dist),
        managed_identity_client_id=_env("MANAGED_IDENTITY_CLIENT_ID"),
        logs_ingestion_endpoint=_env("LOGS_INGESTION_ENDPOINT"),
        logs_dcr_immutable_id=_env("LOGS_DCR_IMMUTABLE_ID"),
        logs_stream_name=_env("LOGS_STREAM_NAME", defaults.logs_stream_name),
        snapshot_ttl_seconds=_env_int("SNAPSHOT_TTL_SECONDS", defaults.snapshot_ttl_seconds),
        decision_buffer_size=_env_int("DECISION_BUFFER_SIZE", defaults.decision_buffer_size),
        allowed_origins=origins,
        break_glass_upns=break_glass,
    )
    settings.validate()
    return settings
