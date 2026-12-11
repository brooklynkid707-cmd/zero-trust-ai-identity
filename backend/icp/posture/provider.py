"""Cached access to the current tenant snapshot (fixture file or live Graph)."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from pathlib import Path

from icp.config import Settings
from icp.posture.models import TenantSnapshot


class SnapshotProvider:
    def __init__(
        self,
        loader: Callable[[], TenantSnapshot],
        ttl_seconds: int,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._loader = loader
        self._ttl = ttl_seconds
        self._clock = clock
        self._lock = threading.Lock()
        self._cached: tuple[TenantSnapshot, float] | None = None

    def get(self) -> TenantSnapshot:
        with self._lock:
            now = self._clock()
            if self._cached is None or now - self._cached[1] > self._ttl:
                self._cached = (self._loader(), now)
            return self._cached[0]

    def invalidate(self) -> None:
        with self._lock:
            self._cached = None


def fixture_loader(path: Path) -> Callable[[], TenantSnapshot]:
    def load() -> TenantSnapshot:
        return TenantSnapshot.model_validate_json(path.read_text(encoding="utf-8"))

    return load


def graph_loader(settings: Settings) -> Callable[[], TenantSnapshot]:
    from icp.azure.identity import ManagedIdentityCredential
    from icp.graph import GraphClient, collect_snapshot

    client = GraphClient(ManagedIdentityCredential(settings.managed_identity_client_id))

    def load() -> TenantSnapshot:
        return collect_snapshot(client, settings.tenant_id, list(settings.break_glass_upns))

    return load
