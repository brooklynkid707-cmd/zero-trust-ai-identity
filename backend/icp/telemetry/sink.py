"""Security event sinks.

Every broker decision, approval and suspension becomes one structured event.
In production the events are batched to Microsoft Sentinel through the Azure
Monitor Logs Ingestion API (custom table AgentAuthz_CL, see infra/terraform),
authenticated with the control plane's managed identity. Locally they go to an
in-memory ring buffer (for the dashboard) and a JSONL file.
"""

from __future__ import annotations

import json
import logging
import threading
from collections import deque
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

import requests

from icp.azure.identity import TokenProvider

log = logging.getLogger(__name__)

MONITOR_SCOPE = "https://monitor.azure.com/.default"
LOGS_INGESTION_API_VERSION = "2023-01-01"


class EventSink(Protocol):
    def emit(self, event: dict[str, Any]) -> None: ...


def _stamp(event: dict[str, Any]) -> dict[str, Any]:
    stamped = {"TimeGenerated": datetime.now(UTC).isoformat()}
    stamped.update(event)
    return stamped


class MemorySink:
    def __init__(self, size: int = 500) -> None:
        self._events: deque[dict[str, Any]] = deque(maxlen=size)
        self._lock = threading.Lock()

    def emit(self, event: dict[str, Any]) -> None:
        with self._lock:
            self._events.appendleft(_stamp(event))

    def recent(self, limit: int = 100, event_type: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            items: Iterable[dict[str, Any]] = self._events
            if event_type:
                items = (e for e in items if e.get("EventType") == event_type)
            out = []
            for item in items:
                out.append(dict(item))
                if len(out) >= limit:
                    break
            return out


class JsonlSink:
    def __init__(self, path: Path) -> None:
        self._path = path
        self._lock = threading.Lock()
        path.parent.mkdir(parents=True, exist_ok=True)

    def emit(self, event: dict[str, Any]) -> None:
        line = json.dumps(_stamp(event), separators=(",", ":"), default=str)
        with self._lock, self._path.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")


class LogsIngestionSink:
    """Buffered sender for the Azure Monitor Logs Ingestion API.

    POST {endpoint}/dataCollectionRules/{dcrImmutableId}/streams/{stream}?api-version=2023-01-01
    The caller identity needs the "Monitoring Metrics Publisher" role on the DCR.
    """

    def __init__(
        self,
        endpoint: str,
        dcr_immutable_id: str,
        stream_name: str,
        token_provider: TokenProvider,
        batch_size: int = 25,
        session: requests.Session | None = None,
    ) -> None:
        self._url = (
            f"{endpoint.rstrip('/')}/dataCollectionRules/{dcr_immutable_id}"
            f"/streams/{stream_name}?api-version={LOGS_INGESTION_API_VERSION}"
        )
        self._tokens = token_provider
        self._batch_size = batch_size
        self._buffer: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._session = session or requests.Session()

    def emit(self, event: dict[str, Any]) -> None:
        with self._lock:
            self._buffer.append(_stamp(event))
            if len(self._buffer) < self._batch_size:
                return
            batch, self._buffer = self._buffer, []
        self._send(batch)

    def flush(self) -> None:
        with self._lock:
            batch, self._buffer = self._buffer, []
        if batch:
            self._send(batch)

    def _send(self, batch: list[dict[str, Any]]) -> None:
        try:
            token = self._tokens.get_token(MONITOR_SCOPE)
            response = self._session.post(
                self._url,
                data=json.dumps(batch, default=str),
                headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                timeout=10,
            )
            if response.status_code >= 300:
                log.error("logs ingestion rejected %d events: HTTP %s", len(batch), response.status_code)
        except requests.RequestException:
            log.exception("logs ingestion failed for %d events", len(batch))


class CompositeSink:
    def __init__(self, *sinks: EventSink) -> None:
        self._sinks = sinks

    def emit(self, event: dict[str, Any]) -> None:
        for sink in self._sinks:
            try:
                sink.emit(event)
            except Exception:  # a broken sink must never block an authorization decision
                log.exception("event sink %s failed", type(sink).__name__)
