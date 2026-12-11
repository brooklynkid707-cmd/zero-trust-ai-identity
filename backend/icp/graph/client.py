"""Minimal, read-only Microsoft Graph client.

The control plane's own identity is granted read permissions only
(see infra/terraform/main.tf). Containment that changes the tenant is done by a
human through PIM with scripts/powershell/Invoke-AgentContainment.ps1.
"""

from __future__ import annotations

import time
from collections.abc import Iterator
from typing import Any

import requests

from icp.azure.identity import TokenProvider

GRAPH_ROOT = "https://graph.microsoft.com/v1.0"
GRAPH_SCOPE = "https://graph.microsoft.com/.default"
RETRYABLE = {429, 502, 503, 504}


class GraphError(RuntimeError):
    pass


class GraphClient:
    def __init__(
        self,
        tokens: TokenProvider,
        session: requests.Session | None = None,
        max_retries: int = 4,
        sleep: Any = time.sleep,
    ) -> None:
        self._tokens = tokens
        self._session = session or requests.Session()
        self._max_retries = max_retries
        self._sleep = sleep

    def get(self, path_or_url: str, params: dict[str, str] | None = None) -> dict[str, Any]:
        url = path_or_url if path_or_url.startswith("https://") else f"{GRAPH_ROOT}{path_or_url}"
        if not url.startswith(GRAPH_ROOT):
            raise GraphError(f"refusing to call non-Graph URL {url}")
        for attempt in range(self._max_retries + 1):
            response = self._session.get(
                url,
                params=params,
                headers={"Authorization": f"Bearer {self._tokens.get_token(GRAPH_SCOPE)}"},
                timeout=30,
            )
            if response.status_code in RETRYABLE and attempt < self._max_retries:
                retry_after = response.headers.get("Retry-After", "")
                self._sleep(float(retry_after) if retry_after.isdigit() else 2**attempt)
                continue
            if response.status_code >= 400:
                raise GraphError(f"GET {url} failed with HTTP {response.status_code}")
            body: dict[str, Any] = response.json()
            return body
        raise GraphError(f"GET {url} exhausted retries")

    def get_all(self, path: str, params: dict[str, str] | None = None) -> Iterator[dict[str, Any]]:
        page = self.get(path, params)
        while True:
            yield from page.get("value", [])
            next_link = page.get("@odata.nextLink")
            if not next_link:
                return
            page = self.get(next_link)
