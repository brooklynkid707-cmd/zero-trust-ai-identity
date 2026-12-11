"""Managed identity token acquisition with no client secrets.

Supports the two endpoints the control plane runs behind:
  * App Service / Container Apps: IDENTITY_ENDPOINT + IDENTITY_HEADER
  * Azure VMs / AKS pod identity: the Instance Metadata Service (IMDS)

Tokens are cached until five minutes before expiry.
"""

from __future__ import annotations

import os
import threading
import time
from typing import Protocol

import requests

IMDS_ENDPOINT = "http://169.254.169.254/metadata/identity/oauth2/token"
REFRESH_MARGIN_SECONDS = 300


class TokenProvider(Protocol):
    def get_token(self, scope: str) -> str: ...


def _resource_from_scope(scope: str) -> str:
    return scope[: -len("/.default")] if scope.endswith("/.default") else scope


class ManagedIdentityCredential:
    def __init__(self, client_id: str = "", session: requests.Session | None = None) -> None:
        self._client_id = client_id
        self._session = session or requests.Session()
        self._cache: dict[str, tuple[str, float]] = {}
        self._lock = threading.Lock()

    def get_token(self, scope: str) -> str:
        with self._lock:
            cached = self._cache.get(scope)
            if cached and cached[1] - REFRESH_MARGIN_SECONDS > time.time():
                return cached[0]
        token, expires_on = self._fetch(_resource_from_scope(scope))
        with self._lock:
            self._cache[scope] = (token, expires_on)
        return token

    def _fetch(self, resource: str) -> tuple[str, float]:
        endpoint = os.environ.get("IDENTITY_ENDPOINT")
        header = os.environ.get("IDENTITY_HEADER")
        params = {"resource": resource}
        if endpoint and header:
            params["api-version"] = "2019-08-01"
            if self._client_id:
                params["client_id"] = self._client_id
            response = self._session.get(endpoint, params=params, headers={"X-IDENTITY-HEADER": header}, timeout=5)
        else:
            params["api-version"] = "2018-02-01"
            if self._client_id:
                params["client_id"] = self._client_id
            response = self._session.get(IMDS_ENDPOINT, params=params, headers={"Metadata": "true"}, timeout=5)
        response.raise_for_status()
        body = response.json()
        return str(body["access_token"]), float(body["expires_on"])
