"""
BiGPerm v8.0.0 — Fail-Closed External Network Datastore Scaffold (datastore.py).

PURPOSE:
  Preserves the security-hardened read-only HTTPS adapter contract established
  in V6. Disabled unless BIGPERM_DATASTORE_URL, BIGPERM_DATASTORE_ALLOWED_HOSTS,
  and BIGPERM_DATASTORE_TOKEN are explicitly provided in the environment.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import os
import ssl
from tls_helper import build_tls_context
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener

from schemas import ValidationError, validate_topology


class DatastoreError(RuntimeError):
    """Safe error raised on datastore configuration or validation failure."""


class _NoRedirect(HTTPRedirectHandler):
    """Never forward bearer tokens across HTTP redirects."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


@dataclass(frozen=True)
class DatastoreConfig:
    base_url: str
    allowed_hosts: frozenset[str]
    bearer_token: str
    timeout_seconds: int = 15
    max_response_bytes: int = 20 * 1024 * 1024

    @classmethod
    def from_environment(cls) -> "DatastoreConfig | None":
        url = os.environ.get("BIGPERM_DATASTORE_URL") or os.environ.get("NETWORRERY_DATASTORE_URL")
        hosts_raw = os.environ.get("BIGPERM_DATASTORE_ALLOWED_HOSTS") or os.environ.get("NETWORRERY_DATASTORE_ALLOWED_HOSTS")
        token = os.environ.get("BIGPERM_DATASTORE_TOKEN") or os.environ.get("NETWORRERY_DATASTORE_TOKEN")
        if not url and not hosts_raw and not token:
            return None
        if not url or not hosts_raw or not token:
            raise DatastoreError("Incomplete datastore configuration; failing closed")
        parts = urlsplit(url)
        if parts.scheme != "https" or not parts.hostname or parts.port not in (None, 443):
            raise DatastoreError("Datastore URL must use standard HTTPS on port 443")
        allowed = frozenset(h.strip().lower() for h in hosts_raw.split(",") if h.strip())
        if parts.hostname.lower() not in allowed:
            raise DatastoreError("Datastore host is not in BIGPERM_DATASTORE_ALLOWED_HOSTS")
        return cls(base_url=url.rstrip("/"), allowed_hosts=allowed, bearer_token=token.strip())


class NetworkDatastoreClient:
    """Read-only HTTPS client validating remote responses against validate_topology."""
    def __init__(self, config: DatastoreConfig):
        self.config = config
        self.opener = build_opener(_NoRedirect(), HTTPSHandler(context=build_tls_context()))

    def fetch_topology(self) -> dict:
        req = Request(
            f"{self.config.base_url}/topology",
            headers={"Accept": "application/json", "Authorization": f"Bearer {self.config.bearer_token}"},
            method="GET",
        )
        try:
            with self.opener.open(req, timeout=self.config.timeout_seconds) as resp:
                raw = resp.read(self.config.max_response_bytes + 1)
        except Exception as exc:
            raise DatastoreError("Datastore request failed") from exc
        if len(raw) > self.config.max_response_bytes:
            raise DatastoreError("Datastore response exceeded byte cap")
        try:
            return validate_topology(json.loads(raw.decode("utf-8")))
        except (ValueError, ValidationError) as exc:
            raise DatastoreError("Datastore topology failed schema validation") from exc
