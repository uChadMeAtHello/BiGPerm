#!/usr/bin/env python3
"""
BiGPerm v8.5.0 — Local-Only Hardened Application Server (app.py).
"""
from __future__ import annotations

from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
from urllib.parse import parse_qs, urlparse

from bgp import BgpError
from inventory import InventoryError, MAX_UPLOAD_BYTES
from orchestrator import BiGPermOrchestrator
from caida import BP883_CAIDA_MAX_UPLOAD, CaidaError
from threading import Lock as _BP883UploadLock
from time import monotonic as _bp883_clock

_BP883_CAIDA_UPLOAD_LOCK = _BP883UploadLock()
from xpanse_client import XpanseApiError

HERE = Path(__file__).resolve().parent
VERSION = (HERE / "VERSION").read_text(encoding="utf-8").strip() if (HERE / "VERSION").exists() else "8.5.0"

DATA_DIR = Path(
    os.environ.get("BIGPERM_DATA_DIR")
    or os.environ.get("NETWORRERY_DATA_DIR")
    or str(Path.home() / ".bigperm")
).expanduser()

BIND_HOST = os.environ.get("BIGPERM_BIND_HOST") or os.environ.get("NETWORRERY_BIND_HOST") or "127.0.0.1"
if BIND_HOST not in {"127.0.0.1", "0.0.0.0"}:
    raise RuntimeError("BIGPERM_BIND_HOST must be 127.0.0.1 or 0.0.0.0")

BIND_PORT = int(os.environ.get("BIGPERM_PORT") or os.environ.get("NETWORRERY_PORT") or "8000")
if not (1 <= BIND_PORT <= 65535):
    raise RuntimeError("BIGPERM_PORT out of range")

AUTO_WARM = os.environ.get("BIGPERM_AUTO_CAIDA", "1") != "0"
LOCAL_REQUEST_TOKEN = secrets.token_urlsafe(32)
MAX_JSON_BODY = MAX_UPLOAD_BYTES * 2 + 65536

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "connect-src 'self'; img-src 'self' data:; font-src 'self'; "
        "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cache-Control": "no-store",
}

STATIC_ROUTES = {
    "/": (HERE / "templates" / "index.html", "text/html; charset=utf-8"),
    "/index.html": (HERE / "templates" / "index.html", "text/html; charset=utf-8"),
    "/static/app.css": (HERE / "static" / "app.css", "text/css; charset=utf-8"),
    "/static/client.js": (HERE / "static" / "client.js", "text/javascript; charset=utf-8"),
    "/static/source_activity.js": (HERE / "static" / "source_activity.js", "text/javascript; charset=utf-8"),
    "/static/source_activity.css": (HERE / "static" / "source_activity.css", "text/css; charset=utf-8"),
    "/static/loaded_ips.js": (HERE / "static" / "loaded_ips.js", "text/javascript; charset=utf-8"),
    "/static/loaded_ips.css": (HERE / "static" / "loaded_ips.css", "text/css; charset=utf-8"),
}

import bigperm_shodan_panel as shodan_panel

ORCHESTRATOR = BiGPermOrchestrator(DATA_DIR, version=VERSION, auto_warm_caida=AUTO_WARM)


class BiGPermHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args) -> None:
        path_only, *_ = self.path.split("?")
        print(f"[BiGPerm v{VERSION}] {self.command} {path_only}")

    def _send_bytes(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status: int, payload: dict) -> None:
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self._send_bytes(status, "application/json; charset=utf-8", raw)

    def _verify_token(self) -> bool:
        supplied = (
            self.headers.get("X-BiGPerm-Local-Token")
            or self.headers.get("X-NetwOrrery-Local-Token")
            or ""
        )
        return secrets.compare_digest(supplied, LOCAL_REQUEST_TOKEN)

    def _read_json_body(self) -> dict:
        length = int(self.headers.get("Content-Length") or "0")
        if length <= 0:
            return {}
        if length > MAX_JSON_BODY:
            raise InventoryError("request_body_too_large")
        raw = self.rfile.read(length)
        parsed = json.loads(raw.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise InventoryError("json_object_required")
        return parsed

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        route = parsed.path
        qs = parse_qs(parsed.query)

        if route in STATIC_ROUTES:
            fpath, ctype = STATIC_ROUTES[route]
            if not fpath.exists():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "ui_asset_missing"})
                return
            self._send_bytes(HTTPStatus.OK, ctype, fpath.read_bytes())
            return

        if route == "/api/version":
            # A credential-free check of the code actually served by this process.
            self._send_json(HTTPStatus.OK, {"version": VERSION, "build": "8.8.6-shodan-xpanse"})
            return

        if route == "/api/session":
            self._send_json(HTTPStatus.OK, {
                "local_request_token": LOCAL_REQUEST_TOKEN,
                "version": VERSION,
                "title": "BiGPerm",
            })
            return

        if route == "/api/topology":
            self._send_json(HTTPStatus.OK, ORCHESTRATOR.get_topology())
            return

        if route == "/api/caida/status":
            self._send_json(HTTPStatus.OK, ORCHESTRATOR.caida_status())
            return

        if route == "/api/activity/status":
            if not self._verify_token():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "invalid_local_token"})
                return
            self._send_json(HTTPStatus.OK, ORCHESTRATOR.activity_status())
            return

        if route == "/api/observed/status":
            self._send_json(HTTPStatus.OK, ORCHESTRATOR.observation_status())
            return

        if route == "/api/xpanse/status":
            self._send_json(HTTPStatus.OK, ORCHESTRATOR.xpanse_status())
            return

        if route == "/api/inventory/loaded":
            if not self._verify_token():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "invalid_local_token"})
                return
            try:
                if len(parsed.query) > 1500:
                    raise ValueError()
                allowed = {"offset", "limit", "q", "status"}
                if set(qs) - allowed or any(len(values) != 1 for values in qs.values()):
                    raise ValueError()
                raw_offset, raw_limit = qs.get("offset", ["0"])[0], qs.get("limit", ["50"])[0]
                if not (1 <= len(raw_offset) <= 6 and raw_offset.isascii() and raw_offset.isdecimal()
                        and 1 <= len(raw_limit) <= 3 and raw_limit.isascii() and raw_limit.isdecimal()):
                    raise ValueError()
                offset, limit = int(raw_offset), int(raw_limit)
                query = qs.get("q", [""])[0].casefold().strip()
                status = qs.get("status", ["all"])[0]
                if (offset > 50000 or not 1 <= limit <= 100 or len(query) > 96 or
                    status not in {"all", "named", "unknown_dao", "no_match", "partial", "incomplete", "unchecked", "multiple", "owned_range_miss"}):
                    raise ValueError()
            except ValueError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_inventory_page"})
                return
            page = ORCHESTRATOR.get_loaded_ips(offset, limit, query, status)
            self._send_json(HTTPStatus.OK, shodan_panel.decorate_page(page))
            return

        if route == "/api/inventory/details":
            try:
                asn = int(next(iter(qs.get("asn", ["0"]))))
                offset = int(next(iter(qs.get("offset", ["0"]))))
                limit = int(next(iter(qs.get("limit", ["25"]))))
            except ValueError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_detail_params"})
                return
            self._send_json(HTTPStatus.OK, ORCHESTRATOR.get_range_details(asn, offset, limit))
            return

        if route == "/api/neighbors":
            try:
                asn = int(next(iter(qs.get("asn", ["0"]))))
            except ValueError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_asn"})
                return
            self._send_json(HTTPStatus.OK, ORCHESTRATOR.get_neighbors(asn))
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

    def _bp883_caida_upload(self) -> None:
        """One token-authorized binary upload; no multipart parser or URL input."""
        self.close_connection = True
        headers = self.headers
        sizes = headers.get_all('Content-Length', [])
        names = headers.get_all('X-BiGPerm-CAIDA-Filename', [])
        if headers.get_all('Transfer-Encoding') or len(sizes) != 1 or len(names) != 1:
            self._send_json(400, {'error': 'A single archive filename and Content-Length are required.'})
            return
        if headers.get('Content-Type', '').strip().lower() != 'application/octet-stream' or headers.get('Content-Encoding'):
            self._send_json(415, {'error': 'Use the original archive as a binary upload.'})
            return
        value = sizes[0].strip()
        if not value.isascii() or not value.isdecimal() or len(value) > 10:
            self._send_json(400, {'error': 'Invalid CAIDA upload length.'})
            return
        size = int(value)
        if not 0 < size <= BP883_CAIDA_MAX_UPLOAD or not 1 <= len(names[0]) <= 80:
            self._send_json(413, {'error': 'The archive is empty, exceeds 16 MiB, or has an invalid filename length.'})
            return
        if not _BP883_CAIDA_UPLOAD_LOCK.acquire(blocking=False):
            self._send_json(409, {'error': 'A CAIDA import is already in progress.'})
            return
        try:
            # read1 and a wall-time deadline prevent a partial request from
            # holding the single import slot indefinitely.
            end = _bp883_clock() + 45
            body = bytearray()
            old_timeout = self.connection.gettimeout()
            try:
                while len(body) < size:
                    left = end - _bp883_clock()
                    if left <= 0:
                        raise TimeoutError
                    self.connection.settimeout(min(10, left))
                    part = self.rfile.read1(min(64 * 1024, size - len(body)))
                    if not part:
                        self._send_json(400, {'error': 'CAIDA upload ended before the file was received.'})
                        return
                    body.extend(part)
            except (OSError, TimeoutError):
                self._send_json(408, {'error': 'The CAIDA upload did not finish in time.'})
                return
            finally:
                self.connection.settimeout(old_timeout)
            try:
                result = ORCHESTRATOR.import_caida_snapshot(bytes(body), names[0])
            except CaidaError as exc:
                self._send_json(400, {'error': str(exc)[:220]})
                return
            except OSError:
                self._send_json(503, {'error': 'Could not save the CAIDA snapshot to the local data volume.'})
                return
            if result['busy']:
                self._send_json(409, {'error': 'CAIDA is already refreshing or importing. Wait for it to finish.'})
                return
            self._send_json(200, result)
        finally:
            _BP883_CAIDA_UPLOAD_LOCK.release()

    def do_POST(self) -> None:
        route = urlparse(self.path).path
        if not self._verify_token():
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "invalid_local_token"})
            return

        # BiGPerm Shodan Step 3: explicit one-host action, after the local token check.
        if route == shodan_panel.ROUTE:
            shodan_panel.handle_post(self, ORCHESTRATOR)
            return

        try:
            if route == "/api/caida/import":
                self._bp883_caida_upload()
                return

            if route == "/api/caida/refresh":
                self._send_json(HTTPStatus.ACCEPTED, ORCHESTRATOR.start_caida_refresh())
                return

            if route == "/api/inventory/clear":
                self._send_json(HTTPStatus.OK, ORCHESTRATOR.clear_workspace())
                return

            if route == "/api/inventory/load-demo":
                self._send_json(HTTPStatus.OK, ORCHESTRATOR.load_synthetic_demo())
                return

            if route == "/api/inventory/import":
                body = self._read_json_body()
                summary = ORCHESTRATOR.import_inventory(
                    str(body.get("format", "")), str(body.get("content", ""))
                )
                self._send_json(HTTPStatus.OK, summary)
                return

            if route == "/api/observed/build":
                body = self._read_json_body()
                verify_pfx = bool(body.get("verify_prefixes", True))
                force_ref = bool(body.get("force_refresh", False))
                status = ORCHESTRATOR.start_observation(
                    hops=1, verify_prefixes=verify_pfx, force_refresh=force_ref
                )
                self._send_json(HTTPStatus.ACCEPTED, status)
                return

            if route == "/api/neighbors/pin":
                body = self._read_json_body()
                res = ORCHESTRATOR.update_pins(
                    str(body.get("action", "pin")),
                    asn=int(body.get("asn", 0)),
                    target_asn=int(body.get("target_asn", 0)),
                    top_n=int(body.get("top_n", 5)),
                )
                self._send_json(HTTPStatus.OK, res)
                return

            if route == "/api/xpanse/connect":
                body = self._read_json_body()
                st = ORCHESTRATOR.xpanse.connect_and_verify(
                    str(body.get("url", "")),
                    str(body.get("key_id", "")),
                    str(body.get("api_key", "")),
                    remember_local=bool(body.get("remember_local", False)),
                )
                self._send_json(HTTPStatus.OK, st)
                return

            if route == "/api/xpanse/disconnect":
                self._send_json(HTTPStatus.OK, ORCHESTRATOR.xpanse.disconnect())
                return

            if route == "/api/xpanse/run":
                body = self._read_json_body()
                mode = str(body.get("mode", "enrich"))
                dao_filter = str(body.get("dao_filter", ""))
                chain_ripe = bool(body.get("chain_ripe", True))
                job = ORCHESTRATOR.start_xpanse_pipeline(
                    mode=mode, dao_filter=dao_filter, chain_ripe=chain_ripe
                )
                self._send_json(HTTPStatus.ACCEPTED, job)
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
        except (InventoryError, BgpError, XpanseApiError, ValueError) as exc:
            code = getattr(exc, "code", None) or str(exc) or "bad_request"
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": code[:120]})


def main() -> None:
    server = ThreadingHTTPServer((BIND_HOST, BIND_PORT), BiGPermHandler)
    print(f"BiGPerm v{VERSION} listening on http://{BIND_HOST}:{BIND_PORT} (data_dir={DATA_DIR})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down BiGPerm.")
        server.server_close()


if __name__ == "__main__":
    main()
