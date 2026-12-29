"""Scope-checked server-side Shodan exact-host adapter; no CLI.

Application code must use lookup_selected_host to enforce scope.
This module deliberately has no scanning, search, discovery, or batch methods.
"""

from http.client import HTTPException
import json
import os
import ssl
from time import monotonic
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import HTTPSHandler, HTTPRedirectHandler, Request, build_opener


from shodan_provider import LookupResult, ReplyKind, TransportReply, canonical_public_host, lookup_one


_HOST_ENDPOINT = "https://api.shodan.io/shodan/host/"
_IO_TIMEOUT = 5.0  # Inactivity bound for individual socket operations, not DNS.
_RESPONSE_BUDGET = 10.0  # Checked between operations; not a hard wall deadline.
_MAX_BODY = 2 * 1024 * 1024
_MAX_ROWS = 4096  # Match Step 1's result contract.
# Deliberately conservative: do not mistake generic 404s or proxy pages for
# evidence that Shodan has no record. Recheck wording during the live pilot.
_NO_RECORD_MESSAGES = frozenset({"no information available for that ip"})


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # A redirect must never forward the key, including to this same host.
        return None


def _make_opener():
    # Keep certificate and hostname verification on, using default trust. Use
    # a client context explicitly so optional SSLKEYLOGFILE is not activated.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_default_certs(ssl.Purpose.SERVER_AUTH)
    # urllib uses the system/environment proxy settings. Deployment must apply
    # its approved egress policy; do not add a direct-connection fallback.
    return build_opener(_NoRedirect(), HTTPSHandler(context=context))


def valid_session_key(key: object) -> bool:
    # Accept opaque visible ASCII without whitespace. This is a local syntax
    # check, not verification that Shodan recognizes the credential.
    return isinstance(key, str) and 1 <= len(key) <= 256 and all(33 <= ord(c) <= 126 for c in key)


def _reject_constant(_value):
    raise ValueError("Invalid JSON constant")


def _unique_fields(pairs):
    output = {}
    for key, value in pairs:
        if key in output:
            raise ValueError("Duplicate JSON field")
        output[key] = value
    return output


def _read_json(response, deadline: float) -> dict:
    if response.headers.get_content_type() != "application/json":
        raise ValueError("Not JSON")
    if response.headers.get("Content-Encoding", "identity").strip().lower() != "identity":
        raise ValueError("Unsupported response encoding")
    byte_count = response.headers.get("Content-Length")
    expected = None
    if byte_count is not None:
        expected = int(byte_count)
        if not 0 <= expected <= _MAX_BODY:
            raise ValueError("Response too large or invalid")

    # Read in bounded chunks, even when the server does not send a length.
    # read1 allows the budget to be checked between buffered reads. urllib's
    # DNS, TLS and header processing are not subject to a hard wall deadline.
    body = bytearray()
    while True:
        if monotonic() >= deadline:
            raise TimeoutError("Response budget exceeded")
        chunk = response.read1(min(65536, _MAX_BODY + 1 - len(body)))
        if not chunk:
            break
        body.extend(chunk)
        if len(body) > _MAX_BODY:
            raise ValueError("Response too large")
    if monotonic() >= deadline:
        raise TimeoutError("Response budget exceeded")
    if expected is not None and len(body) != expected:
        raise ValueError("Truncated response")
    result = json.loads(body.decode("utf-8"), parse_constant=_reject_constant, object_pairs_hook=_unique_fields)
    if not isinstance(result, dict):
        raise ValueError("Unexpected response shape")
    return result


def _project_host(payload: dict, ip: str, key: str) -> TransportReply:
    rows = payload.get("data")
    if payload.get("ip_str") != ip or "error" in payload or not isinstance(rows, list) or len(rows) > _MAX_ROWS:
        return TransportReply(ReplyKind.FAILED)
    # Keep the same row count so the provider reports ignored rows correctly.
    # Leave all banner bodies, hostnames, vulnerabilities and org labels behind.
    projected = []
    encoded_key = urlencode({"key": key})[4:]
    for row in rows:
        if not isinstance(row, dict) or row.get("ip_str", ip) != ip:
            projected.append(None)
            continue
        port, transport = row.get("port"), row.get("transport")
        if type(port) is not int or not 1 <= port <= 65535 or transport not in ("tcp", "udp"):
            projected.append(None)
            continue
        item = {"port": port, "transport": transport}
        for field in ("product", "timestamp"):
            value = row.get(field)
            if not isinstance(value, str) or key in value or encoded_key in value:
                continue
            if field == "product":
                item[field] = value[:256]
            elif len(value) <= 40:
                item[field] = value
        projected.append(item)
    return TransportReply(ReplyKind.HOST_RECORD, {"ip_str": ip, "data": projected})


def _classify_response(response, ip: str, key: str, deadline: float) -> TransportReply:
    code = response.code
    if code in (401, 403):
        return TransportReply(ReplyKind.ACCESS_DENIED)
    if code == 429:
        return TransportReply(ReplyKind.RATE_LIMITED)
    if code not in (200, 404):
        return TransportReply(ReplyKind.FAILED)
    payload = _read_json(response, deadline)
    if code == 404:
        message = payload.get("error")
        if (set(payload) == {"error"} and isinstance(message, str)
                and message.strip().lower().removesuffix(".") in _NO_RECORD_MESSAGES):
            return TransportReply(ReplyKind.NO_RECORD)
        return TransportReply(ReplyKind.FAILED)
    return _project_host(payload, ip, key)


def _fetch_exact(ip: str, key: str | None) -> TransportReply:
    # Defense in depth: reject even /32 here; the scope guard canonicalizes it.
    if not isinstance(ip, str) or canonical_public_host(ip) != ip:
        return TransportReply(ReplyKind.FAILED)
    if not valid_session_key(key):
        # This failure is local: the HTTPS opener has not been created.
        return TransportReply(ReplyKind.CREDENTIAL_UNAVAILABLE)
    try:
        deadline = monotonic() + _RESPONSE_BUDGET
        request = Request(
            _HOST_ENDPOINT + ip + "?" + urlencode({"key": key}), method="GET",
            headers={"Accept": "application/json", "Accept-Encoding": "identity"},
        )
        try:
            response = _make_opener().open(request, timeout=_IO_TIMEOUT)
        except HTTPError as error_response:
            # HTTPError is also a closeable response; never stringify it.
            response = error_response
        with response:
            return _classify_response(response, ip, key, deadline)
    except (OSError, HTTPException, ValueError, RecursionError):
        # Transient failures, bad JSON, TLS errors, and oversized content must
        # never become NO_RECORD. Don't log exceptions, bodies or request URLs.
        return TransportReply(ReplyKind.FAILED)


def shodan_enabled() -> bool:
    """Available by default in the loopback app; explicit non-1 settings disable it."""
    return os.environ.get("BIGPERM_SHODAN_ENABLED", "1") == "1"


def lookup_exact_ipv4(selection: object, session_key: str) -> LookupResult:
    """Read one historical host record. The local route authorizes dispatch.

    This is not an active scan. The underlying transport has one fixed host,
    rejects redirects, and sanitizes provider responses before returning them.
    """
    ip = canonical_public_host(selection)
    # Supply the one validated lookup subject to the legacy parsing adapter.
    # There is no external/persisted allowlist or implicit range expansion.
    exact = frozenset({ip}) if ip is not None else frozenset()
    return lookup_one(selection, enabled=shodan_enabled(), loaded_exact_ipv4=exact,
                      approved_exact_ipv4=exact, fetch=lambda host: _fetch_exact(host, session_key))
