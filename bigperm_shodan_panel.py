"""Local-token protected, passive Shodan lookups and in-memory credential sessions."""
from __future__ import annotations

import json
import re
from http import HTTPStatus
from secrets import token_urlsafe
from threading import Lock, Timer
from time import monotonic

from shodan_https import lookup_exact_ipv4, shodan_enabled, valid_session_key
from shodan_provider import canonical_public_host

ROUTE = '/api/inventory/loaded/shodan'
_MIN_SECONDS = 3.0
_MAX_VISIBLE_SERVICES = 50
_MAX_BATCH_HOSTS = 1024  # Existing preview limit; never truncate a confirmed plan.
_SINGLE_LOOKUP = Lock()
_next_dispatch = 0.0

# The browser keeps only an opaque handle. No credential file, host credential,
# database, URL, client storage, or environment key fallback is used.
_SESSION_LOCK = Lock()
_sessions: dict[str, tuple[str, float]] = {}
_expiry_timer: Timer | None = None
_SESSION_SECONDS = 8 * 60 * 60
_MAX_SESSIONS = 16


def _purge(now):
    for handle, (_, expires) in tuple(_sessions.items()):
        if now >= expires:
            del _sessions[handle]


def _expire():
    global _expiry_timer
    with _SESSION_LOCK:
        _expiry_timer = None
        _schedule_expiry()


def _schedule_expiry():
    """Under _SESSION_LOCK: use at most one timer to erase expired keys."""
    global _expiry_timer
    now = monotonic()
    _purge(now)
    if _sessions and _expiry_timer is None:
        delay = max(0, min(expires for _, expires in _sessions.values()) - now)
        _expiry_timer = Timer(delay, _expire)
        _expiry_timer.daemon = True
        _expiry_timer.start()


def _valid_handle(value):
    return isinstance(value, str) and len(value) == 43 and re.fullmatch(r'[A-Za-z0-9_-]{43}', value) is not None


def _get_key(handle):
    with _SESSION_LOCK:
        _purge(monotonic())
        entry = _sessions.get(handle)
        return entry[0] if entry else None


def _credential_action(body):
    action = body.get('action')
    if action == 'connect':
        if set(body) != {'action', 'session_key'} or not valid_session_key(body['session_key']):
            return HTTPStatus.BAD_REQUEST, {'status': 'credential_unavailable'}
        with _SESSION_LOCK:
            now = monotonic()
            _purge(now)
            if len(_sessions) >= _MAX_SESSIONS:
                return HTTPStatus.TOO_MANY_REQUESTS, {'status': 'session_limit'}
            handle = token_urlsafe(32)
            _sessions[handle] = (body['session_key'], now + _SESSION_SECONDS)
            _schedule_expiry()
        return HTTPStatus.OK, {'status': 'connected', 'handle': handle}
    if set(body) != {'action', 'handle'} or not _valid_handle(body.get('handle')):
        return HTTPStatus.BAD_REQUEST, {'status': 'invalid_request'}
    handle = body['handle']
    if action == 'disconnect':
        with _SESSION_LOCK:
            _sessions.pop(handle, None)
        return HTTPStatus.OK, {'status': 'disconnected'}
    return (HTTPStatus.OK, {'status': 'connected'}) if _get_key(handle) else (
        HTTPStatus.FORBIDDEN, {'status': 'session_expired'})


def _row_ip(row, field):
    """An explicit host or /32 is eligible; range-shaped rows never expand."""
    if field == 'network':
        address, count, end = row.network, row.ip_count, row.range_end
    else:
        # Panel rows already display exact literal vs. range/CIDR. The POST
        # independently checks the underlying inventory rather than trusting UI.
        return canonical_public_host(row['address'])
    return canonical_public_host(address) if count == 1 and end is None else None


def decorate_page(page: dict) -> dict:
    page['shodan_available'] = shodan_enabled()
    if page['shodan_available'] and not page['demo']:
        for row in page['items']:
            ip = _row_ip(row, 'address')
            if ip:
                row['shodan_host'] = ip
    return page


def _valid_revision(value):
    return type(value) is int and 0 <= value <= 2**53 - 1


def _valid_selection(inventory, ip):
    """Caller holds the inventory lock."""
    return (inventory.inventory_hash != 'synthetic-demo' and
            any(_row_ip(row, 'network') == ip for row in inventory.records))


def lookup(inventory, body):
    global _next_dispatch
    action = body.get('action')
    loaded = action == 'loaded'
    fields = {'action', 'ip', 'handle'} | ({'revision'} if loaded else set())
    if set(body) != fields or not _valid_handle(body['handle']) or (loaded and not _valid_revision(body['revision'])):
        return HTTPStatus.BAD_REQUEST, {'status': 'invalid_request'}
    ip = canonical_public_host(body['ip'])
    if ip is None:
        return HTTPStatus.BAD_REQUEST, {'status': 'invalid_ip'}
    handle = body['handle']
    revision = body.get('revision')
    if not _SINGLE_LOOKUP.acquire(blocking=False):
        return HTTPStatus.TOO_MANY_REQUESTS, {'status': 'busy'}
    try:
        if loaded:
            with inventory._lock:
                if revision != inventory._loaded_ip_generation:
                    return HTTPStatus.CONFLICT, {'status': 'inventory_changed'}
                if not _valid_selection(inventory, ip):
                    return HTTPStatus.FORBIDDEN, {'status': 'out_of_scope'}
        session_key = _get_key(handle)
        if session_key is None:
            return HTTPStatus.FORBIDDEN, {'status': 'session_expired'}
        now = monotonic()
        if now < _next_dispatch:
            return HTTPStatus.TOO_MANY_REQUESTS, {'status': 'busy'}
        _next_dispatch = now + _MIN_SECONDS
        # Never hold the inventory or credential lock across provider I/O.
        result = lookup_exact_ipv4(ip, session_key)
        if not shodan_enabled():
            return HTTPStatus.FORBIDDEN, {'status': 'disabled'}
        if _get_key(handle) is None:
            return HTTPStatus.FORBIDDEN, {'status': 'session_expired'}
        if loaded:
            with inventory._lock:
                if revision != inventory._loaded_ip_generation:
                    return HTTPStatus.CONFLICT, {'status': 'inventory_changed'}
        return HTTPStatus.OK, {
            'source': 'Shodan', 'ip': ip, 'revision': revision, 'status': result.status.value,
            'checked_at': result.checked_at, 'ignored_service_rows': result.ignored_service_rows,
            'service_count': len(result.services),
            'port_count': len({row.port for row in result.services}),
            'services': [{'port': row.port, 'transport': row.transport, 'product': row.product,
                          'observed_at': row.observed_at}
                         for row in result.services[:_MAX_VISIBLE_SERVICES]],
        }
    finally:
        _SINGLE_LOOKUP.release()


def preview_batch(inventory, body):
    """Build a local preview without sending any provider traffic."""
    if (set(body) != {'action', 'revision', 'handle'} or not _valid_revision(body['revision'])
            or not _valid_handle(body['handle'])):
        return HTTPStatus.BAD_REQUEST, {'status': 'invalid_request'}
    if _get_key(body['handle']) is None:
        return HTTPStatus.FORBIDDEN, {'status': 'session_expired'}
    with inventory._lock:
        revision = inventory._loaded_ip_generation
        if revision != body['revision']:
            return HTTPStatus.CONFLICT, {'status': 'inventory_changed'}
        hosts = set()
        skipped = duplicate = 0
        demo = inventory.inventory_hash == 'synthetic-demo'
        for row in inventory.records:
            ip = None if demo else _row_ip(row, 'network')
            if ip is None:
                skipped += 1
            elif ip in hosts:
                duplicate += 1
            else:
                hosts.add(ip)
                if len(hosts) > _MAX_BATCH_HOSTS:
                    return HTTPStatus.BAD_REQUEST, {'status': 'batch_limit'}
        return HTTPStatus.OK, {
            'status': 'batch_plan', 'revision': revision, 'hosts': sorted(hosts),
            'skipped_rows': skipped, 'duplicate_rows': duplicate,
            'min_interval_ms': int(_MIN_SECONDS * 1000),
        }


def _unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError('duplicate keys')
    return obj


def _direct_local_origin(headers) -> bool:
    """The credential POST is only supported on the app's local HTTP origin.

    Docker forwarding can make the peer look non-loopback inside the container.
    Match the browser Origin and Host instead; the deployment must still bind
    the published service to loopback. Do not trust forwarded host headers.
    """
    hosts = headers.get_all('Host', [])
    origins = headers.get_all('Origin', [])
    sites = headers.get_all('Sec-Fetch-Site', [])
    if (len(hosts) != 1 or len(origins) != 1 or sites not in ([], ['same-origin'])
            or any(headers.get_all(name) for name in
                   ('Forwarded', 'X-Forwarded-Host', 'X-Forwarded-For', 'X-Forwarded-Proto'))):
        return False
    host = hosts[0]
    match = re.fullmatch(r'(?:127\.0\.0\.1|localhost)(?::([1-9][0-9]{0,4}))?', host)
    return bool(match and (match[1] is None or int(match[1]) <= 65535)
                and origins[0] == 'http://' + host)


def handle_post(handler, inventory) -> None:
    """Called only after the app's local token gate. No query strings or logs."""
    if not _direct_local_origin(handler.headers):
        handler.close_connection = True
        handler._send_json(HTTPStatus.FORBIDDEN, {'status': 'local_only'})
        return
    try:
        size_headers = handler.headers.get_all('Content-Length', [])
        types = handler.headers.get_all('Content-Type', [])
        if (handler.path != ROUTE or handler.headers.get_all('Transfer-Encoding') or
                len(size_headers) != 1 or len(types) != 1 or types[0].lower() != 'application/json'):
            raise ValueError('invalid framing')
        size = size_headers[0]
        if not 1 <= len(size) <= 3 or not size.isascii() or not size.isdecimal() or not 0 < int(size) <= 768:
            raise ValueError('invalid length')
        raw = handler.rfile.read(int(size))
        if len(raw) != int(size):
            raise ValueError('short body')
        body = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique_object)
    except (ValueError, OSError, RecursionError):
        handler.close_connection = True
        handler._send_json(HTTPStatus.BAD_REQUEST, {'status': 'invalid_request'})
        return
    action = body.get('action') if isinstance(body, dict) else None
    if action == 'disconnect':
        status, payload = _credential_action(body)
    elif not shodan_enabled():
        status, payload = HTTPStatus.FORBIDDEN, {'status': 'disabled'}
    elif action in ('connect', 'status'):
        status, payload = _credential_action(body)
    elif action == 'preview':
        status, payload = preview_batch(inventory, body)
    elif action in ('direct', 'loaded'):
        status, payload = lookup(inventory, body)
    else:
        status, payload = HTTPStatus.BAD_REQUEST, {'status': 'invalid_request'}
    handler._send_json(status, payload)
