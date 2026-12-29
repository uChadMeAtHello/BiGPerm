"""Offline Shodan result contract and scope guard for a future BiGPerm adapter.

No network client, key handling, persistence, or application hooks live here.
The caller supplies a transport; the walkthrough supplies only test doubles.
"""

from collections.abc import Callable, Collection
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from ipaddress import IPv4Address, IPv4Network


_MAX_SERVICE_ROWS = 4096
# Conservatively exclude this special-purpose block on Python versions whose
# is_global classification differs. There is no use for it in the pilot.
_SPECIAL_PURPOSE = IPv4Network("192.0.0.0/24")


class Status(str, Enum):
    DISABLED = "disabled"
    OUT_OF_SCOPE = "out_of_scope"
    OBSERVED = "observed"
    RECORD_NO_SERVICE_DETAILS = "record_no_service_details"
    NO_RECORD = "no_record"
    RATE_LIMITED = "rate_limited"
    ACCESS_DENIED = "access_denied"
    CREDENTIAL_UNAVAILABLE = "credential_unavailable"
    LOOKUP_FAILED = "lookup_failed"


class ReplyKind(str, Enum):
    HOST_RECORD = "host_record"
    NO_RECORD = "no_record"
    RATE_LIMITED = "rate_limited"
    ACCESS_DENIED = "access_denied"
    CREDENTIAL_UNAVAILABLE = "credential_unavailable"
    FAILED = "failed"


@dataclass(frozen=True, slots=True)
class TransportReply:
    """The future HTTP adapter classifies its response before handing it here.

    NO_RECORD is for a recognized provider no-data response, not a generic HTTP
    error, a timeout, a malformed body, or an arbitrary empty response.
    """

    kind: ReplyKind
    payload: object = None


@dataclass(frozen=True, slots=True)
class ServiceObservation:
    port: int
    transport: str
    product: str | None
    observed_at: str | None


@dataclass(frozen=True, slots=True)
class LookupResult:
    status: Status
    ip: str | None = None
    checked_at: str | None = None
    services: tuple[ServiceObservation, ...] = ()
    ignored_service_rows: int = 0
    source: str = "Shodan"


def canonical_public_host(value: object) -> str | None:
    """Accept a globally routable IPv4 literal or its exact /32 form only."""
    if not isinstance(value, str) or len(value) > 64:
        return None
    text = value.strip()
    if text.endswith("/32"):
        text = text[:-3]
    try:
        address = IPv4Address(text)
    except ValueError:
        return None
    if (
        not address.is_global
        or address.is_reserved
        or address.is_multicast
        or address.is_loopback
        or address.is_link_local
        or address.is_unspecified
        or address in _SPECIAL_PURPOSE
    ):
        return None
    return str(address)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso_utc(value: datetime) -> str:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("lookup clock must include a timezone")
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _observed_at(value: object) -> str | None:
    # Datapedia defines banner timestamps as UTC. API examples omit an offset.
    # Never substitute the lookup time for an unknown observation time.
    if not isinstance(value, str) or not 19 <= len(value) <= 40 or value[10] != "T":
        return None
    try:
        iso_value = value[:-1] + "+00:00" if value.endswith("Z") else value
        parsed = datetime.fromisoformat(iso_value)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return _iso_utc(parsed)
    except (ValueError, OverflowError):
        return None


def _product(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    # Keep a short printable label only. Future UI code must render as text.
    label = " ".join("".join(c if c.isprintable() else " " for c in value[:256]).split())
    return label[:96].rstrip() or None


def _host_result(payload: object, ip: str, checked_at: str) -> LookupResult:
    # Bind the response to the literal that was requested. A mismatched host
    # or an unknown payload shape must never become a positive or no-record.
    if not isinstance(payload, dict) or payload.get("ip_str") != ip or "error" in payload:
        return LookupResult(Status.LOOKUP_FAILED, ip, checked_at)
    rows = payload.get("data")
    if not isinstance(rows, list) or len(rows) > _MAX_SERVICE_ROWS:
        return LookupResult(Status.LOOKUP_FAILED, ip, checked_at)
    if not rows:
        return LookupResult(Status.RECORD_NO_SERVICE_DETAILS, ip, checked_at)

    services: dict[tuple[int, str], ServiceObservation] = {}
    ignored = 0
    for row in rows:
        if not isinstance(row, dict) or row.get("ip_str", ip) != ip:
            ignored += 1
            continue
        port, transport = row.get("port"), row.get("transport")
        if type(port) is not int or not 1 <= port <= 65535 or transport not in ("tcp", "udp"):
            ignored += 1
            continue
        service = ServiceObservation(
            port, transport, _product(row.get("product")), _observed_at(row.get("timestamp"))
        )
        key = (port, transport)
        previous = services.get(key)
        # Fixed-width UTC strings sort chronologically. Prefer the latest
        # observation for this port/transport, never a guessed service name.
        if previous is None or (service.observed_at or "") > (previous.observed_at or ""):
            services[key] = service
    if not services:
        return LookupResult(Status.LOOKUP_FAILED, ip, checked_at, ignored_service_rows=ignored)
    return LookupResult(Status.OBSERVED, ip, checked_at, tuple(services[k] for k in sorted(services)), ignored)


def lookup_one(
    selection: object,
    *,
    enabled: bool = False,
    loaded_exact_ipv4: Collection[str],
    approved_exact_ipv4: Collection[str],
    fetch: Callable[[str], TransportReply],
    clock: Callable[[], datetime] = _utc_now,
) -> LookupResult:
    """Evaluate one explicit lookup action; never infer or schedule any others.

    The future server must supply trusted collections of canonical IP strings:
    one from exact rows in its current inventory and one from operator policy.
    Do not accept either collection from the browser. Empty approval denies all.
    """
    if enabled is not True:
        return LookupResult(Status.DISABLED)
    ip = canonical_public_host(selection)
    if ip is None or ip not in loaded_exact_ipv4 or ip not in approved_exact_ipv4:
        return LookupResult(Status.OUT_OF_SCOPE)

    try:
        reply = fetch(ip)
    except OSError:
        # Examples: socket timeout or TLS failure. Do not echo details that
        # might contain the request URL or key. There are no retries here.
        return LookupResult(Status.LOOKUP_FAILED, ip, _iso_utc(clock()))
    checked_at = _iso_utc(clock())
    if not isinstance(reply, TransportReply) or not isinstance(reply.kind, ReplyKind):
        return LookupResult(Status.LOOKUP_FAILED, ip, checked_at)
    if reply.kind is ReplyKind.HOST_RECORD:
        return _host_result(reply.payload, ip, checked_at)
    status = {
        ReplyKind.NO_RECORD: Status.NO_RECORD,
        ReplyKind.RATE_LIMITED: Status.RATE_LIMITED,
        ReplyKind.ACCESS_DENIED: Status.ACCESS_DENIED,
        ReplyKind.CREDENTIAL_UNAVAILABLE: Status.CREDENTIAL_UNAVAILABLE,
        ReplyKind.FAILED: Status.LOOKUP_FAILED,
    }[reply.kind]
    return LookupResult(status, ip, checked_at)
