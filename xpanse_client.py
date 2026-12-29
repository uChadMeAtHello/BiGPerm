"""
BiGPerm v8.5.0 — Cortex Xpanse Client with Strict 3-State Attribution
('named' DAO vs 'unknown_dao' In Xpanse vs 'not_found' External).

CRITICAL FIXES IN v8.5.0:
  1. ZERO Fake Environments or Devices for Unfound IPs (Fixes 104.28.251.192):
     Removed the fallback loop that created placeholder host records for single
     IPs not found in Xpanse. Only hosts genuinely returned by Xpanse Services
     or Xpanse Assets ever enter `discovered_hosts`!
  2. Explicit 3-State Xpanse Attribution (`xpanse_status`):
     - `'named'`       : Found in Xpanse Ranges/Services/Assets with a real DAO.
     - `'unknown_dao'` : Found IN Xpanse Ranges/Services/Assets, but Xpanse DAO
                         tag is 'Unknown' or blank (`DAO: Unknown (In Xpanse)`).
     - `'not_found'`   : Zero matches in Xpanse Ranges, Services, or Assets
                         (`NOT IN XPANSE (Non-DODIN)`).
  3. Complete `eq` + `contains` Service Probing & Full-Batch Asset Checks:
     Tries BOTH `eq` and `contains` when probing services so valid Xpanse hosts
     are never missed, and batches asset checks across all single IPs.
"""
from __future__ import annotations

import bisect
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import string
import threading
import time
from typing import Any, Callable
from urllib.parse import urlsplit

from cloud_regions import OfficialCloudPrefixLookup, resolve_environment_region_and_label
from loaded_ips import (RangeEvidence, attribution_rows, catalog_ipv4_rows,
                        checked_pages, recover_range_catalog, run_target_lookups, ipv4_bounds)
from xpanse_targeted import (CACHE_SECONDS, DEFAULT_PAGE_SOCKET_TIMEOUT, LOOKUP_SECONDS,
                             SUPERVISORS, JobSession, LookupResult,
                             exact_service_batch, lookup_ranges, merge_rows, recover_linked_ranges, settings,
                             small_addresses)
from xpanse_targeted import DEFAULT_RECOVERY_SOCKET_TIMEOUT, DEFAULT_RECOVERY_STAGE, recover_default_catalog
from inventory import InventoryRecord, _parse_asn_handles, _summarize_ipv4_range
from tls_helper import open_public_pai_tls_socket

RANGES_PATH = "/public_api/v1/assets/get_external_ip_address_ranges/"
ASSETS_PATH = "/public_api/v1/assets/get_assets_internet_exposure/"
SERVICES_PATH = "/public_api/v1/assets/get_external_services/"

MAX_XPANSE_WORKERS = 12
CATALOG_HANDOFF_SECONDS = 210  # total budget from initial catalog check
RANGE_CACHE_TTL = 86_400
MAX_CATALOG_RANGES = 50_000

FIREWALL_HINTS = (
    "firewall", "globalprotect", "pan-os", "palo alto", "fortigate", "fortinet",
    "asa", "firepower", "vpn", "ipsec", "ike", "waf", "checkpoint", "sonicwall", "big-ip",
)
FIREWALL_PORTS = frozenset({500, 4500, 8443, 4443, 10443})

ROUTER_HINTS = (
    "bgp", "ospf", "cisco ios", "ios-xe", "ios-xr", "nx-os", "junos",
    "mikrotik", "routeros", "vyos", "arista", "frrouting", "quagga",
    "edgeos", "ubiquiti", "netgear", "router", "switch",
)
ROUTER_ONLY_SERVICES = frozenset({"bgp", "bgpserver", "snmp", "snmpserver", "telnet", "telnetserver"})
ROUTER_PORTS = frozenset({179})


class XpanseApiError(RuntimeError):
    """Browser-safe exception raised when Xpanse API communication fails."""


@dataclass
class XpanseCredentials:
    host: str
    key_id: str
    api_key: str
    auth_mode: str = "advanced"


def normalize_xpanse_host(raw_url: str) -> str:
    cleaned = (raw_url or "").strip()
    if not cleaned:
        raise XpanseApiError("xpanse_url_required")
    if "://" in cleaned:
        parsed = urlsplit(cleaned)
        host = (parsed.hostname or "").strip().lower()
    else:
        head, *_ = cleaned.split("/")
        host_only, *_ = head.split(":")
        host = host_only.strip().lower()

    if not host or not re.fullmatch(r"[a-z0-9.-]{4,253}", host) or ".." in host:
        raise XpanseApiError("xpanse_invalid_fqdn")
    if host in {"localhost", "ip6-localhost"}:
        raise XpanseApiError("xpanse_host_not_allowed")
    try:
        ipaddress.ip_address(host)
        raise XpanseApiError("xpanse_ip_literal_not_allowed")
    except ValueError as err:
        if "xpanse_ip_literal_not_allowed" in str(err):
            raise

    return host if host.startswith("api-") else f"api-{host}"


def _build_headers(creds: XpanseCredentials, *, keep_alive: bool = True, mode_override: str | None = None) -> dict[str, str]:
    mode = mode_override or creds.auth_mode
    headers = {
        "Host": creds.host,
        "x-xdr-auth-id": str(creds.key_id).strip(),
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "BiGPerm/8.5.0",
        "Connection": "keep-alive" if keep_alive else "close",
    }
    if mode == "standard":
        headers["Authorization"] = creds.api_key.strip()
        return headers

    alphabet = string.ascii_letters + string.digits
    nonce = "".join(secrets.choice(alphabet) for _ in range(64))
    ts_ms = str(int(datetime.now(timezone.utc).timestamp() * 1000))
    digest = hashlib.sha256(f"{creds.api_key.strip()}{nonce}{ts_ms}".encode("utf-8")).hexdigest()
    headers["x-xdr-timestamp"] = ts_ms
    headers["x-xdr-nonce"] = nonce
    headers["Authorization"] = digest
    return headers


class _PooledXpanseSession:
    """Thread-local persistent HTTPS Keep-Alive connection pool to Cortex Xpanse."""

    def __init__(self, creds: XpanseCredentials, timeout: int = 18):
        self.creds = creds
        self.timeout = timeout
        self._local = threading.local()
        self._addr_lock = threading.Lock()
        self._resolved: tuple[int, Any] | None = None

    def _get_addr(self) -> tuple[int, Any]:
        with self._addr_lock:
            if self._resolved is not None:
                return self._resolved
            for family in (socket.AF_INET, socket.AF_UNSPEC):
                try:
                    infos = socket.getaddrinfo(self.creds.host, 443, family, socket.SOCK_STREAM)
                    if infos:
                        af, _, _, _, sockaddr = next(iter(infos))
                        resolved_ip = ipaddress.ip_address(next(iter(sockaddr)))
                        if resolved_ip.is_loopback or resolved_ip.is_private or resolved_ip.is_link_local:
                            raise XpanseApiError("xpanse_private_ip_blocked")
                        self._resolved = (af, sockaddr)
                        return self._resolved
                except OSError:
                    continue
            raise XpanseApiError(f"dns_lookup_failed:{self.creds.host}")

    def _connect(self) -> http.client.HTTPSConnection:
        af, sockaddr = self._get_addr()
        tls_sock, tls_ctx = open_public_pai_tls_socket(af, sockaddr, self.creds.host, self.timeout)
        conn = http.client.HTTPSConnection(self.creds.host, 443, timeout=self.timeout, context=tls_ctx)
        conn.sock = tls_sock
        self._local.conn = conn
        return conn

    def post(self, path: str, payload: dict[str, Any], *, mode_override: str | None = None) -> tuple[int, dict[str, Any]]:
        raw_req = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        for attempt in range(2):
            conn: http.client.HTTPSConnection | None = getattr(self._local, "conn", None)
            try:
                if conn is None:
                    conn = self._connect()
                hdrs = _build_headers(self.creds, keep_alive=True, mode_override=mode_override)
                conn.request("POST", path, body=raw_req, headers=hdrs)
                resp = conn.getresponse()
                raw_resp = resp.read().decode("utf-8", errors="replace")
                if resp.status != 200:
                    return resp.status, {}
                try:
                    parsed = json.loads(raw_resp) if raw_resp else {}
                except ValueError:
                    return resp.status, {}
                return resp.status, parsed if isinstance(parsed, dict) else {}
            except TimeoutError:
                self._local.conn = None
                if conn:
                    conn.close()
                raise  # do not silently double the timeout budget
            except (OSError, http.client.HTTPException, ValueError):
                try:
                    if conn:
                        conn.close()
                except OSError:
                    pass
                self._local.conn = None
                if attempt == 0:
                    continue
                raise XpanseApiError("xpanse_connection_interrupted")
        return 500, {}


def _extract_clean_names(val: Any) -> list[str]:
    out: list[str] = []

    def _walk(item: Any) -> None:
        if item is None:
            return
        if isinstance(item, str):
            s = item.strip()
            if not s:
                return
            if (s.startswith("{") and s.endswith("}")) or (s.startswith("[") and s.endswith("]")):
                try:
                    _walk(json.loads(s))
                    return
                except ValueError:
                    pass
            if s not in out:
                out.append(s)
            return
        if isinstance(item, dict):
            for key in ("name", "business_unit_name", "businessUnitName", "handle", "org_name", "organizationName", "title", "label", "value", "id"):
                cand = item.get(key)
                if isinstance(cand, str) and cand.strip():
                    _walk(cand)
                    return
            for v in item.values():
                if isinstance(v, (str, list, dict)):
                    _walk(v)
            return
        if isinstance(item, (list, tuple)):
            for sub in item:
                _walk(sub)
            return
        if isinstance(item, (int, float)) and not isinstance(item, bool):
            s_num = str(item)
            if s_num not in out:
                out.append(s_num)

    _walk(val)
    return out


def _clean_dao_str(val: Any) -> str:
    """Extract clean named DAOs while stripping 'Unknown' / 'N/A' roll-up tokens."""
    tokens: list[str] = []
    for raw in _extract_clean_names(val):
        for part in str(raw).split("/"):
            p = part.strip()
            if p and p.upper() not in {"UNKNOWN", "N/A", "NA", "NONE", "NULL"} and p not in tokens:
                tokens.append(p)
    return " / ".join(tokens[:3])


def _first_str(val: Any) -> str:
    names = _extract_clean_names(val)
    if not names:
        return ""
    if len(names) == 1:
        return next(iter(names))
    return " / ".join(names[:3])


def _all_strs(val: Any) -> list[str]:
    return _extract_clean_names(val)


def classify_environment(
    cloud_provider: Any,
    detected_providers: Any,
    asset_type: Any,
    region: Any,
    geo_region: Any,
    geolocations: Any,
    *,
    ip_str: str = "",
    asn: int = 0,
    cloud_lookup: OfficialCloudPrefixLookup | None = None,
) -> tuple[str, str, str]:
    cp = _first_str(cloud_provider)
    cp_low = cp.lower()
    det_list = _all_strs(detected_providers)
    det_low = " | ".join(det_list).lower()
    atype = _first_str(asset_type).lower()
    combined = f"{cp_low} | {det_low}"

    explicit_reg = _first_str(region)
    geo_str = _first_str(geo_region)
    if not geo_str and isinstance(geolocations, list) and geolocations:
        geo = next(iter(geolocations))
        if isinstance(geo, dict):
            cc = str(geo.get("countryCode") or "").strip()
            rc = str(geo.get("regionCode") or "").strip()
            geo_str = f"{cc}-{rc}".strip("-") if (cc or rc) else ""
    geo_clean = re.sub(r"[^A-Za-z0-9_.-]+", "-", geo_str).strip("-")[:24]

    if "aws" in combined or "amazon" in combined:
        prov = "aws"
    elif "azure" in combined or "microsoft" in combined:
        prov = "azure"
    elif "gcp" in combined or "google" in combined:
        prov = "gcp"
    elif "oracle" in combined or "oci" in combined:
        prov = "oci"
    elif any(cdn in combined for cdn in ("akamai", "cloudflare", "fastly", "cloudfront")):
        prov = "cdn"
    else:
        non_onprem = [
            p for p in det_list
            if p.lower() not in {"on prem", "on_prem", "on-prem", "onprem", "unknown", "none"}
        ]
        if cp and cp_low not in {"on prem", "on_prem", "none", "null"}:
            prov = re.sub(r"[^a-z0-9]+", "-", cp_low).strip("-")[:18] or "cloud"
        elif non_onprem:
            isp_raw = next(iter(non_onprem))
            prov = re.sub(r"[^a-z0-9]+", "-", isp_raw.lower()).strip("-")[:18] or "isp"
        elif "cloud" in atype:
            prov = "cloud"
        else:
            return "onprem", "", "ONPREM"

    reg_resolved, orb_lbl = resolve_environment_region_and_label(
        provider=prov,
        explicit_cloud_region=explicit_reg,
        geo_code=geo_clean,
        ip_str=ip_str,
        asn=asn,
        cloud_lookup=cloud_lookup,
    )
    return prov, (reg_resolved or geo_clean), orb_lbl


def classify_device_role(service_types: list[str], ports: list[int], classifications: list[str]) -> str:
    blob = " ".join(service_types + classifications).lower()
    if any(k in blob for k in FIREWALL_HINTS) or any(p in FIREWALL_PORTS for p in ports):
        return "firewall"
    if any(k in blob for k in ROUTER_HINTS) or any(p in ROUTER_PORTS for p in ports):
        return "router"
    low_svcs = {s.strip().lower() for s in service_types if s.strip()}
    if low_svcs and low_svcs.issubset(ROUTER_ONLY_SERVICES):
        return "router"
    return "server"


def _range_index_sort_key(entry: tuple[int, int, int, dict[str, Any]]) -> tuple[int, int]:
    s_int, _, span_int, _ = entry
    return (s_int, span_int)


def build_sorted_range_index(raw_ranges: list[dict[str, Any]]) -> tuple[list[int], list[tuple[int, int, int, dict[str, Any]]]]:
    indexed: list[tuple[int, int, int, dict[str, Any]]] = []
    for tr in raw_ranges:
        f_ip = str(tr.get("first_ip") or "").strip()
        l_ip = str(tr.get("last_ip") or "").strip()
        if not f_ip or not l_ip or ":" in f_ip:
            continue
        try:
            s_i = int(ipaddress.IPv4Address(f_ip))
            e_i = int(ipaddress.IPv4Address(l_ip))
            if e_i >= s_i:
                indexed.append((s_i, e_i, e_i - s_i + 1, tr))
        except ValueError:
            continue
    indexed.sort(key=_range_index_sort_key)
    starts = [s_i for s_i, _, _, _ in indexed]
    return starts, indexed


def find_best_matching_xpanse_range(
    r_start: int,
    r_end: int,
    starts: list[int],
    indexed: list[tuple[int, int, int, dict[str, Any]]],
) -> tuple[dict[str, Any] | None, bool, int]:
    if not starts:
        return None, False, 0

    pos = bisect.bisect_right(starts, r_end)
    best_containing: dict[str, Any] | None = None
    best_span = 1 << 62
    sub_overlap_first: dict[str, Any] | None = None
    sub_active_sum = 0

    for s_i, e_i, span_i, tr in indexed[:pos]:
        if e_i < r_start:
            continue
        if s_i <= r_start and r_end <= e_i:
            if span_i < best_span:
                best_span = span_i
                best_containing = tr
        else:
            sub_active_sum += int(tr.get("active_responsive_ips_count") or 0)
            if sub_overlap_first is None:
                sub_overlap_first = tr

    if best_containing is not None:
        is_exact = best_span == (r_end - r_start + 1)
        act = int(best_containing.get("active_responsive_ips_count") or 0)
        return best_containing, is_exact, act

    if sub_overlap_first is not None:
        return sub_overlap_first, False, sub_active_sum

    return None, False, 0


def _derive_server_query_prefixes(r_start: int, r_end: int) -> list[tuple[str, str]]:
    if r_start == r_end:
        return [("eq_ip", str(ipaddress.IPv4Address(r_start)))]

    s_ip = ipaddress.IPv4Address(r_start)
    e_ip = ipaddress.IPv4Address(r_end)
    cidrs = list(ipaddress.summarize_address_range(s_ip, e_ip))
    main_cidr = str(max(cidrs, key=lambda n: n.num_addresses))

    s_octs = str(s_ip).split(".")
    e_octs = str(e_ip).split(".")
    o1_s, o2_s, o3_s, _ = s_octs
    o1_e, o2_e, o3_e, _ = e_octs

    if o1_s == o1_e and o2_s == o2_e and o3_s == o3_e:
        return [("subnet", f"{main_cidr}|{o1_s}.{o2_s}.{o3_s}.")]
    if o1_s == o1_e and o2_s == o2_e:
        return [("subnet", f"{main_cidr}|{o1_s}.{o2_s}.")]
    return [("subnet", f"{main_cidr}|{o1_s}.")]


def _compact_range_row(r: dict[str, Any]) -> dict[str, Any]:
    return {
        "range_id": r.get("range_id"),
        "first_ip": r.get("first_ip"),
        "last_ip": r.get("last_ip"),
        "ips_count": r.get("ips_count"),
        "active_responsive_ips_count": r.get("active_responsive_ips_count"),
        "dodin_area_of_operations": r.get("dodin_area_of_operations"),
        "asn_handles": r.get("asn_handles"),
        "organization_handles": r.get("organization_handles"),
        "battle_station_numbers": r.get("battle_station_numbers"),
        "tags": r.get("tags"),
        "annotation": r.get("annotation"),
    }


def _format_parent_range_summary(tr: dict[str, Any], is_exact: bool) -> str:
    parts: list[str] = []
    rid = str(tr.get("range_id") or "").strip()
    f_ip = str(tr.get("first_ip") or "").strip()
    l_ip = str(tr.get("last_ip") or "").strip()
    p_act = int(tr.get("active_responsive_ips_count") or 0)

    if not is_exact and f_ip and l_ip:
        r_lbl = rid if "/" in rid else f"{f_ip}-{l_ip}"
        parts.append(f"Parent {r_lbl} ({p_act} active in supernet)")
    orgs = _all_strs(tr.get("organization_handles"))
    if orgs:
        parts.append(f"Org: {'/'.join(orgs[:2])}")
    tags = _all_strs(tr.get("tags"))
    if tags:
        parts.append(f"Tags: {', '.join(tags[:3])}")
    ann = str(tr.get("annotation") or "").strip()
    if ann:
        parts.append(f"Note: {ann[:45]}")
    return " · ".join(parts)[:200]


class XpanseManager:
    """High-concurrency Cortex Xpanse API manager with strict 3-state attribution."""

    def __init__(self, data_dir: Path):
        self.data_dir = data_dir
        self.creds_path = data_dir / "xpanse_user_config.json"
        self.range_cache_path = data_dir / "xpanse_ranges_v845.json"
        self.services_cache_path = data_dir / "xpanse_services_cache.json"
        self.cloud_prefixes = OfficialCloudPrefixLookup(data_dir)
        self._lock = threading.Lock()
        self._fetch_ranges_lock = threading.Lock()
        self._creds: XpanseCredentials | None = None
        self._remembered = False
        self._cached_ranges: list[dict[str, Any]] = []
        self._range_starts: list[int] = []
        self._range_indexed: list[tuple[int, int, int, dict[str, Any]]] = []
        self._cached_ranges_ts: float = 0.0
        self._svc_by_ip_cache: dict[str, list[dict[str, Any]]] = {}
        self._loaded_catalog = None
        self._catalog_epoch = 0
        self._catalog_activity = None
        self._partial_loaded_catalog = None
        self._recent_owned_rows = []
        self._recent_owned_time = 0.0
        self._load_saved_or_env()

    def _load_saved_or_env(self) -> None:
        # Load any pre-indexed services cache from disk into O(1) IP map if available
        if self.services_cache_path.exists():
            try:
                s_disk = json.loads(self.services_cache_path.read_text(encoding="utf-8"))
                if isinstance(s_disk, dict) and isinstance(s_disk.get("services"), list):
                    for srow in s_disk["services"]:
                        if isinstance(srow, dict):
                            for ip_k in _all_strs(srow.get("ip_address")):
                                self._svc_by_ip_cache.setdefault(ip_k, []).append(srow)
            except Exception:
                pass

        env_fqdn = os.environ.get("BIGPERM_XPANSE_FQDN", "").strip()
        env_id = os.environ.get("BIGPERM_XPANSE_KEY_ID", "").strip()
        env_key = os.environ.get("BIGPERM_XPANSE_API_KEY", "").strip()
        if env_fqdn and env_id and env_key:
            try:
                self._creds = XpanseCredentials(
                    host=normalize_xpanse_host(env_fqdn), key_id=env_id, api_key=env_key
                )
                return
            except XpanseApiError:
                pass

        if self.creds_path.exists():
            try:
                raw = json.loads(self.creds_path.read_text(encoding="utf-8"))
                if raw.get("host") and raw.get("key_id") and raw.get("api_key"):
                    self._creds = XpanseCredentials(
                        host=normalize_xpanse_host(str(raw["host"])),
                        key_id=str(raw["key_id"]),
                        api_key=str(raw["api_key"]),
                        auth_mode=str(raw.get("auth_mode", "advanced")),
                    )
                    self._remembered = True
            except Exception:
                self._creds = None

    def warm_catalog_async(self) -> None:
        def _bg() -> None:
            try:
                creds = self._require_creds()
                sess = _PooledXpanseSession(creds, timeout=20)
                self._get_loaded_catalog(sess)
            except Exception:
                pass
        threading.Thread(target=_bg, name="bigperm-xpanse-warm", daemon=True).start()

    def status(self) -> dict[str, Any]:
        with self._lock:
            if not self._creds:
                return {"configured": False, "host": "", "key_id": "", "auth_mode": "", "remembered": False}
            return {
                "configured": True,
                "host": self._creds.host,
                "key_id": self._creds.key_id,
                "auth_mode": self._creds.auth_mode,
                "remembered": self._remembered,
                "cached_ranges": len(self._loaded_catalog[2]) if self._loaded_catalog else len(self._cached_ranges),
            }

    def connect_and_verify(
        self, raw_url: str, key_id: str, api_key: str, *, remember_local: bool = False
    ) -> dict[str, Any]:
        host = normalize_xpanse_host(raw_url)
        kid = (key_id or "").strip()
        secret = (api_key or "").strip()

        if not secret:
            with self._lock:
                if self._creds and self._creds.host == host and self._creds.key_id == kid:
                    secret = self._creds.api_key
        if not kid or not secret:
            raise XpanseApiError("xpanse_credentials_incomplete")

        temp = XpanseCredentials(host=host, key_id=kid, api_key=secret, auth_mode="advanced")
        session = _PooledXpanseSession(temp, timeout=18)
        probe_body = {"request_data": {"search_from": 0, "search_to": 1, "filters": []}}

        detected_mode = None
        last_status = 0
        for mode in ("advanced", "standard"):
            code, _ = session.post(RANGES_PATH, probe_body, mode_override=mode)
            last_status = code
            if code == 200:
                detected_mode = mode
                break

        if not detected_mode:
            raise XpanseApiError(f"xpanse_auth_failed_http_{last_status}")

        temp.auth_mode = detected_mode
        with self._lock:
            self._creds = temp
            self._catalog_epoch += 1
            self._loaded_catalog = None
            self._partial_loaded_catalog = None
            self._recent_owned_rows = []
            self._recent_owned_time = 0.0
            self._remembered = remember_local
            self._cached_ranges = []
            self._range_starts = []
            self._range_indexed = []
            self._cached_ranges_ts = 0.0
            if remember_local:
                self.creds_path.write_text(
                    json.dumps({
                        "host": temp.host,
                        "key_id": temp.key_id,
                        "api_key": temp.api_key,
                        "auth_mode": temp.auth_mode,
                    }),
                    encoding="utf-8",
                )
                try:
                    self.creds_path.chmod(0o600)
                except OSError:
                    pass
            elif self.creds_path.exists():
                try:
                    self.creds_path.unlink()
                except OSError:
                    pass

        return self.status()

    def disconnect(self) -> dict[str, Any]:
        with self._lock:
            self._creds = None
            self._catalog_epoch += 1
            self._loaded_catalog = None
            self._partial_loaded_catalog = None
            self._recent_owned_rows = []
            self._recent_owned_time = 0.0
            self._remembered = False
            self._cached_ranges = []
            self._range_starts = []
            self._range_indexed = []
            self._cached_ranges_ts = 0.0
            self._svc_by_ip_cache.clear()
            for p in (self.creds_path, self.range_cache_path, self.services_cache_path):
                if p.exists():
                    try:
                        p.unlink()
                    except OSError:
                        pass
        return self.status()

    def _require_creds(self) -> XpanseCredentials:
        with self._lock:
            if not self._creds:
                raise XpanseApiError("xpanse_not_connected")
            return XpanseCredentials(
                host=self._creds.host,
                key_id=self._creds.key_id,
                api_key=self._creds.api_key,
                auth_mode=self._creds.auth_mode,
            )

    def _parallel_paginate(
        self,
        session: _PooledXpanseSession,
        path: str,
        list_key: str,
        filters: list[dict[str, Any]],
        *,
        max_items: int = MAX_CATALOG_RANGES,
        preferred_page_size: int = 500,
        progress: Callable[[str], None] | None = None,
        label: str = "Xpanse",
    ) -> list[dict[str, Any]]:
        code, payload = 0, {}
        for try_size in (preferred_page_size, 100):
            try:
                c, p = session.post(path, {"request_data": {"search_from": 0, "search_to": try_size, "filters": filters}})
                if c == 200:
                    code, payload = c, p
                    break
            except XpanseApiError:
                continue
        if code != 200:
            return []

        reply = payload.get("reply") if isinstance(payload.get("reply"), dict) else {}
        first_batch = reply.get(list_key) if isinstance(reply, dict) else []
        if not isinstance(first_batch, list) or not first_batch:
            return []

        collected: list[dict[str, Any]] = [r for r in first_batch if isinstance(r, dict)]
        raw_total = int(reply.get("total_count") or len(collected))
        total_avail = min(raw_total, max_items)
        step_size = max(1, len(first_batch))

        if progress:
            progress(f"{label}: {len(collected):,} / {total_avail:,}")

        if len(collected) >= total_avail or raw_total <= len(first_batch):
            return collected

        offsets = list(range(step_size, total_avail, step_size))
        with ThreadPoolExecutor(max_workers=MAX_XPANSE_WORKERS) as pool:
            futs = {
                pool.submit(
                    session.post,
                    path,
                    {"request_data": {"search_from": off, "search_to": min(off + step_size, total_avail), "filters": filters}},
                ): off
                for off in offsets
            }
            done_pages = 0
            for fut in as_completed(futs):
                done_pages += 1
                try:
                    c_code, c_pay = fut.result()
                    if c_code == 200:
                        c_rep = c_pay.get("reply") if isinstance(c_pay.get("reply"), dict) else {}
                        rows = c_rep.get(list_key) if isinstance(c_rep, dict) else []
                        if isinstance(rows, list):
                            collected.extend(r for r in rows if isinstance(r, dict))
                            if progress and (done_pages % 8 == 0 or len(collected) >= total_avail):
                                progress(f"{label}: {len(collected):,} / {total_avail:,}")
                except Exception:
                    pass
        return collected

    def _get_tenant_ranges(
        self,
        session: _PooledXpanseSession,
        *,
        force: bool = False,
        progress: Callable[[str], None] | None = None,
    ) -> tuple[list[int], list[tuple[int, int, int, dict[str, Any]]]]:
        now = time.time()
        with self._lock:
            if not force and self._range_starts and (now - self._cached_ranges_ts) < RANGE_CACHE_TTL:
                return self._range_starts, self._range_indexed

        with self._fetch_ranges_lock:
            with self._lock:
                if not force and self._range_starts and (now - self._cached_ranges_ts) < RANGE_CACHE_TTL:
                    return self._range_starts, self._range_indexed

            if not force and self.range_cache_path.exists():
                try:
                    disk = json.loads(self.range_cache_path.read_text(encoding="utf-8"))
                    if (
                        isinstance(disk, dict)
                        and disk.get("host") == session.creds.host
                        and (now - float(disk.get("ts", 0))) < RANGE_CACHE_TTL
                        and isinstance(disk.get("ranges"), list)
                        and len(disk["ranges"]) > 0
                    ):
                        starts, indexed = build_sorted_range_index(disk["ranges"])
                        with self._lock:
                            self._cached_ranges = disk["ranges"]
                            self._range_starts = starts
                            self._range_indexed = indexed
                            self._cached_ranges_ts = float(disk["ts"])
                        return starts, indexed
                except Exception:
                    pass

            if progress:
                progress("Xpanse: indexing full IPv4 range catalog (one-time 24h cache)...")
            raw_fetched = self._parallel_paginate(
                session, RANGES_PATH, "external_ip_address_ranges", [],
                max_items=MAX_CATALOG_RANGES, preferred_page_size=500,
                progress=progress, label="Xpanse IPv4 ranges",
            )
            compact_list = [_compact_range_row(r) for r in raw_fetched]
            starts, indexed = build_sorted_range_index(compact_list)

            with self._lock:
                self._cached_ranges = compact_list
                self._range_starts = starts
                self._range_indexed = indexed
                self._cached_ranges_ts = now

            if compact_list:
                try:
                    self.range_cache_path.write_text(
                        json.dumps({"host": session.creds.host, "ts": now, "ranges": compact_list}, separators=(",", ":")),
                        encoding="utf-8",
                    )
                except OSError:
                    pass
            return starts, indexed

    def pull_ranges_as_inventory(
        self,
        *,
        dao_filter: str = "",
        max_ranges: int = 5000,
        progress: Callable[[str], None] | None = None,
    ) -> list[InventoryRecord]:
        creds = self._require_creds()
        session = _PooledXpanseSession(creds)
        self._get_tenant_ranges(session, force=False, progress=progress)
        with self._lock:
            raw_ranges = list(self._cached_ranges)

        q_dao = dao_filter.strip().lower()
        records: list[InventoryRecord] = []
        for row in raw_ranges:
            if len(records) >= max_ranges:
                break
            first_ip = str(row.get("first_ip") or "").strip()
            last_ip = str(row.get("last_ip") or "").strip()
            if not first_ip or not last_ip or ":" in first_ip:
                continue
            named_dao = _clean_dao_str(row.get("dodin_area_of_operations"))
            xp_st = "named" if named_dao else "unknown_dao"
            dao_lbl = named_dao or "Unknown (In Xpanse)"
            if q_dao and q_dao not in dao_lbl.lower():
                continue
            try:
                s_ip, e_ip, derived_cnt, probe_pfx = _summarize_ipv4_range(first_ip, last_ip)
            except Exception:
                continue
            asn_str = ",".join(_all_strs(row.get("asn_handles")))
            records.append(InventoryRecord(
                network=s_ip,
                range_end=e_ip,
                probe_prefix=probe_pfx,
                hostname=f"{s_ip}-{e_ip}",
                device_type="router",
                environment_provider="onprem",
                cloud_region="",
                asn_override=None,
                source_asns=_parse_asn_handles(asn_str),
                organization_label=dao_lbl[:200],
                interface="xpanse-api-range",
                fixture_mode="",
                source_format="xpanse-ipv4-ranges",
                ip_count=int(row.get("ips_count") or derived_cnt),
                active_responsive_ip_count=int(row.get("active_responsive_ips_count") or 0),
                business_unit=_format_parent_range_summary(row, True),
                battle_station=_first_str(row.get("battle_station_numbers"))[:200],
                xpanse_status=xp_st,
            ))
        if not records:
            raise XpanseApiError("xpanse_no_matching_ranges")
        return records

    def _query_services_for_target(
        self,
        session: _PooledXpanseSession,
        kind: str,
        token: str,
        parent_range_id: str = "",
    ) -> tuple[list[dict[str, Any]], bool]:
        """
        Query `SERVICES_PATH` thoroughly: checks pre-warmed memory cache first,
        then tries ALL candidate filter styles (`eq`, `contains`, `in_ip_range`,
        `range_ids`) until actual rows are found (or all return empty HTTP 200).
        """
        if kind == "eq_ip":
            with self._lock:
                cached_hit = self._svc_by_ip_cache.get(token)
            if cached_hit:
                return list(cached_hit), True
            candidates = [
                [{"field": "ip_address", "operator": "eq", "value": token}],
                [{"field": "ip_address", "operator": "contains", "value": token}],
            ]
        else:
            cidr_s, prefix_s = token.split("|", 1)
            candidates = [
                [{"field": "ip_address", "operator": "contains", "value": prefix_s}],
                [{"field": "in_ip_range", "operator": "eq", "value": cidr_s}],
            ]
            if parent_range_id:
                candidates.append([{"field": "range_ids", "operator": "in", "value": [parent_range_id]}])

        saw_200 = False
        for flt in candidates:
            try:
                code, pay = session.post(
                    SERVICES_PATH,
                    {"request_data": {"search_from": 0, "search_to": 100, "filters": flt}},
                )
                if code == 200:
                    saw_200 = True
                    rep = pay.get("reply") if isinstance(pay.get("reply"), dict) else {}
                    rows = rep.get("external_services") if isinstance(rep, dict) else []
                    if isinstance(rows, list) and rows:
                        valid = [r for r in rows if isinstance(r, dict)]
                        with self._lock:
                            for vr in valid:
                                for ip_k in _all_strs(vr.get("ip_address")):
                                    self._svc_by_ip_cache.setdefault(ip_k, []).append(vr)
                        return valid, True
            except Exception:
                continue
        return [], saw_200

    def _get_loaded_catalog(self, session, progress=None, *, allow_incomplete_on_busy=False):
        """Share one catalog fetch per connection; allow enrichment to proceed when busy."""
        with self._lock:
            if self._creds != session.creds:
                raise XpanseApiError("xpanse_connection_changed")
            epoch = self._catalog_epoch
        deadline = time.monotonic() + (2 if allow_incomplete_on_busy else 150)
        while not self._fetch_ranges_lock.acquire(timeout=0.75):
            with self._lock:
                if self._catalog_epoch != epoch:
                    raise XpanseApiError("xpanse_connection_changed")
                activity = self._catalog_activity
                cached = self._loaded_catalog
                partial = self._partial_loaded_catalog
            # A catalog refresh must not veto independent API checks for this list.
            # If a verified catalog exists, use it without waiting for the writer.
            if allow_incomplete_on_busy and cached is not None and time.monotonic() - cached[0] < 900:
                if progress:
                    progress("Xpanse: using verified API catalog")
                return cached[2], True, cached[1], "cached", cached[3]
            if progress and activity is not None and activity[0] == epoch:
                progress(activity[1])
            if time.monotonic() >= deadline:
                if not allow_incomplete_on_busy:
                    raise XpanseApiError("xpanse_catalog_wait_timeout")
                if progress:
                    progress("Xpanse: range catalog refreshing in parallel with asset/service checks")
                # Use a recent partial catalog only as positive evidence. Do not
                # launch a second catalog scan or mark any no-match as confirmed.
                if partial is not None and partial[0] == epoch and time.monotonic() - partial[1] < 30:
                    return partial[3], False, partial[2], "deferred", partial[4]
                return [], False, None, "deferred", {
                    "advertised_rows": None, "rows_received": 0, "ipv4_indexed": 0,
                    "ipv6_excluded": 0, "invalid_rows": 0, "ipv4_complete": False,
                    "pages_checked": 0, "pages_planned": 0,
                    "page_issues": {"catalog refresh still running; not used for this check": 1},
                }
        try:
            with self._lock:
                if self._catalog_epoch != epoch or self._creds != session.creds:
                    raise XpanseApiError("xpanse_connection_changed")
                cached = self._loaded_catalog
                partial = self._partial_loaded_catalog
            if cached is not None and time.monotonic() - cached[0] < 900:
                if progress:
                    progress("Xpanse: using verified API catalog")
                return cached[2], True, cached[1], "cached", cached[3]
            # If warm returned incomplete, do not immediately repeat the whole
            # API scan. Positive evidence is safe; incompleteness cannot prove a miss.
            if partial is not None and partial[0] == epoch and time.monotonic() - partial[1] < 30:
                if progress:
                    progress("Xpanse: reusing partial API catalog")
                return partial[3], False, partial[2], "incomplete", partial[4]

            def report(message):
                with self._lock:
                    if self._catalog_epoch != epoch:
                        return
                    self._catalog_activity = (epoch, message)
                if progress:
                    progress(message)

            report("Xpanse: requesting the owned IPv4 range catalog from the API")
            diagnostics = {}
            raw, pages_complete = recover_range_catalog(session, RANGES_PATH,
                limit=MAX_CATALOG_RANGES, progress=report, diagnostics=diagnostics)

            # Verify transport and address-family scope independently. Skipping
            # well-formed IPv6 cannot make an IPv4 search incomplete.
            ipv4, ipv6_excluded, invalid_rows = catalog_ipv4_rows(raw)
            _, indexed = build_sorted_range_index([_compact_range_row(row) for row in ipv4])
            invalid_rows += len(ipv4) - len(indexed)
            complete = pages_complete and invalid_rows == 0
            diagnostics.update(rows_received=len(raw), ipv4_indexed=len(indexed),
                               ipv6_excluded=ipv6_excluded, invalid_rows=invalid_rows,
                               ipv4_complete=complete)
            timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            with self._lock:
                if self._catalog_epoch != epoch or self._creds != session.creds:
                    raise XpanseApiError("xpanse_connection_changed")
                if complete:
                    self._loaded_catalog = (time.monotonic(), timestamp, indexed, diagnostics)
                    self._partial_loaded_catalog = None
                else:
                    self._partial_loaded_catalog = (epoch, time.monotonic(), timestamp, indexed, diagnostics)
            return indexed, complete, timestamp, ("complete" if complete else "incomplete"), diagnostics
        finally:
            with self._lock:
                if self._catalog_activity and self._catalog_activity[0] == epoch:
                    self._catalog_activity = None
            self._fetch_ranges_lock.release()

    def enrich_inventory(
        self,
        records: list[InventoryRecord],
        *,
        progress: Callable[[str], None] | None = None,
    ) -> tuple[list[InventoryRecord], dict[str, Any]]:
        creds = self._require_creds()
        if progress:
            progress("Xpanse: checking loaded entries directly")
        with self._lock:
            if self._creds != creds:
                raise XpanseApiError("xpanse_connection_changed")
            catalog_epoch = self._catalog_epoch
        hints, hint_issue = settings(self.data_dir / "xpanse_lookup_hints.json")
        session = JobSession(_PooledXpanseSession(creds, timeout=7))
        started = time.monotonic()
        # Cloud prefix data is ancillary: do not let a slow AWS/GCP CDN
        # block DAO attribution. Region fields returned by Xpanse still apply.
        SUPERVISORS.submit(self.cloud_prefixes.ensure_ready, allow_network=True)
        # BiGPerm 8.5.6 automatic Xpanse verification
        # The measured first page can exceed the 7-second host timeout;
        # do not lengthen the timeout for asset/service or other range reads.
        first_page_session = JobSession(_PooledXpanseSession(creds, timeout=DEFAULT_PAGE_SOCKET_TIMEOUT),
                                        rate_limited=session.rate_limited)
        range_future = SUPERVISORS.submit(lookup_ranges, session, RANGES_PATH, records,
            extract=_all_strs, hints=hints, hint_issue=hint_issue,
            default_page_session=first_page_session)
        indexed = []
        range_ok = False
        catalog_time = None
        catalog_state = "targeted"
        catalog_coverage = None

        def prepare_inventory(indexed):
            # Use only range evidence returned by the Xpanse API.
            api_ranges = RangeEvidence(indexed)

            enriched_records: list[InventoryRecord] = []
            all_intervals: list[tuple[int, int, int]] = []
            range_matched_indices: set[int] = set()
            range_named_dao_by_idx: dict[int, str] = {}
            query_targets: dict[str, tuple[str, str, str]] = {}
            single_ips_for_assets: list[str] = []

            for idx, rec in enumerate(records):
                try:
                    if rec.range_end:
                        r_start = int(ipaddress.IPv4Address(rec.network))
                        r_end = int(ipaddress.IPv4Address(rec.range_end))
                    elif "/" in rec.network:
                        net_obj = ipaddress.IPv4Network(rec.network, strict=False)
                        r_start = int(net_obj.network_address)
                        r_end = int(net_obj.broadcast_address)
                    else:
                        ip_obj = ipaddress.IPv4Address(rec.network)
                        r_start = r_end = int(ip_obj)
                except ValueError:
                    enriched_records.append(rec)
                    continue

                all_intervals.append((r_start, r_end, idx))
                if r_start == r_end:
                    single_ips_for_assets.append(str(ipaddress.IPv4Address(r_start)))

                overlapping, _ = api_ranges.overlaps(r_start, r_end)
                matched_tr, is_exact_span, parent_active_cnt = find_best_matching_xpanse_range(
                    r_start, r_end, [item[0] for item in overlapping], overlapping
                )

                parent_rid = ""
                if matched_tr is not None:
                    range_matched_indices.add(idx)
                    parent_rid = str(matched_tr.get("range_id") or "").strip()
                    x_dao = _clean_dao_str(matched_tr.get("dodin_area_of_operations"))
                    if x_dao:
                        range_named_dao_by_idx[idx] = x_dao
                    x_asns = _parse_asn_handles(",".join(_all_strs(matched_tr.get("asn_handles"))))
                    x_bs = _first_str(matched_tr.get("battle_station_numbers"))
                    parent_summary = _format_parent_range_summary(matched_tr, is_exact_span)

                    new_asns = rec.source_asns if rec.source_asns else x_asns
                    act_cnt = rec.active_responsive_ip_count if rec.active_responsive_ip_count is not None else (parent_active_cnt if is_exact_span else 0)

                    enriched_records.append(InventoryRecord(
                        network=rec.network,
                        range_end=rec.range_end,
                        probe_prefix=rec.probe_prefix,
                        hostname=rec.hostname,
                        device_type=rec.device_type,
                        environment_provider=rec.environment_provider,
                        cloud_region=rec.cloud_region,
                        asn_override=rec.asn_override,
                        source_asns=new_asns,
                        organization_label=x_dao or "Unknown (In Xpanse)",
                        interface=rec.interface,
                        fixture_mode=rec.fixture_mode,
                        source_format=rec.source_format,
                        ip_count=rec.ip_count,
                        active_responsive_ip_count=act_cnt,
                        business_unit=rec.business_unit or parent_summary,
                        battle_station=rec.battle_station or x_bs[:200],
                        xpanse_status="named" if x_dao else "unknown_dao",
                    ))

                    if parent_active_cnt > 0 or r_start == r_end:
                        for q_kind, q_tok in _derive_server_query_prefixes(r_start, r_end):
                            query_targets.setdefault(f"{q_kind}:{q_tok}", (q_kind, q_tok, parent_rid))
                else:
                    enriched_records.append(rec)
                    for q_kind, q_tok in _derive_server_query_prefixes(r_start, r_end):
                        query_targets.setdefault(f"{q_kind}:{q_tok}", (q_kind, q_tok, ""))
            return (enriched_records, all_intervals, query_targets, single_ips_for_assets, range_matched_indices, range_named_dao_by_idx)

        (enriched_records, all_intervals, query_targets, single_ips_for_assets, range_matched_indices, range_named_dao_by_idx) = prepare_inventory(indexed)

        input_ranges = RangeEvidence(sorted((a, b, b-a+1, i) for a, b, i in all_intervals))

        def _match_ip_to_record_idx(ip_str: str) -> int | None:
            try:
                ip_int = int(ipaddress.IPv4Address(ip_str.strip()))
            except ValueError:
                return None
            matches, _ = input_ranges.overlaps(ip_int, ip_int)
            return min(matches, key=lambda hit: (hit[2], hit[3]))[3] if matches else None

        standalone = set(single_ips_for_assets)
        # Query the eight actual addresses of a /29 as one batch, not a /24
        # string prefix. For wide ranges retain bounded positive service discovery.
        addresses = small_addresses(records)
        address_scope = set(addresses)
        batches = [addresses[i:i+25] for i in range(0, len(addresses), 25)]
        small_subnet_tokens, large_subnet_tokens = set(), set()
        for a, b, _ in all_intervals:
            exact = b-a < 16 and all(str(ipaddress.IPv4Address(x)) in address_scope for x in range(a,b+1))
            group = small_subnet_tokens if exact else large_subnet_tokens
            group.update(token for kind, token in _derive_server_query_prefixes(a, b) if kind == "subnet")
        small_subnet_tokens.difference_update(large_subnet_tokens)
        target_list = [("ip_batch", tuple(b), "") for b in batches]
        # BiGPerm 8.7.0 exact-host Xpanse verification
        # The batch service path is for positive discovery, not empty-result coverage.
        # BiGPerm 8.7.1 exact IPv4 asset cursor
        if 0 < len(records) == len(standalone) <= 3:
            # A small inventory of exact hosts can verify independently.
            # Keep large inventories on the existing bounded batch path.
            exact_hosts = sorted(standalone, key=ipaddress.IPv4Address)
            target_list = [("eq_ip", ip, "") for ip in exact_hosts]
            batches = [[ip] for ip in exact_hosts]
        target_list += [target for target in query_targets.values() if target[0] == "subnet"
                        and target[1] not in small_subnet_tokens][:96]

        def query_service(active, kind, token, parent):
            if kind == "ip_batch":
                return exact_service_batch(active, SERVICES_PATH, token, extract=_all_strs)
            if kind != "eq_ip":
                # The prefix query can overfetch; narrow rows to uploaded IPs
                # before contributing to DAO evidence or the topology.
                rows, _ = self._query_services_for_target(active, kind, token, parent)
                selected = []
                for row in rows:
                    ips = [ip for ip in _all_strs(row.get("ip_address")) if _match_ip_to_record_idx(ip) is not None]
                    if ips:
                        selected.append(dict(row, ip_address=ips))
                return selected, False, ""
            info = {}
            rows, complete = checked_pages(active, SERVICES_PATH, "external_services",
                [{"field": "ip_address", "operator": "eq", "value": token}],
                limit=200, page_size=100, diagnostics=info)
            problems = list(info.get("page_issues", ()))
            if not rows and not complete and not {"HTTP 429", "HTTP 401", "HTTP 403"}.intersection(problems):
                # A compatibility filter can prove a positive but not absence.
                rows, _ = checked_pages(active, SERVICES_PATH, "external_services",
                    [{"field": "ip_address", "operator": "contains", "value": token}],
                    limit=100, page_size=100)
            exact = [row for row in rows if token in _all_strs(row.get("ip_address"))]
            verified = complete and len(exact) == len(rows)
            if not verified and not problems:
                problems.append("exact IP response not verified")
            note = "External services: " + ", ".join(problems) + "." if not verified else ""
            return exact, verified, note

        services, assets, service_ok, asset_ok, service_details, asset_details, target_limits = run_target_lookups(
            session, target_list, batches, asset_path=ASSETS_PATH, query_service=query_service,
            extract=_all_strs, progress=progress, recovery_ips=standalone)

        range_stats = None
        if range_future is not None:
            if progress and not range_future.done():
                progress("Xpanse: finishing targeted owned-range checks")
            try:
                result = range_future.result(timeout=max(0, started + LOOKUP_SECONDS + 2 - time.monotonic()))
            except TimeoutError:
                range_future.cancel()
                result = LookupResult([], {"requests_by_stage": {}, "issues": {"range time budget reached": 1},
                    "scope": "positive evidence only", "matching_range_rows": 0})
            # Scope the cache to the current credential epoch, and give newly
            # observed evidence a bounded lifetime. Reuse alone never renews it.
            range_stats = result.stats
            rows = result.rows
            default_complete = False  # BiGPerm 8.5.6 verified Xpanse miss status
            # External Services / responsive IP records can carry a live link
            # to their parent. Try the documented ID endpoint instead of using
            # any host label to imply full interval ownership.
            if range_stats.get("targets_without_named_coverage") and not session.rate_limited.is_set():
                ids = []
                seen = set(hints.get("range_ids", ()))
                for row in (*assets, *services):
                    for field in ("range_ids", "range_id"):
                        values = row.get(field)
                        for value in (values if isinstance(values, list) else [values]):
                            if type(value) is int or isinstance(value, str):
                                token = str(value).strip()
                                if token and len(token) <= 160 and token.isprintable() and token not in seen:
                                    ids.append(token)
                                    seen.add(token)
                if ids:
                    probe = SUPERVISORS.submit(recover_linked_ranges, session, ids[:10],
                                               [(a, b) for a, b, _ in all_intervals])
                    range_stats["requests_by_stage"]["asset/service-linked range IDs"] = 1
                    try:
                        hits, issue = probe.result(timeout=8)
                    except TimeoutError:
                        probe.cancel()
                        hits, issue = [], "linked range details timed out"
                    except Exception:
                        hits, issue = [], "linked range details failed"
                    if issue:
                        range_stats["issues"][issue] = range_stats["issues"].get(issue, 0) + 1
                    if hits:
                        rows = merge_rows([*rows, *hits])
                        range_stats["matching_range_rows"] = len(rows)
            # The slower fallback has its own budget and never prolongs the
            # responsive-IP or service request timeouts. Collect it before the
            # normal range index is rebuilt so current, not just future, rows benefit.
            stopped = {"HTTP 401", "HTTP 402", "HTTP 403", "HTTP 429"}
            if not session.rate_limited.is_set() and not stopped.intersection(range_stats["issues"]):  # BiGPerm 8.5.6 cursor-scoped Xpanse verification
                def check_catalog_connection():
                    with self._lock:
                        if self._catalog_epoch != catalog_epoch or self._creds != creds:
                            raise XpanseApiError("xpanse_connection_changed")

                slow_catalog_session = JobSession(_PooledXpanseSession(creds, timeout=DEFAULT_RECOVERY_SOCKET_TIMEOUT))
                slow_catalog_session.rate_limited = session.rate_limited
                fallback_rows, calls, issues, missing, default_coverage = recover_default_catalog(
                    slow_catalog_session, RANGES_PATH, records, rows, extract=_all_strs,
                    progress=progress, check_connection=check_catalog_connection)
                range_stats["targets_without_named_coverage"] = missing
                range_stats["default_order_coverage"] = default_coverage
                default_complete = default_coverage["ipv4_complete"]
                if default_complete:
                    range_stats["scope"] = "verified live IPv4 range coverage for this API key"
                if calls:
                    range_stats["requests_by_stage"][DEFAULT_RECOVERY_STAGE] = calls
                for issue, count in issues.items():
                    range_stats["issues"][issue] = range_stats["issues"].get(issue, 0) + count
                if fallback_rows:
                    rows = merge_rows([*rows, *fallback_rows])
                    range_stats["matching_range_rows"] = len(rows)
            with self._lock:
                if self._catalog_epoch != catalog_epoch or self._creds != creds:
                    raise XpanseApiError("xpanse_connection_changed")
            _, indexed = build_sorted_range_index([_compact_range_row(row) for row in rows])
            range_ok = default_complete
            if default_complete:
                catalog_state = "complete"
                catalog_time = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            else:
                catalog_time = None  # a targeted lookup is not a bulk snapshot
            (enriched_records, all_intervals, query_targets, single_ips_for_assets,
             range_matched_indices, range_named_dao_by_idx) = prepare_inventory(indexed)

        # Follow up only when full range coverage makes an exact-IP miss
        # provable. Keep same-run evidence and never kick off another range walk.
        if range_ok and not session.rate_limited.is_set():
            retry_ranges = RangeEvidence(indexed)
            pending_services, pending_assets = [], []
            access_errors = ('HTTP 401', 'HTTP 402', 'HTTP 403', 'HTTP 429')
            positive_asset_ips = {ip for row in assets for ip in row.get('_bigperm_exact_ips', ())}
            for ip in sorted(standalone, key=ipaddress.IPv4Address):
                n = int(ipaddress.IPv4Address(ip))
                if n in service_ok and n in asset_ok:
                    continue
                if retry_ranges.overlaps(n, n)[0]:
                    continue
                if (n not in service_ok and len(pending_services) < 128
                        and not any(e in service_details.get(ip, '') for e in access_errors)):
                    pending_services.append(('eq_ip', ip, ''))
                if (n not in asset_ok and ip not in positive_asset_ips
                        and not any(e in asset_details.get(ip, '') for e in access_errors)):
                    pending_assets.append(ip)

            def check_exact_connection():
                with self._lock:
                    if self._catalog_epoch != catalog_epoch or self._creds != creds:
                        raise XpanseApiError("xpanse_connection_changed")

            if pending_services:
                check_exact_connection()
                retry_session = JobSession(_PooledXpanseSession(creds, timeout=16))
                retry_session.rate_limited = session.rate_limited

                def report_exact(text):
                    if progress:
                        progress(text.replace('Xpanse:', 'Xpanse exact-IP verification:', 1))

                s, _, s_ok, _, s_notes, _, _ = run_target_lookups(
                    retry_session, pending_services, [], asset_path=ASSETS_PATH,
                    query_service=query_service, extract=_all_strs, progress=report_exact,
                    recovery_ips=standalone)
                check_exact_connection()
                services.extend(s)
                service_ok.update(s_ok)
                for n in s_ok:
                    service_details.pop(str(ipaddress.IPv4Address(n)), None)
                service_details.update(s_notes)
                target_limits = {}

            if pending_assets:
                from loaded_ips import _bp871_recover_exact_assets

                check_exact_connection()
                asset_session = JobSession(_PooledXpanseSession(creds, timeout=_ASSET_RETRY_SOCKET_SECONDS))
                asset_session.rate_limited = session.rate_limited
                # Stable sort: complete the missing half of a potential verified
                # miss first; do not repeat a service lookup that already worked.
                pending_assets.sort(key=lambda ip: int(ipaddress.IPv4Address(ip)) not in service_ok)
                a, a_ok, a_notes = _retry_exact_xpanse_assets(
                    asset_session, ASSETS_PATH, pending_assets, asset_window=_bp871_recover_exact_assets,
                    extract=_all_strs, check_connection=check_exact_connection, progress=progress)
                check_exact_connection()
                assets.extend(a)
                asset_ok.update(a_ok)
                # Replace stale first-pass timeout notes for attempted hosts with
                # the final exact-IP outcome. Leave all other evidence intact.
                asset_details.update(a_notes)
                target_limits = {}

        audit = attribution_rows(records, indexed, services, assets, range_ok=range_ok,
                                 service_ok=service_ok, asset_ok=asset_ok, extract=_all_strs,
                                 asset_details=asset_details, service_details=service_details)

        # Step 3: Aggregate ONLY Genuinely Discovered Xpanse Hosts (ZERO Fake Fallbacks!)
        hosts_by_ip: dict[str, dict[str, Any]] = {}
        host_matched_indices: set[int] = set()

        for svc in services:
            for ip_s in _all_strs(svc.get("ip_address")):
                rec_idx = _match_ip_to_record_idx(ip_s)
                if rec_idx is None:
                    continue
                host_matched_indices.add(rec_idx)
                prov, reg, env_lbl = classify_environment(
                    None, svc.get("externally_detected_providers"), None, None, None, svc.get("geolocations"),
                    ip_str=ip_s, cloud_lookup=self.cloud_prefixes,
                )
                entry = hosts_by_ip.setdefault(ip_s, {
                    "ip": ip_s,
                    "record_idx": rec_idx,
                    "hostname": "",
                    "provider": prov,
                    "region": reg,
                    "env_label": env_lbl,
                    "detected_providers": [],
                    "asset_types": [],
                    "os": "", "cloud_account": "", "vpc": "", "xdr_agent": "",
                    "discovery_types": [], "services_detail": [], "ports": [],
                    "service_types": [], "classifications": [], "tls": [], "cves": [], "tags": [],
                    "dao": _clean_dao_str(svc.get("dodin_area_of_operations")),
                    "battle_station": _first_str(svc.get("battle_station_numbers")),
                    "business_units": _first_str(svc.get("business_units")),
                })
                if prov != "onprem" and entry["provider"] == "onprem":
                    entry["provider"], entry["region"], entry["env_label"] = prov, reg, env_lbl
                if not entry["dao"] and svc.get("dodin_area_of_operations"):
                    entry["dao"] = _clean_dao_str(svc.get("dodin_area_of_operations"))
                for dp in _all_strs(svc.get("externally_detected_providers")):
                    if dp not in entry["detected_providers"]:
                        entry["detected_providers"].append(dp)
                dt = str(svc.get("discovery_type") or "").strip()
                if dt and dt not in entry["discovery_types"]:
                    entry["discovery_types"].append(dt)

                port_num = svc.get("port")
                proto = str(svc.get("protocol") or "TCP").upper()
                st_name = str(svc.get("service_type") or svc.get("service_name") or "Service").strip()
                act_state = str(svc.get("is_active") or "").strip()
                if isinstance(port_num, int):
                    if port_num not in entry["ports"]:
                        entry["ports"].append(port_num)
                    svc_line = f"{port_num}/{proto} {st_name}" + (f" ({act_state})" if act_state else "")
                else:
                    svc_line = st_name
                if svc_line not in entry["services_detail"]:
                    entry["services_detail"].append(svc_line)
                if st_name and st_name not in entry["service_types"]:
                    entry["service_types"].append(st_name)
                for cl in _all_strs(svc.get("active_classifications")):
                    if cl not in entry["classifications"]:
                        entry["classifications"].append(cl)
                for tv in svc.get("tls_versions") or []:
                    if isinstance(tv, dict) and tv.get("tlsVersion"):
                        t_s = str(tv["tlsVersion"])
                        if t_s not in entry["tls"]:
                            entry["tls"].append(t_s)
                for cv in _all_strs(svc.get("externally_inferred_cves")) + _all_strs(svc.get("confirmed_vulnerable_cve_ids")):
                    if cv not in entry["cves"]:
                        entry["cves"].append(cv)
                for tg in _all_strs(svc.get("tags")):
                    if tg not in entry["tags"]:
                        entry["tags"].append(tg)
                dom = _first_str(svc.get("domain"))
                if dom and not entry["hostname"]:
                    entry["hostname"] = dom

        for ast in assets:
            cand_ips = ast["_bigperm_exact_ips"]
            for ip_s in cand_ips:
                rec_idx = _match_ip_to_record_idx(ip_s)
                if rec_idx is None:
                    continue
                host_matched_indices.add(rec_idx)
                prov, reg, env_lbl = classify_environment(
                    ast.get("cloud_provider"),
                    ast.get("externally_detected_providers"),
                    ast.get("asset_type"),
                    ast.get("region"),
                    ast.get("geo_region"),
                    None,
                    ip_str=ip_s, cloud_lookup=self.cloud_prefixes,
                )
                entry = hosts_by_ip.setdefault(ip_s, {
                    "ip": ip_s,
                    "record_idx": rec_idx,
                    "hostname": "",
                    "provider": prov,
                    "region": reg,
                    "env_label": env_lbl,
                    "detected_providers": [],
                    "asset_types": [],
                    "os": "", "cloud_account": "", "vpc": "", "xdr_agent": "",
                    "discovery_types": [], "services_detail": [], "ports": [],
                    "service_types": [], "classifications": [], "tls": [], "cves": [], "tags": [],
                    "dao": _clean_dao_str(ast.get("dodin_area_of_operations")),
                    "battle_station": _first_str(ast.get("battle_station_numbers")),
                    "business_units": _first_str(ast.get("business_units")),
                })
                if prov != "onprem":
                    entry["provider"], entry["region"], entry["env_label"] = prov, reg, env_lbl
                if not entry["dao"] and ast.get("dodin_area_of_operations"):
                    entry["dao"] = _clean_dao_str(ast.get("dodin_area_of_operations"))
                a_name = str(ast.get("name") or ast.get("domain") or "").strip()
                if a_name and a_name != ip_s:
                    entry["hostname"] = a_name[:120]

        dao_from_hosts: dict[int, str] = {}
        bs_from_hosts: dict[int, str] = {}
        for h_info in hosts_by_ip.values():
            r_i = int(h_info.get("record_idx", -1))
            h_dao = str(h_info.get("dao") or "").strip()
            if r_i >= 0 and h_dao and r_i not in dao_from_hosts:
                dao_from_hosts[r_i] = h_dao
            raw_bs = str(h_info.get("battle_station") or "").strip()
            if r_i >= 0 and raw_bs and r_i not in bs_from_hosts:
                bs_from_hosts[r_i] = raw_bs

        # Step 4: Finalize Explicit 3-State Attribution Per Record!
        final_records: list[InventoryRecord] = []
        for idx, rec in enumerate(enriched_records):
            row = audit[idx]
            xp_st = {"named": "named", "unknown_dao": "unknown_dao", "no_match": "not_found"}.get(row["status"], "incomplete")
            if xp_st == "named":
                resolved_dao = " / ".join(row["daos"])[:200]
            elif xp_st == "unknown_dao":
                resolved_dao = "Unknown (In Xpanse)"
            elif xp_st == "not_found":
                resolved_dao = "Not in Xpanse (checked scope)"
            else:
                resolved_dao = "Partial Xpanse coverage" if row["status"] == "partial" else "Xpanse lookup incomplete"

            if row["status"] == "owned_range_miss" and xp_st == "incomplete":
                xp_st = "owned_range_miss"
                resolved_dao = "Not found in Xpanse"

            final_records.append(InventoryRecord(
                network=rec.network,
                range_end=rec.range_end,
                probe_prefix=rec.probe_prefix,
                hostname=rec.hostname,
                device_type=rec.device_type,
                environment_provider=rec.environment_provider,
                cloud_region=rec.cloud_region,
                asn_override=rec.asn_override,
                source_asns=rec.source_asns,
                organization_label=resolved_dao,
                interface=rec.interface,
                fixture_mode=rec.fixture_mode,
                source_format=rec.source_format,
                ip_count=rec.ip_count,
                active_responsive_ip_count=rec.active_responsive_ip_count,
                business_unit=rec.business_unit,
                battle_station=rec.battle_station or bs_from_hosts.get(idx, ""),
                xpanse_status=xp_st,
            ))

        discovered_hosts: list[dict[str, Any]] = []
        for ip_s, h in list(hosts_by_ip.items())[:2500]:
            ports_sorted = sorted(h["ports"])[:12]
            dtype = classify_device_role(h["service_types"], ports_sorted, h["classifications"])
            svc_brief = ", ".join(h["services_detail"][:3]) if h["services_detail"] else "Xpanse Asset"

            details_dict: dict[str, str] = {}
            if h["detected_providers"]:
                details_dict["Detected Providers"] = ", ".join(h["detected_providers"][:5])
            if h["asset_types"]:
                details_dict["Xpanse Asset Type"] = ", ".join(h["asset_types"][:4])
            if h["services_detail"]:
                details_dict["Observed Services"] = " · ".join(h["services_detail"][:8])
            if h["classifications"]:
                details_dict["Classifications"] = ", ".join(h["classifications"][:6])
            if h["os"]:
                details_dict["Operating System"] = h["os"]
            if h["cloud_account"]:
                details_dict["Cloud Account / Project"] = h["cloud_account"]
            if h["vpc"]:
                details_dict["VPC / Network"] = h["vpc"]
            if h["xdr_agent"]:
                details_dict["Cortex XDR Agent"] = h["xdr_agent"]
            if h["discovery_types"]:
                details_dict["Discovery Type"] = ", ".join(h["discovery_types"])
            if h["tls"]:
                details_dict["TLS Versions"] = ", ".join(h["tls"][:4])
            if h["cves"]:
                details_dict["Inferred CVEs"] = ", ".join(h["cves"][:8])
            if h["battle_station"]:
                details_dict["Battle Station"] = h["battle_station"]
            if h["business_units"]:
                details_dict["Business Unit"] = h["business_units"]
            if h["tags"]:
                details_dict["Xpanse Tags"] = ", ".join(h["tags"][:6])

            discovered_hosts.append({
                "ip": ip_s,
                "record_idx": h["record_idx"],
                "hostname": (h["hostname"] or ip_s)[:120],
                "device_type": dtype,
                "provider": h["provider"],
                "region": h["region"],
                "geo_code": h["region"],
                "env_label": h["env_label"],
                "interface": svc_brief[:120],
                "details": details_dict,
            })

        enrichment_bundle = {
            "retrieved_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "host": creds.host,
            "matched_ranges": len(indexed),
            "loaded_ip_audit": audit,
            "catalog_state": catalog_state,
            "catalog_retrieved_at": catalog_time,
            "catalog_coverage": catalog_coverage,
            "targeted_range_evidence": range_stats,
            "target_lookup_limits": target_limits,
            "lookup_elapsed_seconds": round(time.monotonic()-started, 2),
            "discovered_hosts": discovered_hosts,
            "host_count": len(discovered_hosts),
        }
        with self._lock:
            if self._catalog_epoch != catalog_epoch or self._creds != creds:
                raise XpanseApiError("xpanse_connection_changed")
        return final_records, enrichment_bundle


# BiGPerm 8.5.6 dedicated Xpanse asset retry
# This source is appended to xpanse_client.py by the installer. It imports no
# application modules at load time and adds no routes or external destinations.
from concurrent.futures import FIRST_COMPLETED as _ASSET_FIRST_COMPLETED
from concurrent.futures import ThreadPoolExecutor as _AssetRetryPool
from concurrent.futures import wait as _asset_retry_wait
from ipaddress import IPv4Address as _AssetRetryIPv4
from threading import Event as _AssetRetryEvent
from threading import Lock as _AssetRetryLock
from time import monotonic as _asset_retry_clock

_ASSET_RETRY_WORKERS = 3
_ASSET_RETRY_SECONDS = 110
_ASSET_RETRY_SOCKET_SECONDS = 30
_ASSET_RETRY_IP_LIMIT = 128
# Shared across jobs: a blocked resolver/transport can't accumulate new pools.
_ASSET_RETRY_POOL = _AssetRetryPool(_ASSET_RETRY_WORKERS, thread_name_prefix='xp-exact-asset')
_ASSET_RETRY_TERMINAL = frozenset({401, 402, 403, 429})
_ASSET_RETRY_CODES = {f'HTTP {code}': code for code in _ASSET_RETRY_TERMINAL}
_ASSET_RETRY_TRANSIENT = frozenset({'request timed out', 'request failed',
                                   'HTTP 408', 'HTTP 500', 'HTTP 502', 'HTTP 503', 'HTTP 504'})
_ASSET_RETRY_TIMEOUT = frozenset({'request timed out', 'HTTP 408', 'HTTP 504'})
_ASSET_RETRY_PREFIX = 'Exact-IP Get All Assets retry: '


# BiGPerm 8.8.3: separate generated cursor annotations from machine outcomes.
# The old subset comparison saw {"request timed out", "array asset cursor
# page 1: request timed out (30.2s)"} as non-transient and skipped attempt two.
_BP883_ASSET_CURSOR_NOTE = re.compile(
    r'(?:array|scalar) asset cursor page [1-9][0-9]*: (.+) \([0-9]+\.[0-9]s\)\Z')


def _bp883_asset_can_retry(issues):
    if not issues:
        return False
    codes = set()
    for issue in issues:
        note = _BP883_ASSET_CURSOR_NOTE.fullmatch(issue)
        codes.add(note[1] if note else issue)
    return bool(codes) and codes <= _ASSET_RETRY_TRANSIENT


def _retry_exact_xpanse_assets(session, path, ips, *, asset_window, extract,
                               check_connection, progress=None, pool=_ASSET_RETRY_POOL,
                               seconds=_ASSET_RETRY_SECONDS, backoff=0.4):
    """Retry only the selected exact IP filters; leave complete assets alone.

    asset_window is BiGPerm's existing checked parser. Only a complete,
    validated response from that parser can add an IP to the completion set.
    A responsive-name fallback is deliberately not used in this stage.
    """
    eligible = tuple(dict.fromkeys(ips))
    selected = eligible[:_ASSET_RETRY_IP_LIMIT]
    todo = iter(selected)
    rows, verified = [], set()
    notes = {ip: _ASSET_RETRY_PREFIX + 'not attempted (host limit reached).'
             for ip in eligible[len(selected):]}
    if not selected:
        return rows, verified, notes

    deadline = _asset_retry_clock() + seconds
    ended = _AssetRetryEvent()
    scope_changed = _AssetRetryEvent()
    terminal_lock = _AssetRetryLock()
    terminal = None

    def deny(code):
        nonlocal terminal
        with terminal_lock:
            if terminal is None:
                terminal = code

    def denied():
        with terminal_lock:
            return terminal if terminal is not None else (429 if session.rate_limited.is_set() else None)

    class GuardedPost:
        def __init__(self, started):
            self.started = started

        def post(self, request_path, body):
            # A late/queued worker may never start another request. Keep each
            # call on the existing asset path and preserve the JobSession 429 gate.
            if ended.is_set() or _asset_retry_clock() >= deadline:
                raise TimeoutError('asset retry deadline')
            if scope_changed.is_set():
                raise RuntimeError('Xpanse connection changed')
            code = denied()
            if code is not None:
                return code, {}
            if request_path != path:
                raise ValueError('Unexpected Xpanse retry endpoint')
            try:
                check_connection()
            except Exception:
                scope_changed.set()
                raise
            if ended.is_set() or _asset_retry_clock() >= deadline:
                raise TimeoutError('asset retry deadline')
            code = denied()
            if code is not None:
                return code, {}
            if scope_changed.is_set():
                raise RuntimeError('Xpanse connection changed')
            self.started.set()
            reply = session.post(request_path, body)
            if type(reply[0]) is int and reply[0] in _ASSET_RETRY_TERMINAL:
                deny(reply[0])
            if ended.is_set() or _asset_retry_clock() >= deadline:
                raise TimeoutError('asset retry deadline')
            return reply

    def work(ip, started):
        guarded = GuardedPost(started)
        saw_timeout = False
        for attempt in range(2):
            try:
                hits, complete, issues = asset_window(guarded, path, [ip], extract=extract)
            except TimeoutError:
                hits, complete, issues = [], False, ['request timed out']
            except Exception:
                hits, complete, issues = [], False, ['request failed']
            issues = set(issues)
            finished_at = _asset_retry_clock()
            if ended.is_set() or finished_at >= deadline:
                return [], False, 'timed out (retry time limit reached).'
            if scope_changed.is_set():
                return [], False, 'not verified (Xpanse connection changed).'
            if complete and not issues and started.is_set():
                outcome = 'match returned.' if hits else 'completed with no match.'
                return hits, True, outcome
            if hits:
                # A partial result can prove presence, never absence.
                return hits, False, 'match returned (response incomplete).'
            stops = issues.intersection(_ASSET_RETRY_CODES)
            if stops:
                code = _ASSET_RETRY_CODES[sorted(stops)[0]]
                deny(code)
                return [], False, f'not verified (HTTP {code}).'
            saw_timeout = saw_timeout or bool(issues.intersection(_ASSET_RETRY_TIMEOUT))
            if (attempt == 0 and _bp883_asset_can_retry(issues)
                    and denied() is None and deadline - finished_at > backoff
                    and not ended.wait(backoff)):
                continue
            cursor_note = next((a for a in sorted(issues) if a.startswith('array asset cursor page ')), '')
            if issues.intersection(_ASSET_RETRY_TIMEOUT):
                note = 'timed out; no verified result.'
                return [], False, f'{note} {cursor_note}'.strip()
            if saw_timeout:
                return [], False, 'not verified after a timeout and an unsuccessful retry.'
            # Report only locally generated diagnostic strings, never tenant
            # URLs, credentials, addresses, raw response bodies or exceptions.
            note = 'not verified (request failed or response incomplete).'
            return [], False, f'{note} {cursor_note}'.strip()
        raise AssertionError('unreachable')

    pending = {}
    finished = 0

    def report():
        if progress:
            progress(f'Xpanse exact-IP verification: {finished:,} / {len(selected):,} asset retries finished')

    try:
        report()
        while _asset_retry_clock() < deadline and not scope_changed.is_set():
            while (len(pending) < _ASSET_RETRY_WORKERS and _asset_retry_clock() < deadline
                   and denied() is None and not scope_changed.is_set()):
                ip = next(todo, None)
                if ip is None:
                    break
                started = _AssetRetryEvent()
                pending[pool.submit(work, ip, started)] = (ip, started)
            if not pending:
                break
            done, _ = _asset_retry_wait(pending, timeout=max(0, deadline - _asset_retry_clock()),
                                        return_when=_ASSET_FIRST_COMPLETED)
            if not done:
                break
            for future in done:
                ip, started = pending.pop(future)
                try:
                    found, complete, outcome = future.result()
                except Exception:
                    found, complete, outcome = [], False, 'not verified (retry could not finish).'
                rows.extend(found)
                if complete:
                    verified.add(int(_AssetRetryIPv4(ip)))
                notes[ip] = _ASSET_RETRY_PREFIX + outcome
                finished += 1
            report()
    finally:
        ended.set()
        for future in pending:
            future.cancel()

    # Do not wait for late I/O, consume a late result, or turn a pending host
    # into a miss. Distinguish a request that ran from one never dispatched.
    code = denied()
    for ip, started in pending.values():
        if scope_changed.is_set():
            outcome = 'not verified (Xpanse connection changed).'
        elif started.is_set():
            outcome = 'timed out (retry time limit reached).'
        elif code is not None:
            outcome = f'not attempted (stopped after HTTP {code}).'
        else:
            outcome = 'not attempted before the retry time limit.'
        notes[ip] = _ASSET_RETRY_PREFIX + outcome
    for ip in todo:
        if scope_changed.is_set():
            outcome = 'not attempted (Xpanse connection changed).'
        elif code is not None:
            outcome = f'not attempted (stopped after HTTP {code}).'
        else:
            outcome = 'not attempted before the retry time limit.'
        notes[ip] = _ASSET_RETRY_PREFIX + outcome
    return rows, verified, notes
