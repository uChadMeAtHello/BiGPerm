"""
BiGPerm v8.5.0 — Worker 3: Inventory & Direct Typed IP/CIDR Parser (inventory.py).

UPDATES IN v8.5.0:
  - Tracks explicit `xpanse_status` per record:
      * `'unchecked'`   : Typed or uploaded raw IP/CIDR before Xpanse enrichment
      * `'named'`       : Confirmed in Xpanse with a named DAO (e.g. NGA, AFCYBER)
      * `'unknown_dao'` : Confirmed IN Xpanse, but DAO tag in Xpanse is 'Unknown'
      * `'not_found'`   : Checked against Xpanse and NOT FOUND anywhere (External)
  - Supports mixed comma, newline, semicolon, or space-separated manual IP/CIDR/
    range strings typed directly in the UI!
"""
from __future__ import annotations

import csv
from dataclasses import dataclass
import io
import ipaddress
import json
import re
from typing import Any

MAX_UPLOAD_BYTES = 25 * 1024 * 1024
MAX_RECORDS = 50_000
ASN_MAX = 4_294_967_295

_GENERIC_REQUIRED = {"ip_or_cidr", "ip", "prefix", "ip address", "ip_address", "address", "cidr"}
_XPANSE_REQUIRED = {
    "First IPv4 Address", "Last IPv4 Address", "ASN Handles", "DODIN Area of Operation",
}
_VALID_DEVICE_TYPES = {"router", "firewall", "server"}

_TEXT_RE = re.compile(r"^[^\x00-\x1f\x7f]{1,256}$")
_ASN_TOKEN_RE = re.compile(r"^(?:AS)?([1-9][0-9]{0,9})$", re.IGNORECASE)


class InventoryError(ValueError):
    """Short, browser-safe error code raised when uploaded inventory is invalid."""


@dataclass(frozen=True)
class InventoryRecord:
    network: str
    range_end: str | None
    probe_prefix: str
    hostname: str
    device_type: str
    environment_provider: str
    cloud_region: str
    asn_override: int | None
    source_asns: tuple[int, ...]
    organization_label: str
    interface: str
    fixture_mode: str
    source_format: str
    ip_count: int
    active_responsive_ip_count: int | None
    business_unit: str
    battle_station: str
    xpanse_status: str = "unchecked"  # 'unchecked' | 'named' | 'unknown_dao' | 'not_found'

    @property
    def is_range(self) -> bool:
        return self.source_format == "xpanse-ipv4-ranges" or self.range_end is not None or self.ip_count > 1


def _clean_text(value: Any, field: str, *, default: str = "") -> str:
    if value is None or value == "":
        return default
    if not isinstance(value, str):
        value = str(value)
    cleaned = value.strip()
    if not cleaned:
        return default
    if len(cleaned) > 256:
        cleaned = cleaned[:256]
    if not _TEXT_RE.fullmatch(cleaned):
        raise InventoryError(f"{field}_invalid")
    return cleaned


def _optional_meta(value: Any) -> str:
    if value is None or not isinstance(value, str):
        return ""
    cleaned = "".join(ch for ch in value.strip() if ch >= " " and ch != "\x7f")
    return cleaned[:200]


def _parse_asn_handles(raw: Any) -> tuple[int, ...]:
    if raw is None or raw == "":
        return ()
    tokens = re.split(r"[,;\s|]+", str(raw).strip())
    found: list[int] = []
    for tok in tokens:
        if not tok:
            continue
        m = _ASN_TOKEN_RE.fullmatch(tok)
        if m:
            val = int(m.group(1))
            if 0 < val <= ASN_MAX and val not in found:
                found.append(val)
    return tuple(found[:128])


def _parse_int(raw: Any, field: str, *, default: int | None = None) -> int | None:
    if raw is None or str(raw).strip() == "":
        return default
    text = str(raw).strip().replace(",", "")
    try:
        val = int(float(text)) if "." in text else int(text)
    except ValueError as exc:
        raise InventoryError(f"{field}_invalid") from exc
    if val < 0 or val > ASN_MAX:
        raise InventoryError(f"{field}_out_of_range")
    return val


def _summarize_ipv4_range(first_raw: Any, last_raw: Any) -> tuple[str, str, int, str]:
    try:
        start_ip = ipaddress.IPv4Address(str(first_raw or "").strip())
        end_ip = ipaddress.IPv4Address(str(last_raw or "").strip())
    except ipaddress.AddressValueError as exc:
        raise InventoryError("ipv4_range_invalid") from exc
    if int(end_ip) < int(start_ip):
        raise InventoryError("ipv4_range_reversed")

    derived_count = int(end_ip) - int(start_ip) + 1
    cidrs = list(ipaddress.summarize_address_range(start_ip, end_ip))
    largest_cidr = max(cidrs, key=lambda net: net.num_addresses)
    return str(start_ip), str(end_ip), derived_count, str(largest_cidr)


def _parse_xpanse_row(row: dict[str, Any], index: int) -> InventoryRecord:
    start_s, end_s, derived_ips, probe_prefix = _summarize_ipv4_range(
        row.get("First IPv4 Address"), row.get("Last IPv4 Address")
    )
    ip_count = _parse_int(row.get("IPs Count"), "ips_count", default=derived_ips) or derived_ips
    active_ips = _parse_int(row.get("Active Responsive IPs Count"), "active_ips", default=0)
    raw_dao = str(row.get("DODIN Area of Operation") or "").strip()
    clean_parts = [
        p.strip() for p in raw_dao.split("/")
        if p.strip() and p.strip().upper() not in {"UNKNOWN", "N/A", "NA", "NONE", "NULL"}
    ]
    if clean_parts:
        dodin_ao = " / ".join(clean_parts)[:200]
        xp_st = "named"
    else:
        dodin_ao = "Unknown (In Xpanse)"
        xp_st = "unknown_dao"

    return InventoryRecord(
        network=start_s,
        range_end=end_s,
        probe_prefix=probe_prefix,
        hostname=f"range-{index:05d}",
        device_type="router",
        environment_provider="onprem",
        cloud_region="",
        asn_override=None,
        source_asns=_parse_asn_handles(row.get("ASN Handles")),
        organization_label=dodin_ao,
        interface="xpanse-ipv4-range",
        fixture_mode="",
        source_format="xpanse-ipv4-ranges",
        ip_count=ip_count,
        active_responsive_ip_count=active_ips,
        business_unit=_optional_meta(row.get("Business Units")),
        battle_station=_optional_meta(row.get("Battle Station")),
        xpanse_status=xp_st,
    )


def _parse_raw_token_as_record(
    token: str,
    index: int,
    *,
    org_default: str = "Pending Xpanse Check",
    prov_default: str = "onprem",
    reg_default: str = "",
    xp_status_default: str = "unchecked",
) -> InventoryRecord | None:
    s = token.strip()
    if not s or s.startswith("#"):
        return None
    if "-" in s and "/" not in s and ":" not in s:
        parts = [p.strip() for p in s.split("-") if p.strip()]
        if len(parts) == 2:
            first_p, last_p = parts
            start_s, end_s, cnt, probe = _summarize_ipv4_range(first_p, last_p)
            return InventoryRecord(
                network=start_s,
                range_end=end_s,
                probe_prefix=probe,
                hostname=f"ip-range-{index:05d}",
                device_type="router",
                environment_provider=prov_default,
                cloud_region=reg_default,
                asn_override=None,
                source_asns=(),
                organization_label=org_default,
                interface="uploaded-range",
                fixture_mode="",
                source_format="xpanse-ipv4-ranges",
                ip_count=cnt,
                active_responsive_ip_count=None,
                business_unit="",
                battle_station="",
                xpanse_status=xp_status_default,
            )
    try:
        if "/" in s:
            net_obj = ipaddress.ip_network(s, strict=False)
            norm = str(net_obj)
            cnt = min(int(net_obj.num_addresses), ASN_MAX)
            if net_obj.version == 4 and cnt > 1:
                return InventoryRecord(
                    network=str(net_obj.network_address),
                    range_end=str(net_obj.broadcast_address),
                    probe_prefix=norm,
                    hostname=norm,
                    device_type="router",
                    environment_provider=prov_default,
                    cloud_region=reg_default,
                    asn_override=None,
                    source_asns=(),
                    organization_label=org_default,
                    interface="uploaded-cidr",
                    fixture_mode="",
                    source_format="xpanse-ipv4-ranges",
                    ip_count=cnt,
                    active_responsive_ip_count=None,
                    business_unit="",
                    battle_station="",
                    xpanse_status=xp_status_default,
                )
            ip_single = str(net_obj.network_address)
            return InventoryRecord(
                network=ip_single,
                range_end=None,
                probe_prefix=ip_single,
                hostname=ip_single,
                device_type="server",
                environment_provider=prov_default,
                cloud_region=reg_default,
                asn_override=None,
                source_asns=(),
                organization_label=org_default,
                interface="uploaded-ip",
                fixture_mode="",
                source_format="compact",
                ip_count=1,
                active_responsive_ip_count=None,
                business_unit="",
                battle_station="",
                xpanse_status=xp_status_default,
            )
        ip_obj = ipaddress.ip_address(s)
        return InventoryRecord(
            network=str(ip_obj),
            range_end=None,
            probe_prefix=str(ip_obj),
            hostname=str(ip_obj),
            device_type="server",
            environment_provider=prov_default,
            cloud_region=reg_default,
            asn_override=None,
            source_asns=(),
            organization_label=org_default,
            interface="uploaded-ip",
            fixture_mode="",
            source_format="compact",
            ip_count=1,
            active_responsive_ip_count=None,
            business_unit="",
            battle_station="",
            xpanse_status=xp_status_default,
        )
    except ValueError:
        return None


def _parse_generic_row(row: dict[str, Any], index: int) -> InventoryRecord:
    if not isinstance(row, dict):
        raise InventoryError("record_not_object")
    lower_map = {str(k).strip().lower(): v for k, v in row.items() if k is not None}
    raw_net = (
        lower_map.get("ip_or_cidr")
        or lower_map.get("prefix")
        or lower_map.get("ip")
        or lower_map.get("ip address")
        or lower_map.get("ip_address")
        or lower_map.get("address")
        or lower_map.get("cidr")
    )
    if not raw_net:
        raise InventoryError("missing_ip_or_cidr")
    raw_net_s = str(raw_net).strip()

    raw_org = lower_map.get("organization") or lower_map.get("dao") or lower_map.get("dodin area of operation")
    has_explicit_org = bool(raw_org and str(raw_org).strip())
    org_lbl = _clean_text(raw_org, "organization", default="Pending Xpanse Check")
    xp_st = "named" if has_explicit_org else "unchecked"

    if "-" in raw_net_s and "/" not in raw_net_s and ":" not in raw_net_s:
        rec = _parse_raw_token_as_record(raw_net_s, index, org_default=org_lbl, xp_status_default=xp_st)
        if rec:
            return rec

    asn_ovr = _parse_int(lower_map.get("asn_override"), "asn_override", default=None)
    if asn_ovr == 0:
        asn_ovr = None
    dtype = _clean_text(lower_map.get("device_type"), "device_type", default="router").lower()
    if dtype not in _VALID_DEVICE_TYPES:
        raise InventoryError("invalid_device_type")
    prov = _clean_text(lower_map.get("environment_provider"), "provider", default="onprem").lower()
    reg_default = "" if prov == "onprem" else "global"
    reg = _clean_text(lower_map.get("cloud_region"), "region", default=reg_default)

    try:
        if "/" in raw_net_s:
            net_obj = ipaddress.ip_network(raw_net_s, strict=False)
            norm_net = str(net_obj)
            ip_cnt = min(int(net_obj.num_addresses), ASN_MAX)
            if net_obj.version == 4 and ip_cnt > 1 and not lower_map.get("fixture_mode"):
                return InventoryRecord(
                    network=str(net_obj.network_address),
                    range_end=str(net_obj.broadcast_address),
                    probe_prefix=norm_net,
                    hostname=_clean_text(lower_map.get("hostname"), "hostname", default=norm_net),
                    device_type=dtype,
                    environment_provider=prov,
                    cloud_region=reg,
                    asn_override=asn_ovr,
                    source_asns=(asn_ovr,) if asn_ovr else (),
                    organization_label=org_lbl,
                    interface=_clean_text(lower_map.get("interface"), "interface", default="cidr"),
                    fixture_mode="",
                    source_format="xpanse-ipv4-ranges",
                    ip_count=ip_cnt,
                    active_responsive_ip_count=None,
                    business_unit="",
                    battle_station="",
                    xpanse_status=xp_st,
                )
            probe = norm_net
        else:
            ip_obj = ipaddress.ip_address(raw_net_s)
            norm_net = str(ip_obj)
            probe = str(ip_obj)
            ip_cnt = 1
    except ValueError as exc:
        raise InventoryError("invalid_ip_or_cidr") from exc

    base_ip, *_ = norm_net.split("/")
    return InventoryRecord(
        network=norm_net,
        range_end=None,
        probe_prefix=probe,
        hostname=_clean_text(lower_map.get("hostname"), "hostname", default=base_ip),
        device_type=dtype,
        environment_provider=prov,
        cloud_region=reg,
        asn_override=asn_ovr,
        source_asns=(asn_ovr,) if asn_ovr else (),
        organization_label=org_lbl,
        interface=_clean_text(lower_map.get("interface"), "interface", default="eth0"),
        fixture_mode=_clean_text(lower_map.get("fixture_mode"), "fixture_mode", default=""),
        source_format="compact",
        ip_count=ip_cnt,
        active_responsive_ip_count=None,
        business_unit="",
        battle_station="",
        xpanse_status=xp_st,
    )


def _extract_comment_dao(comment_line: str) -> str:
    m = re.search(r"DAO:\s*([^|#\r\n]+)", comment_line, re.IGNORECASE)
    if not m:
        return ""
    raw = next(iter(m.groups())).strip()
    parts = [
        p.strip() for p in raw.split("/")
        if p.strip() and p.strip().upper() not in {"N/A", "NA", "UNKNOWN", "NONE"}
    ]
    return " / ".join(parts) if parts else ""


def _extract_comment_env(comment_line: str) -> tuple[str, str]:
    segments = [p.strip() for p in comment_line.lstrip("# ").split("|")]
    for seg in segments:
        up = seg.upper()
        for p_tok in ("AWS", "AZURE", "GCP", "OCI", "CDN", "ONPREM"):
            if up == p_tok or up.startswith(f"{p_tok} /"):
                sub = seg.split("/", 1)
                reg = sub.pop().strip() if len(sub) > 1 else ""
                return p_tok.lower(), reg
    return "onprem", ""


def _try_parse_plain_ip_list(text: str) -> list[InventoryRecord]:
    """
    Parse typed or uploaded lists of IPs, CIDRs, or `start - end` IPv4 ranges
    separated by commas, newlines, semicolons, or whitespace!
    """
    records: list[InventoryRecord] = []
    idx = 1
    pending_dao = "Pending Xpanse Check"
    pending_xp_st = "unchecked"
    pending_prov = "onprem"
    pending_reg = ""

    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            pending_dao = "Pending Xpanse Check"
            pending_xp_st = "unchecked"
            pending_prov = "onprem"
            pending_reg = ""
            continue
        if stripped.startswith("#"):
            c_dao = _extract_comment_dao(stripped)
            if c_dao:
                pending_dao = c_dao
                pending_xp_st = "named"
            c_prov, c_reg = _extract_comment_env(stripped)
            if c_prov != "onprem" or c_reg:
                pending_prov = c_prov
                pending_reg = c_reg
            continue
        # Collapse spaces around hyphens (`1.2.3.0 - 1.2.3.7` -> `1.2.3.0-1.2.3.7`) before splitting
        compact_ranges = re.sub(r"(\d)\s*-\s*(\d)", r"\1-\2", stripped)
        for chunk in re.split(r"[,;\s]+", compact_ranges):
            rec = _parse_raw_token_as_record(
                chunk,
                idx,
                org_default=pending_dao,
                prov_default=pending_prov,
                reg_default=pending_reg,
                xp_status_default=pending_xp_st,
            )
            if rec is not None:
                records.append(rec)
                idx += 1
                if len(records) > MAX_RECORDS:
                    raise InventoryError("inventory_record_count_invalid")
        pending_dao = "Pending Xpanse Check"
        pending_xp_st = "unchecked"
        pending_prov = "onprem"
        pending_reg = ""

    return records


def parse_inventory(format_name: str, content: str) -> list[InventoryRecord]:
    fmt = (format_name or "").strip().lower()
    if fmt not in {"csv", "json", "txt"} or not isinstance(content, str):
        raise InventoryError("unsupported_inventory_format")
    if len(content.encode("utf-8")) > MAX_UPLOAD_BYTES:
        raise InventoryError("inventory_too_large")

    text = content.lstrip("\ufeff")

    if fmt == "txt":
        recs = _try_parse_plain_ip_list(text)
        if not recs:
            raise InventoryError("no_valid_ips_in_list")
        return recs

    try:
        if fmt == "csv":
            reader = csv.DictReader(io.StringIO(text, newline=""))
            headers = [h.strip() for h in (reader.fieldnames or []) if h is not None]
            header_set = set(headers)
            lower_headers = {h.lower() for h in headers}

            if headers and len(headers) == len(header_set):
                clean_rows = [{k.strip(): v for k, v in r.items() if k is not None} for r in reader]
                if _XPANSE_REQUIRED.issubset(header_set):
                    records = [_parse_xpanse_row(r, i + 1) for i, r in enumerate(clean_rows)]
                elif lower_headers & _GENERIC_REQUIRED:
                    records = [_parse_generic_row(r, i + 1) for i, r in enumerate(clean_rows)]
                else:
                    records = _try_parse_plain_ip_list(text)
            else:
                records = _try_parse_plain_ip_list(text)
        else:
            parsed = json.loads(text)
            rows = parsed.get("records") if isinstance(parsed, dict) and "records" in parsed else parsed
            if not isinstance(rows, list):
                raise InventoryError("json_records_invalid")
            records = [_parse_generic_row(r, i + 1) for i, r in enumerate(rows)]
    except (csv.Error, json.JSONDecodeError) as exc:
        raise InventoryError("inventory_parse_failed") from exc

    if not records or len(records) > MAX_RECORDS:
        raise InventoryError("inventory_record_count_invalid")
    return records


def inventory_summary(records: list[InventoryRecord]) -> dict[str, Any]:
    return {
        "records": len(records),
        "asn_overrides": sum(1 for r in records if r.asn_override is not None),
        "source_asn_candidates": len({a for r in records for a in r.source_asns}),
        "xpanse_ipv4_ranges": sum(1 for r in records if r.is_range),
        "total_ip_count": sum(r.ip_count for r in records),
        "active_responsive_ip_count": sum(r.active_responsive_ip_count or 0 for r in records),
        "synthetic_fixture": bool(records) and all(r.fixture_mode == "synthetic-demo" for r in records),
    }
