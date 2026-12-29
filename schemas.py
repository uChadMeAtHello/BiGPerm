"""
BiGPerm v8.5.0 — Strict Server-to-Browser Topology Validator (schemas.py).
Validates `xpanse_state` ('dao' | 'xpanse_unknown' | 'not_in_xpanse' | 'external_peer' | 'unchecked').
"""
from __future__ import annotations

import math
import re
from typing import Any

MAX_TEXT = 512
MAX_DEVICES = 250_000
MAX_EDGES = 1_000_000
MAX_METRIC = 9_223_372_036_854_775_807
ASN_MAX = 4_294_967_295

ID_RE = re.compile(r"^[a-z0-9][a-z0-9_.:-]{0,127}$", re.IGNORECASE)
HEX_COLOR_RE = re.compile(r"^#[0-9A-Fa-f]{6}$")


class ValidationError(ValueError):
    """Raised when a topology payload violates BiGPerm's browser-safe contract."""


def _text(value: Any, field: str, max_len: int = MAX_TEXT, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{field} must be a string")
    cleaned = "".join(ch if ch >= " " and ch != "\x7f" else " " for ch in value).strip()
    if not cleaned and not allow_empty:
        raise ValidationError(f"{field} cannot be empty")
    return cleaned[:max_len]


def _identifier(value: Any, field: str) -> str:
    if not isinstance(value, str) or not ID_RE.fullmatch(value):
        raise ValidationError(f"{field} is not a valid identifier: {value!r}")
    return value


def _color(value: Any) -> str:
    if not isinstance(value, str) or not HEX_COLOR_RE.fullmatch(value):
        raise ValidationError(f"Invalid hex color: {value!r}")
    return value


def _asn(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not (0 <= value <= ASN_MAX):
        raise ValidationError(f"Invalid ASN integer: {value!r}")
    return value


def _metric(value: Any, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not (0 <= value <= MAX_METRIC):
        raise ValidationError(f"{field} must be a non-negative integer")
    return value


def _position(value: Any, field: str) -> list[float]:
    if not isinstance(value, (list, tuple)) or len(value) != 3:
        raise ValidationError(f"{field} must be [x, y, z]")
    coords: list[float] = []
    for num in value:
        if isinstance(num, bool) or not isinstance(num, (int, float)) or not math.isfinite(num):
            raise ValidationError(f"{field} contains non-finite coordinate")
        coords.append(round(float(num), 3))
    return coords


def _inventory(value: Any, field: str) -> dict[str, int]:
    required = {"records", "ranges", "ip_count", "active_responsive_ip_count"}
    if not isinstance(value, dict) or set(value.keys()) != required:
        raise ValidationError(f"{field} inventory summary keys invalid")
    return {k: _metric(value[k], f"{field}.{k}") for k in sorted(required)}


def _safe_device_details(raw: Any) -> dict[str, str]:
    if not isinstance(raw, dict):
        return {}
    out: dict[str, str] = {}
    for k, v in list(raw.items())[:24]:
        if v is None or v == "":
            continue
        key_s = _text(str(k), "device.details.key", 64, allow_empty=True)
        val_s = _text(str(v), "device.details.val", 320, allow_empty=True)
        if key_s and val_s:
            out[key_s] = val_s
    return out


def validate_topology(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValidationError("Topology payload must be a dictionary")

    required_top = ("meta", "organizations", "asns", "environments", "edges", "devices")
    for key in required_top:
        if key not in payload:
            raise ValidationError(f"Missing required key: {key}")
    for key in required_top:
        if key != "meta" and not isinstance(payload[key], list):
            raise ValidationError(f"{key} must be a list")

    if len(payload["devices"]) > MAX_DEVICES or len(payload["edges"]) > MAX_EDGES:
        raise ValidationError("Topology exceeds browser safety caps")

    organizations: list[dict[str, Any]] = []
    org_ids: set[str] = set()
    for org in payload["organizations"]:
        oid = _identifier(org.get("id"), "organization.id")
        if oid in org_ids:
            raise ValidationError(f"Duplicate org id: {oid}")
        org_ids.add(oid)
        organizations.append({
            "id": oid,
            "name": _text(org.get("name"), "organization.name"),
            "color": _color(org.get("color")),
            "source": _text(org.get("source", "dao"), "organization.source", 64),
            "members": [_asn(m) for m in org.get("members", [])],
        })

    asns: list[dict[str, Any]] = []
    asn_ids: set[int] = set()
    valid_roles = {"root", "bridge", "pinned"}
    valid_xp_states = {"dao", "xpanse_unknown", "not_in_xpanse", "external_peer", "unchecked", "xpanse_incomplete", "xpanse_owned_range_miss"}
    for item in payload["asns"]:
        asn_num = _asn(item.get("asn"))
        oid = _identifier(item.get("organization_id"), "asn.organization_id")
        if asn_num in asn_ids or oid not in org_ids:
            raise ValidationError(f"Invalid ASN {asn_num} or org {oid}")
        role = str(item.get("role", "root"))
        if role not in valid_roles:
            role = "root"
        xp_st = str(item.get("xpanse_state", "dao"))
        if xp_st not in valid_xp_states:
            xp_st = "unchecked"
        asn_ids.add(asn_num)
        asns.append({
            "asn": asn_num,
            "role": role,
            "dao_recognized": bool(item.get("dao_recognized", role == "root")),
            "xpanse_state": xp_st,
            "organization_id": oid,
            "organization": _text(item.get("organization"), "asn.organization"),
            "dao_organization": _text(item.get("dao_organization", ""), "asn.dao_organization", allow_empty=True),
            "caida_organization": _text(item.get("caida_organization", "Not loaded"), "asn.caida_organization"),
            "asn_name": _text(item.get("asn_name", f"AS{asn_num}"), "asn.asn_name"),
            "neighbor_count": _metric(item.get("neighbor_count", 0), "asn.neighbor_count"),
            "dao_neighbor_count": _metric(item.get("dao_neighbor_count", 0), "asn.dao_neighbor_count"),
            "transit_dao_count": _metric(item.get("transit_dao_count", 0), "asn.transit_dao_count"),
            "bridge_dao_count": _metric(item.get("bridge_dao_count", 0), "asn.bridge_dao_count"),
            "asn_drift_count": _metric(item.get("asn_drift_count", 0), "asn.asn_drift_count"),
            "asn_drift_note": _text(item.get("asn_drift_note", ""), "asn.asn_drift_note", 240, allow_empty=True),
            "mapped_neighbor_count": _metric(item.get("mapped_neighbor_count", 0), "asn.mapped_neighbor_count"),
            "color": _color(item.get("color")),
            "position": _position(item.get("position"), "asn.position"),
            "inventory": _inventory(item.get("inventory", {
                "records": 0, "ranges": 0, "ip_count": 0, "active_responsive_ip_count": 0
            }), "asn.inventory"),
        })

    asn_to_org = {a["asn"]: a["organization_id"] for a in asns}

    environments: list[dict[str, Any]] = []
    env_ids: set[str] = set()
    for env in payload["environments"]:
        eid = _identifier(env.get("id"), "env.id")
        asn_num = _asn(env.get("asn"))
        if eid in env_ids or asn_num not in asn_ids:
            raise ValidationError(f"Invalid environment {eid}")
        env_ids.add(eid)
        environments.append({
            "id": eid,
            "asn": asn_num,
            "provider": _text(env.get("provider"), "env.provider", 64),
            "region": _text(env.get("region", ""), "env.region", 64, allow_empty=True),
            "label": _text(env.get("label"), "env.label", 128),
            "orbit_angle": round(float(env.get("orbit_angle", 0.0)), 4),
            "orbit_radius": round(float(env.get("orbit_radius", 84.0)), 3),
        })

    edges: list[dict[str, Any]] = []
    valid_tiers = {"dao-direct", "dao-transit", "external"}
    for edge in payload["edges"]:
        a_num = _asn(edge.get("a"))
        b_num = _asn(edge.get("b"))
        if a_num == b_num or a_num not in asn_ids or b_num not in asn_ids:
            continue
        tier = str(edge.get("tier", "external"))
        if tier not in valid_tiers:
            tier = "external"
        edges.append({
            "a": a_num,
            "b": b_num,
            "tier": tier,
            "hop_count": max(1, _metric(edge.get("hop_count", 1), "edge.hop_count")),
            "path_text": _text(edge.get("path_text", ""), "edge.path_text", 240, allow_empty=True),
            "observations": _metric(edge.get("observations", 1), "edge.observations"),
            "relationship": _text(edge.get("relationship", "observed-as-path"), "edge.relationship", 64),
            "evidence": _text(edge.get("evidence", "RIPE RIS observation"), "edge.evidence", 256),
        })

    devices: list[dict[str, Any]] = []
    dev_ids: set[str] = set()
    for dev in payload["devices"]:
        did = _identifier(dev.get("id"), "device.id")
        asn_num = _asn(dev.get("asn"))
        oid = _identifier(dev.get("organization_id"), "device.organization_id")
        eid = _identifier(dev.get("environment_id"), "device.environment_id")
        dtype = _text(dev.get("device_type"), "device.device_type", 32)
        if did in dev_ids or asn_num not in asn_ids or oid != asn_to_org[asn_num] or eid not in env_ids:
            raise ValidationError(f"Device {did} integrity check failed")
        if dtype not in {"router", "firewall", "server"}:
            raise ValidationError(f"Unsupported device_type: {dtype}")
        dev_ids.add(did)
        dev_out: dict[str, Any] = {
            "id": did,
            "hostname": _text(dev.get("hostname"), "device.hostname", 128),
            "ip": _text(dev.get("ip"), "device.ip", 128),
            "prefix": _text(dev.get("prefix"), "device.prefix", 128),
            "device_type": dtype,
            "asn": asn_num,
            "asn_color": _color(dev.get("asn_color")),
            "organization_id": oid,
            "organization": _text(dev.get("organization"), "device.organization"),
            "environment_id": eid,
            "provider": _text(dev.get("provider"), "device.provider", 64),
            "region": _text(dev.get("region", ""), "device.region", 64, allow_empty=True),
            "interface": _text(dev.get("interface", "eth0"), "device.interface", 128),
        }
        details = _safe_device_details(dev.get("details"))
        if details:
            dev_out["details"] = details
        devices.append(dev_out)

    meta = payload["meta"]
    safe_meta: dict[str, Any] = {
        "title": _text(meta.get("title", "BiGPerm"), "meta.title", 128),
        "version": _text(meta.get("version", "8.5.0"), "meta.version", 32),
        "mode": _text(meta.get("mode", "Blank canvas"), "meta.mode", 128),
        "snapshot": _text(meta.get("snapshot", "Ready"), "meta.snapshot", 128),
        "coverage": _text(meta.get("coverage", "No inventory loaded"), "meta.coverage", 512),
    }
    if isinstance(meta.get("provenance"), dict):
        safe_meta["provenance"] = meta["provenance"]

    return {
        "meta": safe_meta,
        "organizations": organizations,
        "asns": asns,
        "environments": environments,
        "edges": edges,
        "devices": devices,
    }
