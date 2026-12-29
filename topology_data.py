"""
BiGPerm v8.5.0 — On-Demand Synthetic 8-ASN / 96-Device Orbital Demonstration.

Computes exact `neighbor_count` and `dao_neighbor_count` directly from the
synthetic `edges` list and provides `build_demo_neighbors()` + `build_demo_ranges()`
so clicking any ASN or DAO in Synthetic Demo mode displays its exact connected
DAO peers, External BGP transit peers, and demo prefixes in the Dossier.
"""
from __future__ import annotations

from collections import defaultdict
import math
from typing import Any


def build_topology(version: str = "8.5.0") -> dict[str, Any]:
    orgs = [
        {"id": "aegis-core", "name": "AEGIS DEFENSE CORE", "color": "#7EBCB0", "source": "dao", "members": [64512, 64513]},
        {"id": "meridian-ops", "name": "MERIDIAN JOINT OPS", "color": "#CD9852", "source": "dao", "members": [64520, 64521]},
        {"id": "solstice-cloud", "name": "SOLSTICE CLOUD ENCLAVE", "color": "#7CA8D7", "source": "dao", "members": [64530, 64531]},
        {"id": "vanguard-transit", "name": "VANGUARD CARRIER BACKBONE", "color": "#5D747E", "source": "caida", "members": [64540, 64541]},
    ]

    edges = [
        {"a": 64512, "b": 64520, "tier": "dao-direct", "hop_count": 1, "path_text": "AS64512 ↔ AS64520", "observations": 28, "relationship": "RIPE RIS peer", "evidence": "Synthetic direct DAO↔DAO link"},
        {"a": 64513, "b": 64531, "tier": "dao-transit", "hop_count": 3, "path_text": "AS64513 → AS64540 → AS64541 → AS64531", "observations": 16, "relationship": "DAO 3-hop AS_PATH", "evidence": "Synthetic multi-hop DAO transit"},
        {"a": 64520, "b": 64530, "tier": "dao-direct", "hop_count": 1, "path_text": "AS64520 ↔ AS64530", "observations": 22, "relationship": "RIPE RIS peer", "evidence": "Synthetic direct DAO↔DAO link"},
        {"a": 64512, "b": 64540, "observations": 42, "relationship": "RIPE RIS upstream", "evidence": "Synthetic demo transit peering"},
        {"a": 64513, "b": 64540, "observations": 38, "relationship": "RIPE RIS upstream", "evidence": "Synthetic demo transit peering"},
        {"a": 64520, "b": 64540, "observations": 31, "relationship": "RIPE RIS upstream", "evidence": "Synthetic demo transit peering"},
        {"a": 64540, "b": 64541, "observations": 64, "relationship": "RIPE RIS peer", "evidence": "Synthetic demo carrier link"},
        {"a": 64521, "b": 64541, "observations": 29, "relationship": "RIPE RIS upstream", "evidence": "Synthetic demo transit peering"},
        {"a": 64530, "b": 64541, "observations": 44, "relationship": "RIPE RIS upstream", "evidence": "Synthetic demo transit peering"},
        {"a": 64531, "b": 64541, "observations": 27, "relationship": "RIPE RIS upstream", "evidence": "Synthetic demo transit peering"},
    ]

    asn_specs = [
        (64512, "aegis-core", "AEGIS DEFENSE CORE", "AEGIS-EAST-AS", "Aegis Federal Net", [-320.0, -145.0, 55.0]),
        (64513, "aegis-core", "AEGIS DEFENSE CORE", "AEGIS-WEST-AS", "Aegis Regional Transport", [-165.0, 185.0, -45.0]),
        (64520, "meridian-ops", "MERIDIAN JOINT OPS", "MERIDIAN-HQ", "Meridian Command Net", [45.0, -215.0, 65.0]),
        (64521, "meridian-ops", "MERIDIAN JOINT OPS", "MERIDIAN-FWD", "Meridian Tactical Edge", [195.0, 145.0, -55.0]),
        (64530, "solstice-cloud", "SOLSTICE CLOUD ENCLAVE", "SOLSTICE-GOV-EAST", "Solstice Cloud Services", [360.0, -95.0, 35.0]),
        (64531, "solstice-cloud", "SOLSTICE CLOUD ENCLAVE", "SOLSTICE-GOV-WEST", "Solstice Cloud Services", [325.0, 215.0, 25.0]),
        (64540, "vanguard-transit", "VANGUARD CARRIER BACKBONE", "VANGUARD-TRANSIT-1", "Vanguard Carrier Backbone", [-50.0, -15.0, -40.0]),
        (64541, "vanguard-transit", "VANGUARD CARRIER BACKBONE", "VANGUARD-TRANSIT-2", "Vanguard Carrier Backbone", [125.0, -25.0, -40.0]),
    ]

    dao_asns = {asn for asn, oid, *_ in asn_specs if oid != "vanguard-transit"}
    adj_map: dict[int, list[int]] = defaultdict(list)
    for e in edges:
        adj_map[e["a"]].append(e["b"])
        adj_map[e["b"]].append(e["a"])

    org_color = {o["id"]: o["color"] for o in orgs}
    asns = []
    environments = []
    devices = []
    env_templates = [("aws", "us-gov-west-1"), ("azure", "usgovvirginia"), ("onprem", "core-dc")]
    dev_idx = 1

    for asn, oid, dao_org, a_name, c_org, pos in asn_specs:
        is_dao = asn in dao_asns
        role = "root" if is_dao else "bridge"
        peers = adj_map.get(asn, [])
        dao_peer_cnt = sum(1 for p in peers if p in dao_asns)

        asns.append({
            "asn": asn,
            "role": role,
            "dao_recognized": is_dao,
            "organization_id": oid,
            "organization": dao_org,
            "dao_organization": dao_org if is_dao else "",
            "caida_organization": f"{c_org} [US · ARIN]",
            "asn_name": a_name,
            "neighbor_count": len(peers),
            "dao_neighbor_count": dao_peer_cnt,
            "transit_dao_count": 1 if asn in {64513, 64531} else 0,
            "bridge_dao_count": 2 if is_dao else 0,
            "asn_drift_count": 1 if asn == 64530 else 0,
            "asn_drift_note": "Xpanse AS64599 → Live AS64530" if asn == 64530 else "",
            "mapped_neighbor_count": len(peers),
            "color": org_color[oid],
            "position": pos,
            "inventory": {
                "records": 3 if is_dao else 0,
                "ranges": 3 if is_dao else 0,
                "ip_count": 768 if is_dao else 0,
                "active_responsive_ip_count": 194 if is_dao else 0,
            },
        })
        for e_i, (prov, reg) in enumerate(env_templates):
            eid = f"env-{asn}-{prov}"
            environments.append({
                "id": eid,
                "asn": asn,
                "provider": prov,
                "region": reg,
                "label": "ONPREM" if prov == "onprem" else f"{prov.upper()} / {reg}",
                "orbit_angle": round(-math.pi / 2 + e_i * (2 * math.pi / 3) + 0.12, 4),
                "orbit_radius": 84.0,
            })
            for d_i in range(4):
                dtype = "router" if d_i == 0 else ("firewall" if d_i == 1 else "server")
                devices.append({
                    "id": f"dev-{dev_idx:03d}",
                    "hostname": f"{a_name.lower()}-{dtype[:3]}-{d_i + 1}",
                    "ip": f"198.18.{asn % 250}.{e_i * 16 + d_i + 1}",
                    "prefix": f"198.18.{asn % 250}.{e_i * 16}/28",
                    "device_type": dtype,
                    "asn": asn,
                    "asn_color": org_color[oid],
                    "organization_id": oid,
                    "organization": dao_org,
                    "environment_id": eid,
                    "provider": prov,
                    "region": reg,
                    "interface": f"ge-0/0/{d_i}",
                })
                dev_idx += 1

    return {
        "meta": {
            "title": "BiGPerm",
            "version": version,
            "mode": "Synthetic orbital fixture",
            "snapshot": "96-device demonstration",
            "coverage": "Synthetic orbital fixture: 6 DAO ASNs (2 DAO↔DAO links) + 2 External BGP transit carriers, 24 environment orbits, 96 devices.",
            "provenance": {"presentation_mode": "device-orbital", "synthetic": True, "stored_inventory_records": 96},
        },
        "organizations": orgs,
        "asns": asns,
        "environments": environments,
        "edges": edges,
        "devices": devices,
    }


def build_demo_neighbors(asn: int, version: str = "8.5.0") -> dict[str, Any]:
    """Return accurate Dossier neighbor rows derived directly from the synthetic demo model."""
    topo = build_topology(version)
    asn_lookup = {a["asn"]: a for a in topo["asns"]}
    matched_edges = [e for e in topo["edges"] if e["a"] == asn or e["b"] == asn]

    rows: list[dict[str, Any]] = []
    for e in matched_edges:
        peer_asn = e["b"] if e["a"] == asn else e["a"]
        peer_obj = asn_lookup.get(peer_asn, {})
        is_dao = bool(peer_obj.get("dao_recognized", False))
        rel = str(e.get("relationship", "peer")).replace("RIPE RIS ", "")
        rows.append({
            "asn": peer_asn,
            "asn_name": peer_obj.get("asn_name", f"AS{peer_asn}"),
            "type": rel,
            "power": int(e.get("observations", 1)),
            "caida_organization": peer_obj.get("caida_organization", f"AS{peer_asn}"),
            "dao_organization": peer_obj.get("dao_organization", ""),
            "dao_recognized": is_dao,
            "in_inventory": is_dao,
            "is_bridge": not is_dao,
            "pinned": False,
            "on_map": True,
            "shared_root_count": 3 if not is_dao else 0,
        })

    rows.sort(key=lambda r: (0 if r["dao_recognized"] else 1, -r["power"], r["asn"]))
    dao_cnt = sum(1 for r in rows if r["dao_recognized"])
    return {
        "asn": asn,
        "total": len(rows),
        "dao_count": dao_cnt,
        "external_count": len(rows) - dao_cnt,
        "neighbors": rows,
        "transit_dao_peers": [],
        "bridge_dao_peers": [],
    }


def build_demo_ranges(asn: int, version: str = "8.5.0") -> dict[str, Any]:
    """Return synthetic local subnet blocks for DAO ASNs in Synthetic Demo mode."""
    topo = build_topology(version)
    asn_obj = next((a for a in topo["asns"] if a["asn"] == asn), None)
    if not asn_obj or not asn_obj.get("dao_recognized"):
        return {"asn": asn, "total": 0, "offset": 0, "limit": 25, "next_offset": None, "items": []}

    envs = [e for e in topo["environments"] if e["asn"] == asn]
    devs_by_env: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for d in topo["devices"]:
        if d["asn"] == asn:
            devs_by_env[d["environment_id"]].append({"id": d["id"], "ip": d["ip"], "hostname": d["hostname"], "device_type": d["device_type"], "environment": d["provider"].upper(), "interface": d["interface"]})
    items = []
    for i, env in enumerate(envs):
        net = f"198.18.{asn % 250}.{i * 64}/26"
        items.append({
            "range": net,
            "probe_prefix": f"198.18.{asn % 250}.0/24",
            "ip_count": 256,
            "active_ips": len(devs_by_env.get(env["id"], [])),
            "hosts": devs_by_env.get(env["id"], []),
            "dao_organization": asn_obj["dao_organization"],
            "dao_asns": [asn],
            "ripe_origin_asns": [asn],
            "ripe_announced": True,
            "business_unit": env["provider"].upper(),
            "battle_station": env["region"],
        })
    return {"asn": asn, "total": len(items), "offset": 0, "limit": 25, "next_offset": None, "items": items}
