"""
BiGPerm v8.5.0 — 3-State Xpanse Attribution & Multi-Hop DAO Topology Engine.

VISUAL & STRUCTURAL SEPARATION IN v8.5.0:
  1. `xpanse_state == "dao"`            : Confirmed Named DAO in Xpanse (vibrant DAO palette)
  2. `xpanse_state == "xpanse_unknown"` : Confirmed IN Xpanse, DAO = 'Unknown' (amber-gold `#E0A84B`)
  3. `xpanse_state == "not_in_xpanse"`  : NOT FOUND in Xpanse at all (`dao_recognized = False`,
                                          coral-red `#D96B66` warning card, ZERO fake environments!)
"""
from __future__ import annotations

from collections import Counter, defaultdict
from hashlib import sha256
import math
import re
from typing import Any

from bgp import deduplicate_neighbor_list
from caida import CaidaCache
from cloud_regions import resolve_environment_region_and_label
from inventory import InventoryRecord

PALETTE = (
    "#7EBCB0", "#CD9852", "#7CA8D7", "#C886A2",
    "#C9B263", "#B89CE2", "#8DAA8B", "#C9857D",
)
XPANSE_UNKNOWN_COLOR = "#E0A84B"
NOT_IN_XPANSE_COLOR = "#D96B66"
UNCHECKED_COLOR = "#8AA49C"
EXTERNAL_PEER_COLOR = "#6A8D9C"
PINNED_EXTERNAL_COLOR = "#8C826B"

MAX_BROWSER_DEVICE_RECORDS = 2500
MAX_AUTO_BRIDGES = 48
UNRESOLVED_ASN_BASE = 4_290_000_000


def is_unresolved_asn(asn: int) -> bool:
    return asn == 0 or asn >= UNRESOLVED_ASN_BASE


def _slug(value: str, fallback: str) -> str:
    cleaned = "".join(ch.lower() if ch.isalnum() else "-" for ch in value).strip("-")
    cleaned = re.sub(r"-{2,}", "-", cleaned)
    return cleaned[:48] or fallback


def _color_for_key(key: str) -> str:
    digest = int(sha256(key.encode("utf-8")).hexdigest()[:8], 16)
    return PALETTE[digest % len(PALETTE)]


def _group_sort_key(entry: tuple[str, list[int]]) -> tuple[int, str]:
    gid, members = entry
    return (-len(members), gid)


def _vote_sort_key(entry: tuple[str, int]) -> tuple[int, str]:
    label, count = entry
    return (-count, label)


def _bridge_sort_key(entry: tuple[int, list[int]]) -> tuple[int, int]:
    asn_num, carriers = entry
    return (-len(carriers), asn_num)


def _normalized_neighbors_map(raw_map: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    clean: dict[str, list[dict[str, Any]]] = {}
    for k, rows in raw_map.items():
        if isinstance(rows, list):
            self_a = int(k) if str(k).isdigit() else 0
            clean[str(k)] = deduplicate_neighbor_list(rows, self_asn=self_a)
    return clean


def _sanitize_dao_label(raw_label: str) -> str:
    if raw_label in {"Unknown (In Xpanse)", "Not in Xpanse (checked scope)", "Pending Xpanse Check"}:
        return raw_label
    parts = [
        p.strip() for p in (raw_label or "").split("/")
        if p.strip() and p.strip().upper() not in {"UNKNOWN", "N/A", "NA", "NONE", "NULL"}
    ]
    return " / ".join(parts) if parts else raw_label.strip()


def empty_topology(version: str = "8.5.0") -> dict[str, Any]:
    return {
        "meta": {
            "title": "BiGPerm",
            "version": version,
            "mode": "Local observatory",
            "snapshot": "Blank canvas",
            "coverage": "No inventory loaded",
            "provenance": {"presentation_mode": "blank"},
        },
        "organizations": [],
        "asns": [],
        "environments": [],
        "edges": [],
        "devices": [],
    }


def record_asn_drift(rec: InventoryRecord, live_origins: list[int]) -> bool:
    if not rec.source_asns or not live_origins:
        return False
    return len(set(rec.source_asns) & set(live_origins)) == 0


def inventory_assignments(records: list[InventoryRecord], observation: dict[str, Any]) -> list[int]:
    candidates = {int(k): v for k, v in observation.get("candidates", {}).items() if str(k).isdigit()}
    unresolved_dao_ids: dict[str, int] = {}
    assigned: list[int] = []

    for idx, rec in enumerate(records):
        inferred = [int(x) for x in candidates.get(idx, []) if int(x) > 0]
        if rec.asn_override is not None:
            assigned.append(rec.asn_override)
        elif inferred:
            overlap = [a for a in rec.source_asns if a in inferred]
            chosen, *_ = overlap if overlap else inferred
            assigned.append(chosen)
        elif rec.source_asns:
            first_src, *_ = rec.source_asns
            assigned.append(first_src)
        else:
            dao_key = f"{rec.xpanse_status}:{rec.organization_label or 'Unassigned'}"
            if dao_key not in unresolved_dao_ids:
                unresolved_dao_ids[dao_key] = UNRESOLVED_ASN_BASE + len(unresolved_dao_ids) + 1
            assigned.append(unresolved_dao_ids[dao_key])

    return assigned


def _compute_shared_bridge_daos(
    confirmed_dao_asns: set[int],
    neighbors_by_asn: dict[str, list[dict[str, Any]]],
) -> dict[int, dict[int, list[int]]]:
    ext_to_daos: dict[int, set[int]] = defaultdict(set)
    ext_power: dict[int, int] = defaultdict(int)
    for r_asn in confirmed_dao_asns:
        for nb in neighbors_by_asn.get(str(r_asn), []):
            nb_a = int(nb["asn"])
            if nb_a > 0 and nb_a not in confirmed_dao_asns:
                ext_to_daos[nb_a].add(r_asn)
                ext_power[nb_a] += int(nb.get("power", 1))

    out: dict[int, dict[int, list[int]]] = defaultdict(lambda: defaultdict(list))
    for carrier_asn, roots in sorted(ext_to_daos.items(), key=lambda kv: -ext_power[next(iter(kv))]):
        if len(roots) < 2:
            continue
        sorted_roots = sorted(roots)
        for i, da in enumerate(sorted_roots):
            for db in sorted_roots[i + 1:]:
                out[da][db].append(carrier_asn)
                out[db][da].append(carrier_asn)
    return out


def _orbital_constellation_positions(
    asn_list: list[int],
    roles: dict[int, str],
    org_by_asn: dict[int, str],
    edges: list[dict[str, Any]],
) -> dict[int, list[float]]:
    n = len(asn_list)
    if n == 0:
        return {}
    if n == 1:
        only_asn, *_ = asn_list
        return {only_asn: [0.0, 0.0, 0.0]}

    golden_angle = math.pi * (3.0 - math.sqrt(5.0))
    xs: dict[int, float] = {}
    ys: dict[int, float] = {}
    zs: dict[int, float] = {}

    bridges = sorted(a for a in asn_list if roles.get(a) == "bridge")
    non_bridges = sorted(a for a in asn_list if roles.get(a) != "bridge")

    groups: dict[str, list[int]] = defaultdict(list)
    for a in non_bridges:
        groups[org_by_asn.get(a, f"solo-{a}")].append(a)
    ordered_groups = sorted(groups.items(), key=_group_sort_key)

    for idx, b_asn in enumerate(bridges):
        h = int(sha256(f"bigperm-bridge-{b_asn}".encode()).hexdigest()[:8], 16)
        r = 168.0 * math.sqrt(idx + 0.6)
        ang = idx * golden_angle + ((h & 0xFF) / 255.0 - 0.5) * 0.35
        xs[b_asn] = math.cos(ang) * r
        ys[b_asn] = math.sin(ang) * r * 0.80
        zs[b_asn] = -60.0 + (((h >> 8) & 0xFF) / 255.0 - 0.5) * 110.0

    inner_clearance = 245.0 + (112.0 * math.sqrt(len(bridges))) if bridges else 190.0

    for g_idx, (gid, members) in enumerate(ordered_groups):
        gh = int(sha256(f"bigperm-dao-{gid}".encode()).hexdigest()[:8], 16)
        sector_r = inner_clearance + 255.0 * math.sqrt(g_idx + 0.85)
        sector_ang = g_idx * golden_angle + ((gh & 0xFF) / 255.0 - 0.5) * 0.22
        gx = math.cos(sector_ang) * sector_r
        gy = math.sin(sector_ang) * sector_r * 0.80
        gz = 30.0 + (((gh >> 8) & 0xFF) / 255.0 - 0.5) * 190.0

        m_count = len(members)
        for m_idx, asn in enumerate(members):
            mh = int(sha256(f"bigperm-asn-{asn}".encode()).hexdigest()[:8], 16)
            if m_count == 1:
                xs[asn], ys[asn], zs[asn] = gx, gy, gz
            else:
                local_r = 128.0 * math.sqrt(m_idx + 0.75)
                step_ang = (2.0 * math.pi / min(m_count, 6)) if m_count <= 6 else golden_angle
                local_ang = m_idx * step_ang + ((mh & 0xFF) / 255.0 - 0.5) * 0.25
                xs[asn] = gx + math.cos(local_ang) * local_r
                ys[asn] = gy + math.sin(local_ang) * local_r * 0.82
                zs[asn] = gz + (((mh >> 8) & 0xFF) / 255.0 - 0.5) * 65.0

    adj: dict[int, list[int]] = defaultdict(list)
    for e in edges:
        a, b = int(e["a"]), int(e["b"])
        if a in xs and b in xs:
            adj[a].append(b)
            adj[b].append(a)

    min_dx = 258.0
    min_dy = 172.0
    iters = 46 if n <= 160 else 24 if n <= 500 else 14
    all_ordered = sorted(asn_list)

    for step in range(iters):
        if step < iters // 2:
            for gid, members in ordered_groups:
                if len(members) < 2:
                    continue
                cx = sum(xs[m] for m in members) / len(members)
                cy = sum(ys[m] for m in members) / len(members)
                for m in members:
                    xs[m] += (cx - xs[m]) * 0.045
                    ys[m] += (cy - ys[m]) * 0.045

            for b_asn in bridges:
                peers = adj.get(b_asn)
                if peers:
                    px = sum(xs[p] for p in peers) / len(peers)
                    py = sum(ys[p] for p in peers) / len(peers)
                    xs[b_asn] += (px - xs[b_asn]) * 0.04
                    ys[b_asn] += (py - ys[b_asn]) * 0.04

        x_sorted = sorted(all_ordered, key=lambda a: xs[a])
        moved = False
        for i, a in enumerate(x_sorted):
            for b in x_sorted[i + 1:]:
                same_dao = org_by_asn.get(a) == org_by_asn.get(b)
                req_dx = min_dx if same_dao else min_dx * 1.18
                req_dy = min_dy if same_dao else min_dy * 1.18

                dx = xs[b] - xs[a]
                if dx >= req_dx:
                    break
                dy = ys[b] - ys[a]
                if abs(dy) >= req_dy:
                    continue
                nx = dx / req_dx
                ny = dy / req_dy
                dist_sq = nx * nx + ny * ny
                if dist_sq < 1.0:
                    if dist_sq > 1e-6:
                        dist = math.sqrt(dist_sq)
                        ux, uy = nx / dist, ny / dist
                        overlap = (1.0 - dist) * 0.55
                    else:
                        ux, uy, overlap = 1.0, 0.0, 0.55
                    xs[a] -= ux * req_dx * overlap
                    ys[a] -= uy * req_dy * overlap
                    xs[b] += ux * req_dx * overlap
                    ys[b] += uy * req_dy * overlap
                    moved = True
        if not moved and step > 8:
            break

    mx = sum(xs.values()) / n
    my = sum(ys.values()) / n
    mz = sum(zs.values()) / n
    return {
        a: [round(xs[a] - mx, 2), round(ys[a] - my, 2), round(zs[a] - mz, 2)]
        for a in asn_list
    }


def _resolve_caida_label(asn: int, caida: CaidaCache, ripe_holders: dict[str, str]) -> tuple[str, str]:
    if is_unresolved_asn(asn):
        return "Unannounced / No Public ASN", "No public BGP origin ASN"
    c_rec = caida.lookup(asn)
    if c_rec:
        org = c_rec.get("organization") or f"AS{asn}"
        meta_bits = [b for b in (c_rec.get("country"), c_rec.get("source")) if b]
        suffix = f" [{' · '.join(meta_bits)}]" if meta_bits else ""
        return (c_rec.get("asn_name") or f"AS{asn}", f"{org}{suffix}")
    holder = ripe_holders.get(str(asn), "")
    if holder:
        return (holder[:48], f"{holder} [RIPE WHOIS]")
    return (f"AS{asn}", "Not loaded (click ↻)")


def _asn_xpanse_state_from_statuses(statuses: set[str], xpanse_was_run: bool) -> str:
    """Determine dominant Xpanse state for an uploaded ASN."""
    if "named" in statuses:
        return "dao"
    if "unknown_dao" in statuses:
        return "xpanse_unknown"
    if statuses == {"not_found"}:
        return "not_in_xpanse"
    # Scope applies to the loaded entries, not to the ASN or its other IPs.
    if "owned_range_miss" in statuses and statuses <= {"owned_range_miss", "not_found"}:
        return "xpanse_owned_range_miss"
    if "incomplete" in statuses or (xpanse_was_run and statuses):
        return "xpanse_incomplete"
    return "unchecked"


def build_real_topology(
    records: list[InventoryRecord],
    observation: dict[str, Any],
    caida: CaidaCache,
    *,
    xpanse_enrichment: dict[str, Any] | None = None,
    pinned_asns: set[int] | None = None,
    pending: bool = False,
    version: str = "8.5.0",
) -> dict[str, Any]:
    pinned = pinned_asns or set()
    xpanse_was_run = xpanse_enrichment is not None
    assigned = inventory_assignments(records, observation)
    prefix_origins: dict[str, Any] = observation.get("prefix_origins", {})
    candidates_map = {int(k): v for k, v in observation.get("candidates", {}).items() if str(k).isdigit()}
    neighbors_by_asn = _normalized_neighbors_map(observation.get("neighbors_by_asn") or {})
    ripe_holders: dict[str, str] = observation.get("ripe_holders", {})

    if pending:
        root_asns = {a for a in assigned if a > 0} | {s for r in records for s in r.source_asns if s > 0}
    else:
        root_asns = {a for a in assigned if a > 0}
    real_root_asns = {a for a in root_asns if not is_unresolved_asn(a)}

    # Tally Xpanse state & named DAO labels per ASN BEFORE computing DAO peer tiers!
    xp_statuses_by_asn: dict[int, set[str]] = defaultdict(set)
    dao_votes: dict[int, Counter[str]] = defaultdict(Counter)
    drift_count_by_asn: Counter[int] = Counter()
    drift_notes_by_asn: dict[int, list[str]] = defaultdict(list)

    for idx, (rec, asn) in enumerate(zip(records, assigned)):
        xp_statuses_by_asn[asn].add(rec.xpanse_status)
        clean_lbl = _sanitize_dao_label(rec.organization_label)
        if asn > 0 and clean_lbl and rec.xpanse_status == "named":
            dao_votes[asn][clean_lbl] += 1
        if pending:
            for s_asn in rec.source_asns:
                if s_asn > 0:
                    xp_statuses_by_asn[s_asn].add(rec.xpanse_status)
                    if clean_lbl and rec.xpanse_status == "named":
                        dao_votes[s_asn][clean_lbl] += 1

        p_info = prefix_origins.get(rec.probe_prefix)
        live_orgs = (
            [int(x) for x in p_info.get("origin_asns", []) if int(x) > 0]
            if isinstance(p_info, dict)
            else [int(x) for x in candidates_map.get(idx, []) if int(x) > 0]
        )
        if record_asn_drift(rec, live_orgs):
            drift_count_by_asn[asn] += 1
            xp_txt = ",".join(f"AS{s}" for s in rec.source_asns[:3])
            lv_txt = ",".join(f"AS{l}" for l in live_orgs[:3])
            ex = f"Xpanse {xp_txt} → Live {lv_txt}"
            if ex not in drift_notes_by_asn[asn]:
                drift_notes_by_asn[asn].append(ex)

    xpanse_state_by_asn: dict[int, str] = {}
    for asn in root_asns:
        xpanse_state_by_asn[asn] = _asn_xpanse_state_from_statuses(xp_statuses_by_asn.get(asn, set()), xpanse_was_run)

    # CRITICAL: External non-Xpanse ASNs (`not_in_xpanse`, e.g. 104.28.251.192 on AS13335)
    # are NOT confirmed DODIN/DAO ASNs and must NEVER be flagged as `★ DAO PEER`!
    confirmed_dao_asns = {
        a for a in real_root_asns
        if xpanse_state_by_asn.get(a) in {"dao", "xpanse_unknown"}
    }

    ext_root_touches: dict[int, set[int]] = defaultdict(set)
    ext_power_sum: dict[int, int] = defaultdict(int)
    for r_asn in real_root_asns:
        for nb in neighbors_by_asn.get(str(r_asn), []):
            nb_asn = int(nb["asn"])
            if nb_asn not in real_root_asns and nb_asn > 0:
                ext_root_touches[nb_asn].add(r_asn)
                ext_power_sum[nb_asn] += int(nb.get("power", 1))

    bridge_candidates = sorted(
        (a for a, roots in ext_root_touches.items() if len(roots) >= 2),
        key=lambda a: (len(ext_root_touches[a]), ext_power_sum[a]),
        reverse=True,
    )
    auto_bridge_asns = set(bridge_candidates[:MAX_AUTO_BRIDGES])

    active_pinned = {a for a in pinned if a > 0 and a not in root_asns and a not in auto_bridge_asns}
    visible_asns = sorted(root_asns | auto_bridge_asns | active_pinned)
    visible_set = set(visible_asns)

    dao_by_asn: dict[int, str] = {}
    for asn, counts in dao_votes.items():
        winner_label, _ = next(iter(sorted(counts.items(), key=_vote_sort_key)))
        dao_by_asn[asn] = winner_label

    metrics: dict[int, dict[str, int]] = defaultdict(
        lambda: {"records": 0, "ranges": 0, "ip_count": 0, "active_responsive_ip_count": 0}
    )
    for rec, asn in zip(records, assigned):
        m = metrics[asn]
        m["records"] += 1
        m["ranges"] += 1 if rec.is_range else 0
        m["ip_count"] += rec.ip_count
        m["active_responsive_ip_count"] += rec.active_responsive_ip_count or 0

    all_edges = observation.get("all_edges") or observation.get("edges") or []
    visible_edges: list[dict[str, Any]] = []
    direct_dao_pairs: set[tuple[int, int]] = set()
    transit_dao_pairs: set[tuple[int, int]] = set()
    transit_count_by_asn: Counter[int] = Counter()

    for e in all_edges:
        ea, eb = int(e["a"]), int(e["b"])
        if ea not in visible_set or eb not in visible_set:
            continue
        pair = (min(ea, eb), max(ea, eb))
        raw_tier = str(e.get("tier", ""))
        both_confirmed_dao = (ea in confirmed_dao_asns) and (eb in confirmed_dao_asns)

        if raw_tier == "dao-transit":
            if not both_confirmed_dao or pair in direct_dao_pairs:
                continue
            transit_dao_pairs.add(pair)
            transit_count_by_asn[ea] += 1
            transit_count_by_asn[eb] += 1
            visible_edges.append({**e, "tier": "dao-transit"})
        elif both_confirmed_dao:
            direct_dao_pairs.add(pair)
            visible_edges.append({
                **e,
                "tier": "dao-direct",
                "hop_count": 1,
                "path_text": f"AS{ea} ↔ AS{eb}",
            })
        else:
            visible_edges.append({**e, "tier": "external", "hop_count": 1, "path_text": ""})

    shared_bridge_map = _compute_shared_bridge_daos(confirmed_dao_asns, neighbors_by_asn)
    bridge_dao_count_by_asn: Counter[int] = Counter()
    for da, peers_dict in shared_bridge_map.items():
        for db in peers_dict:
            pair = (min(da, db), max(da, db))
            if pair not in direct_dao_pairs and pair not in transit_dao_pairs:
                bridge_dao_count_by_asn[da] += 1

    roles: dict[int, str] = {}
    for asn in visible_asns:
        roles[asn] = "root" if asn in root_asns else ("bridge" if asn in auto_bridge_asns else "pinned")

    org_members: dict[str, list[int]] = defaultdict(list)
    org_meta: dict[str, tuple[str, str, str]] = {}
    asn_rows: list[dict[str, Any]] = []
    org_id_by_asn: dict[int, str] = {}

    for asn in visible_asns:
        role = roles[asn]
        asn_name, caida_label = _resolve_caida_label(asn, caida, ripe_holders)

        if role == "root":
            xp_st = xpanse_state_by_asn.get(asn, "unchecked")
            if xp_st == "dao":
                dao_org = dao_by_asn.get(asn, "DAO")
                primary_org = dao_org
                org_id = "dao-" + _slug(dao_org, f"asn-{asn}")
                color = _color_for_key(org_id)
                org_source = "dao"
                dao_rec = True
                group_title = primary_org
            elif xp_st == "xpanse_unknown":
                dao_org = "Unknown (In Xpanse)"
                primary_org = "In Xpanse · DAO Unknown"
                org_id = "xpanse-unknown-dao"
                color = XPANSE_UNKNOWN_COLOR
                org_source = "xpanse"
                dao_rec = True
                group_title = "In Xpanse (DAO Tagged Unknown)"
            elif xp_st == "not_in_xpanse":
                dao_org = "Not in Xpanse (checked scope)"
                primary_org = "Not in Xpanse (checked scope)"
                org_id = "not-in-xpanse"
                color = NOT_IN_XPANSE_COLOR
                org_source = "external"
                dao_rec = False
                group_title = "Not in Xpanse (checked scope)"
            elif xp_st == "xpanse_owned_range_miss":
                dao_org = "Not found in Xpanse"
                primary_org = "Not found in Xpanse"
                org_id = "xpanse-owned-range-miss"
                color = NOT_IN_XPANSE_COLOR
                org_source = "local"
                dao_rec = False
                group_title = primary_org
            elif xp_st == "xpanse_incomplete":
                dao_org = "Xpanse lookup incomplete"
                primary_org = "Xpanse lookup incomplete"
                org_id = "xpanse-lookup-incomplete"
                color = "#909FAA"
                org_source = "local"
                dao_rec = False
                group_title = primary_org
            else:
                dao_org = "Not checked"
                primary_org = "Uploaded IPs (not checked)"
                org_id = "unchecked-upload"
                color = UNCHECKED_COLOR
                org_source = "local"
                dao_rec = False
                group_title = primary_org
        elif role == "bridge":
            xp_st = "external_peer"
            dao_org = ""
            clean_c, *_ = caida_label.split("[")
            primary_org = clean_c.strip() if "not loaded" not in clean_c.lower() else "External BGP Bridge"
            org_id = "external-bgp-peers"
            color = EXTERNAL_PEER_COLOR
            org_source = "caida"
            dao_rec = False
            group_title = "External BGP Shared Bridges"
        else:
            xp_st = "external_peer"
            dao_org = ""
            clean_c, *_ = caida_label.split("[")
            primary_org = clean_c.strip() if "not loaded" not in clean_c.lower() else f"External Peer AS{asn}"
            org_id = "pinned-external-peers"
            color = PINNED_EXTERNAL_COLOR
            org_source = "caida"
            dao_rec = False
            group_title = "Pinned External BGP Peers"

        org_members[org_id].append(asn)
        if org_id not in org_meta:
            org_meta[org_id] = (group_title, color, org_source)
        org_id_by_asn[asn] = org_id

        all_nbs = [] if is_unresolved_asn(asn) else neighbors_by_asn.get(str(asn), [])
        dao_nb_cnt = len({int(nb["asn"]) for nb in all_nbs if int(nb["asn"]) in confirmed_dao_asns})
        mapped_nbs = len({int(nb["asn"]) for nb in all_nbs if int(nb["asn"]) in visible_set})
        d_notes = " · ".join(drift_notes_by_asn.get(asn, [])[:2])

        asn_rows.append({
            "asn": asn,
            "role": role,
            "dao_recognized": dao_rec,
            "xpanse_state": xp_st,
            "organization_id": org_id,
            "organization": primary_org,
            "dao_organization": dao_org,
            "caida_organization": caida_label,
            "asn_name": asn_name,
            "neighbor_count": len(all_nbs),
            "dao_neighbor_count": dao_nb_cnt,
            "transit_dao_count": transit_count_by_asn.get(asn, 0),
            "bridge_dao_count": bridge_dao_count_by_asn.get(asn, 0),
            "asn_drift_count": drift_count_by_asn.get(asn, 0),
            "asn_drift_note": d_notes,
            "mapped_neighbor_count": mapped_nbs,
            "color": color,
            "position": [0.0, 0.0, 0.0],
            "inventory": metrics[asn],
        })

    all_node_ids = [row["asn"] for row in asn_rows]
    coords = _orbital_constellation_positions(all_node_ids, roles, org_id_by_asn, visible_edges)
    for row in asn_rows:
        row["position"] = coords.get(row["asn"], [0.0, 0.0, 0.0])

    organizations: list[dict[str, Any]] = []
    for oid, members in org_members.items():
        o_name, o_color, o_src = org_meta[oid]
        organizations.append({
            "id": oid,
            "name": o_name,
            "color": o_color,
            "source": o_src,
            "members": members,
        })

    # CRITICAL FIX: When Xpanse has run (`xpanse_was_run == True`), ONLY create
    # Environments & Devices for hosts GENUINELY discovered in Xpanse (`discovered_hosts`)!
    # Never create fake CDN/AWS/On-Prem environments for external IPs like 104.28.251.192!
    environments: list[dict[str, Any]] = []
    devices: list[dict[str, Any]] = []
    color_by_asn = {r["asn"]: r["color"] for r in asn_rows}
    org_name_by_asn = {r["asn"]: r["organization"] for r in asn_rows}

    discovered_hosts = (xpanse_enrichment or {}).get("discovered_hosts") or []
    if xpanse_was_run:
        if discovered_hosts:
            env_map: dict[tuple[int, str, str], dict[str, Any]] = {}
            env_counts_per_asn: Counter[int] = Counter()
            for idx, h in enumerate(discovered_hosts[:MAX_BROWSER_DEVICE_RECORDS]):
                r_idx = int(h.get("record_idx", 0))
                if not (0 <= r_idx < len(assigned)):
                    continue
                asn = next(iter(assigned[r_idx:]))
                if asn not in visible_set:
                    continue
                prov = str(h.get("provider") or "onprem").lower()
                if prov in {"unobserved", "", "onprem"}:
                    if asn in {8987, 16509, 14618}:
                        prov = "aws"
                    elif asn in {8075, 8068, 8069}:
                        prov = "azure"
                    elif asn in {15169, 396982}:
                        prov = "gcp"
                    elif asn == 31898:
                        prov = "oci"
                    elif asn in {13335, 20940, 54113}:
                        prov = "cdn"
                    else:
                        prov = "onprem"
                raw_reg = str(h.get("region") or "")
                raw_geo = str(h.get("geo_code") or raw_reg)
                reg, orb_lbl = resolve_environment_region_and_label(
                    provider=prov,
                    explicit_cloud_region=raw_reg,
                    geo_code=raw_geo,
                    ip_str=str(h.get("ip") or ""),
                    asn=asn,
                )
                ekey = (asn, prov, orb_lbl)
                if ekey not in env_map:
                    slot = env_counts_per_asn[asn]
                    env_counts_per_asn[asn] += 1
                    eid = _slug(f"env-{asn}-{orb_lbl}", f"env-{len(env_map)}")
                    env_map[ekey] = {
                        "id": eid,
                        "asn": asn,
                        "provider": prov,
                        "region": reg,
                        "label": orb_lbl,
                        "orbit_angle": round(-math.pi / 2 + (slot % 8) * (math.pi / 4.0) + 0.12, 4),
                        "orbit_radius": 88.0 + (slot // 8) * 34.0,
                    }
                env_obj = env_map[ekey]
                rec_ref = next(iter(records[r_idx:]))
                devices.append({
                    "id": f"xdev-{idx + 1:05d}",
                    "hostname": str(h.get("hostname") or h["ip"])[:120],
                    "ip": str(h["ip"]),
                    "prefix": rec_ref.probe_prefix,
                    "device_type": str(h.get("device_type")) if h.get("device_type") in {"router", "firewall", "server"} else "server",
                    "asn": asn,
                    "asn_color": color_by_asn.get(asn, "#7EBCB0"),
                    "organization_id": org_id_by_asn[asn],
                    "organization": org_name_by_asn.get(asn, "Unassigned"),
                    "environment_id": env_obj["id"],
                    "provider": prov,
                    "region": reg,
                    "interface": str(h.get("interface") or "Xpanse Asset")[:120],
                    "details": h.get("details") if isinstance(h.get("details"), dict) else {},
                })
            environments = list(env_map.values())
    elif not any(r.is_range for r in records) and all(r.xpanse_status == "named" for r in records) and len(records) <= MAX_BROWSER_DEVICE_RECORDS:
        # Only build offline compact device orbits when explicit named compact device CSV/JSON was loaded
        env_map = {}
        env_counts_per_asn = Counter()
        for idx, (rec, asn) in enumerate(zip(records, assigned)):
            prov = rec.environment_provider
            reg, orb_lbl = resolve_environment_region_and_label(
                provider=prov, explicit_cloud_region=rec.cloud_region, ip_str=rec.network, asn=asn
            )
            ekey = (asn, prov, orb_lbl)
            if ekey not in env_map:
                slot = env_counts_per_asn[asn]
                env_counts_per_asn[asn] += 1
                eid = _slug(f"env-{asn}-{orb_lbl}", f"env-{len(env_map)}")
                env_map[ekey] = {
                    "id": eid,
                    "asn": asn,
                    "provider": prov,
                    "region": reg,
                    "label": orb_lbl,
                    "orbit_angle": round(-math.pi / 2 + (slot % 6) * (math.pi / 3.0) + 0.1, 4),
                    "orbit_radius": 84.0,
                }
            env_obj = env_map[ekey]
            ip_part, *_ = rec.network.split("/")
            devices.append({
                "id": f"dev-{idx + 1:05d}",
                "hostname": rec.hostname,
                "ip": ip_part,
                "prefix": rec.probe_prefix,
                "device_type": rec.device_type,
                "asn": asn,
                "asn_color": color_by_asn.get(asn, "#7EBCB0"),
                "organization_id": org_id_by_asn[asn],
                "organization": org_name_by_asn.get(asn, "Unassigned"),
                "environment_id": env_obj["id"],
                "provider": prov,
                "region": reg,
                "interface": rec.interface,
            })
        environments = list(env_map.values())

    aggregate_mode = len(environments) == 0
    ext_non_xpanse_cnt = sum(1 for a in root_asns if xpanse_state_by_asn.get(a) == "not_in_xpanse")
    unk_xpanse_cnt = sum(1 for a in root_asns if xpanse_state_by_asn.get(a) == "xpanse_unknown")
    total_drifts = sum(drift_count_by_asn.values())

    prov_meta = dict(observation.get("provenance", {}))
    prov_meta["presentation_mode"] = "aggregate-first" if aggregate_mode else "device-orbital"
    prov_meta["stored_inventory_records"] = len(records)
    prov_meta["root_asn_count"] = len(confirmed_dao_asns)
    prov_meta["not_in_xpanse_asns"] = ext_non_xpanse_cnt
    prov_meta["bridge_asn_count"] = len(auto_bridge_asns)

    notes: list[str] = []
    if unk_xpanse_cnt:
        notes.append(f"{unk_xpanse_cnt} Unknown-DAO in Xpanse")
    if ext_non_xpanse_cnt:
        notes.append(f"⚠ {ext_non_xpanse_cnt} NOT in Xpanse")
    if total_drifts:
        notes.append(f"⚡ {total_drifts} ASN drift(s)")
    note_str = f" · {' · '.join(notes)}" if notes else ""

    if pending:
        coverage = f"{len(records):,} local entry(s) loaded · Run 2a. Enrich Xpanse + RIPE to verify DODIN vs External"
    else:
        coverage = (
            f"Verified · {len(confirmed_dao_asns)} DODIN/Xpanse ASN(s) "
            f"({len(direct_dao_pairs)} direct + {len(transit_dao_pairs)} transit links){note_str}"
        )

    return {
        "meta": {
            "title": "BiGPerm",
            "version": version,
            "mode": "Xpanse + RIPE RIS" if xpanse_was_run and not pending else ("Loaded entries" if pending else "RIPE RIS live truth"),
            "snapshot": str(prov_meta.get("retrieved_at", "Local session")),
            "coverage": coverage,
            "provenance": prov_meta,
        },
        "organizations": organizations,
        "asns": asn_rows,
        "environments": environments,
        "edges": visible_edges,
        "devices": devices,
    }


def inventory_details(
    records: list[InventoryRecord],
    observation: dict[str, Any],
    asn: int,
    offset: int = 0,
    limit: int = 25,
    *,
    xpanse_enrichment: dict[str, Any] | None = None,
) -> dict[str, Any]:
    assigned = inventory_assignments(records, observation)
    prefix_origins: dict[str, Any] = observation.get("prefix_origins", {})
    candidates_map = {int(k): v for k, v in observation.get("candidates", {}).items() if str(k).isdigit()}
    safe_offset = max(0, int(offset))
    safe_limit = max(1, min(100, int(limit)))

    hosts_by_rec: dict[int, list[dict[str, Any]]] = defaultdict(list)
    discovered_hosts = (xpanse_enrichment or {}).get("discovered_hosts") or []
    for h_idx, h in enumerate(discovered_hosts[:MAX_BROWSER_DEVICE_RECORDS]):
        r_idx = int(h.get("record_idx", -1))
        if 0 <= r_idx < len(assigned):
            hosts_by_rec[r_idx].append({
                "id": f"xdev-{h_idx + 1:05d}",
                "ip": str(h.get("ip", "")),
                "hostname": str(h.get("hostname") or h.get("ip", "")),
                "device_type": str(h.get("device_type")) if h.get("device_type") in {"router", "firewall", "server"} else "server",
                "environment": str(h.get("env_label") or h.get("provider", "ONPREM")).upper(),
                "interface": str(h.get("interface") or "Xpanse Asset")[:80],
            })

    matching: list[dict[str, Any]] = []
    for rec_idx, (rec, owner_asn) in enumerate(zip(records, assigned)):
        if owner_asn != asn and asn not in rec.source_asns:
            continue
        p_info = prefix_origins.get(rec.probe_prefix)
        live_origins = (
            [int(x) for x in p_info.get("origin_asns", []) if int(x) > 0]
            if isinstance(p_info, dict)
            else [int(x) for x in candidates_map.get(rec_idx, []) if int(x) > 0]
        )
        announced = p_info.get("announced") if isinstance(p_info, dict) else (True if live_origins else None)
        has_drift = record_asn_drift(rec, live_origins)
        disp_net = rec.network if rec.range_end is None else f"{rec.network} - {rec.range_end}"
        matching.append({
            "range": disp_net,
            "probe_prefix": rec.probe_prefix,
            "ip_count": rec.ip_count,
            "active_ips": max(rec.active_responsive_ip_count or 0, len(hosts_by_rec.get(rec_idx, []))),
            "hosts": hosts_by_rec.get(rec_idx, []),
            "dao_organization": ("Not checked" if rec.xpanse_status == "unchecked" else _sanitize_dao_label(rec.organization_label)),
            "xpanse_status": rec.xpanse_status,
            "dao_asns": list(rec.source_asns),
            "ripe_origin_asns": live_origins,
            "ripe_announced": announced,
            "asn_drift": has_drift,
            "business_unit": rec.business_unit,
            "battle_station": rec.battle_station,
        })

    sliced = matching[safe_offset: safe_offset + safe_limit]
    next_off = safe_offset + safe_limit if (safe_offset + safe_limit) < len(matching) else None
    return {
        "asn": asn,
        "total": len(matching),
        "offset": safe_offset,
        "limit": safe_limit,
        "next_offset": next_off,
        "items": sliced,
    }


def _extract_ordered_chain(link: dict[str, Any], selected_asn: int, other_asn: int) -> list[int]:
    raw_chain = link.get("chain_asns")
    if isinstance(raw_chain, list) and len(raw_chain) >= 3:
        nums = [int(x) for x in raw_chain if int(x) > 0]
    else:
        p_txt = str(link.get("path_text") or "")
        nums = [int(m) for m in re.findall(r"AS(\d+)", p_txt) if int(m) > 0]
        if len(nums) < 3:
            vias = [int(v) for v in (link.get("via_asns") or []) if int(v) > 0]
            nums = [selected_asn, *vias, other_asn]

    last_el = next(reversed(nums), 0)
    if last_el == selected_asn:
        nums = list(reversed(nums))
    return nums


def asn_neighbors_drawer(
    asn: int,
    records: list[InventoryRecord],
    observation: dict[str, Any],
    caida: CaidaCache,
    pinned_asns: set[int],
) -> dict[str, Any]:
    if is_unresolved_asn(asn):
        return {
            "asn": asn, "total": 0, "dao_count": 0, "external_count": 0,
            "neighbors": [], "transit_dao_peers": [], "bridge_dao_peers": [],
        }

    assigned = inventory_assignments(records, observation)
    confirmed_dao_asns = {
        owner_a for rec, owner_a in zip(records, assigned)
        if owner_a > 0 and not is_unresolved_asn(owner_a) and rec.xpanse_status in {"named", "unknown_dao"}
    }
    neighbors_by_asn = _normalized_neighbors_map(observation.get("neighbors_by_asn") or {})
    transit_links: list[dict[str, Any]] = observation.get("transit_dao_links") or []
    ripe_holders: dict[str, str] = observation.get("ripe_holders", {})

    ext_touches: dict[int, set[int]] = defaultdict(set)
    for r_asn in confirmed_dao_asns:
        for nb in neighbors_by_asn.get(str(r_asn), []):
            nb_a = int(nb["asn"])
            if nb_a not in confirmed_dao_asns and nb_a > 0:
                ext_touches[nb_a].add(r_asn)
    bridges = {a for a, s in ext_touches.items() if len(s) >= 2}

    dao_by_asn: dict[int, str] = {}
    for rec, owner_asn in zip(records, assigned):
        if owner_asn > 0 and not is_unresolved_asn(owner_asn) and rec.xpanse_status in {"named", "unknown_dao"}:
            if owner_asn not in dao_by_asn and rec.organization_label:
                dao_by_asn[owner_asn] = _sanitize_dao_label(rec.organization_label)

    deduped_list = neighbors_by_asn.get(str(asn), [])
    prioritized = sorted(
        deduped_list,
        key=lambda nb: (0 if int(nb["asn"]) in confirmed_dao_asns else 1, -int(nb.get("power", 1)), int(nb["asn"])),
    )

    direct_dao_set: set[int] = set()
    enriched: list[dict[str, Any]] = []
    for nb in prioritized[:1000]:
        nb_asn = int(nb["asn"])
        asn_name, caida_org = _resolve_caida_label(nb_asn, caida, ripe_holders)
        in_inv = nb_asn in confirmed_dao_asns
        if in_inv:
            direct_dao_set.add(nb_asn)
        is_bridge = nb_asn in bridges
        is_pinned = nb_asn in pinned_asns
        enriched.append({
            "asn": nb_asn,
            "asn_name": asn_name,
            "type": nb.get("type", "peer"),
            "power": int(nb.get("power", 1)),
            "caida_organization": caida_org,
            "dao_organization": dao_by_asn.get(nb_asn, ""),
            "dao_recognized": in_inv,
            "in_inventory": in_inv,
            "is_bridge": is_bridge,
            "pinned": is_pinned,
            "on_map": in_inv or is_bridge or is_pinned,
            "shared_root_count": len(ext_touches.get(nb_asn, ())),
        })

    transit_dao_peers: list[dict[str, Any]] = []
    transit_peer_set: set[int] = set()
    if asn in confirmed_dao_asns:
        for link in transit_links:
            la, lb = int(link["a"]), int(link["b"])
            if asn not in (la, lb):
                continue
            other_asn = lb if la == asn else la
            if other_asn in direct_dao_set or other_asn not in confirmed_dao_asns or other_asn in transit_peer_set:
                continue
            transit_peer_set.add(other_asn)
            _, other_caida = _resolve_caida_label(other_asn, caida, ripe_holders)

            ordered_nums = _extract_ordered_chain(link, asn, other_asn)
            chain_hops: list[dict[str, Any]] = []
            for h_asn in ordered_nums:
                _, h_caida = _resolve_caida_label(h_asn, caida, ripe_holders)
                short_c, *_ = h_caida.split("[")
                chain_hops.append({
                    "asn": h_asn,
                    "org": short_c.strip()[:28],
                    "dao": dao_by_asn.get(h_asn, ""),
                })

            middle_vias = [h["asn"] for h in chain_hops[1:-1]]
            oriented_txt = " → ".join(f"AS{h['asn']}" for h in chain_hops)
            transit_dao_peers.append({
                "asn": other_asn,
                "dao_organization": dao_by_asn.get(other_asn, "DAO"),
                "caida_organization": other_caida,
                "hop_count": max(2, len(chain_hops) - 1),
                "via_asns": middle_vias,
                "chain_hops": chain_hops,
                "path_text": oriented_txt,
                "observations": int(link.get("observations", 1)),
            })

    bridge_dao_peers: list[dict[str, Any]] = []
    if asn in confirmed_dao_asns:
        shared_map = _compute_shared_bridge_daos(confirmed_dao_asns, neighbors_by_asn)
        for other_dao_asn, carrier_list in sorted(shared_map.get(asn, {}).items(), key=_bridge_sort_key):
            if other_dao_asn in direct_dao_set or other_dao_asn in transit_peer_set:
                continue
            _, other_caida = _resolve_caida_label(other_dao_asn, caida, ripe_holders)
            via_labels: list[str] = []
            for c_asn in carrier_list[:4]:
                _, c_caida = _resolve_caida_label(c_asn, caida, ripe_holders)
                short_c, *_ = c_caida.split("[")
                via_labels.append(f"AS{c_asn} ({short_c.strip()[:18]})")
            bridge_dao_peers.append({
                "asn": other_dao_asn,
                "dao_organization": dao_by_asn.get(other_dao_asn, "DAO"),
                "caida_organization": other_caida,
                "via_asns": carrier_list[:6],
                "via_text": ", ".join(via_labels),
            })

    total_dao_all_tiers = len(direct_dao_set) + len(transit_dao_peers) + len(bridge_dao_peers)
    ext_only_cnt = max(0, len(deduped_list) - len(direct_dao_set))

    return {
        "asn": asn,
        "total": len(deduped_list) + len(transit_dao_peers) + len(bridge_dao_peers),
        "dao_count": total_dao_all_tiers,
        "direct_dao_count": len(direct_dao_set),
        "transit_dao_count": len(transit_dao_peers),
        "bridge_dao_count": len(bridge_dao_peers),
        "external_count": ext_only_cnt,
        "neighbors": enriched,
        "transit_dao_peers": transit_dao_peers,
        "bridge_dao_peers": bridge_dao_peers,
    }
