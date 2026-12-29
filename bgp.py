"""
BiGPerm v8.5.0 — Worker 2: RIPE RIS Origin, Deduplicated 1-Hop Peers &
Lightweight Multi-Hop DAO AS_PATH Engine (bgp.py).

UPDATES IN v8.5.0:
  - Deduplicates bidirectional RIPEstat `asn-neighbours` entries (`left` +
    `right` for the same neighbor ASN, such as AS8075 on AS3320) into a single
    `bidirectional` neighbor record with combined sighting power.
  - Fetches WHOIS holder names for all intermediate `via_asns` in Tier-2
    multi-hop paths so unmapped transit hops (like AS721) always have names.
"""
from __future__ import annotations

from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import http.client
import json
import os
from pathlib import Path
import socket
import threading
import time
from typing import Any, Callable
from urllib.parse import urlencode

from inventory import InventoryRecord
from tls_helper import open_public_pai_tls_socket

RIPE_HOST = "stat.ripe.net"
MAX_WORKERS = 8
CACHE_TTL_SECONDS = 86_400
MAX_PREFIX_PROBES_PER_RUN = 160
MAX_PATH_PROBES_PER_RUN = 48

ProgressCallback = Callable[[dict[str, Any]], None]


class BgpError(RuntimeError):
    """Browser-safe exception raised if public BGP retrieval cannot produce data."""

    def __init__(self, code: str, source_statuses: list[dict[str, Any]] | None = None):
        super().__init__(code)
        self.code = code
        self.source_statuses = source_statuses or []


def _uncached_sort_key(item: tuple[int, int, str]) -> tuple[int, int, str]:
    return item


def _edge_power_sort_key(item: tuple[tuple[int, int], int]) -> int:
    _, pwr = item
    return pwr


def deduplicate_neighbor_list(raw_neighbors: list[dict[str, Any]], self_asn: int = 0) -> list[dict[str, Any]]:
    """
    Merge multiple RIPE RIS directional entries (`upstream`, `downstream`, `peer`)
    for the same neighbor ASN into a single deduplicated neighbor record!
    When an ASN appears in both `upstream` and `downstream` directions, labels
    it `bidirectional` and sums sighting `power`.
    """
    merged: dict[int, dict[str, Any]] = {}
    seen_types: dict[int, set[str]] = defaultdict(set)

    for nb in raw_neighbors:
        if not isinstance(nb, dict):
            continue
        nb_asn = nb.get("asn")
        if not isinstance(nb_asn, int) or nb_asn <= 0 or nb_asn == self_asn:
            continue
        raw_t = str(nb.get("type", "peer")).strip().lower()
        if raw_t == "left":
            rel = "upstream"
        elif raw_t == "right":
            rel = "downstream"
        elif raw_t in {"upstream", "downstream", "bidirectional", "peer"}:
            rel = raw_t
        else:
            rel = "peer"

        pwr = max(1, int(nb.get("power", 1)))
        seen_types[nb_asn].add(rel)

        existing = merged.get(nb_asn)
        if existing is None:
            merged[nb_asn] = {"asn": nb_asn, "type": rel, "power": pwr}
        else:
            existing["power"] = int(existing["power"]) + pwr
            t_set = seen_types[nb_asn]
            if "bidirectional" in t_set or ("upstream" in t_set and "downstream" in t_set):
                existing["type"] = "bidirectional"
            elif "upstream" in t_set:
                existing["type"] = "upstream"
            elif "downstream" in t_set:
                existing["type"] = "downstream"

    out = list(merged.values())
    out.sort(key=lambda x: (-int(x["power"]), int(x["asn"])))
    return out


class _ThreadLocalRipeClient:
    """Persistent IPv4-preferred HTTPS keep-alive socket per worker thread."""

    def __init__(self, timeout: int = 15):
        self.timeout = timeout
        self._local = threading.local()
        self._resolved_addr: tuple[int, Any] | None = None
        self._addr_lock = threading.Lock()

    def _get_target_addr(self) -> tuple[int, Any]:
        with self._addr_lock:
            if self._resolved_addr is not None:
                return self._resolved_addr
            for family in (socket.AF_INET, socket.AF_UNSPEC):
                try:
                    infos = socket.getaddrinfo(RIPE_HOST, 443, family, socket.SOCK_STREAM)
                    if infos:
                        af, _, _, _, sockaddr = next(iter(infos))
                        self._resolved_addr = (af, sockaddr)
                        return self._resolved_addr
                except OSError:
                    continue
            raise BgpError("ripe_dns_resolution_failed")

    def _connect(self) -> http.client.HTTPSConnection:
        af, sockaddr = self._get_target_addr()
        tls_sock, tls_ctx = open_public_pai_tls_socket(af, sockaddr, RIPE_HOST, self.timeout)
        conn = http.client.HTTPSConnection(RIPE_HOST, 443, timeout=self.timeout, context=tls_ctx)
        conn.sock = tls_sock
        self._local.conn = conn
        return conn

    def get_json(self, endpoint: str, params: dict[str, str]) -> dict[str, Any]:
        query = urlencode({**params, "sourceapp": "BiGPerm-v844", "data_overload_limit": "ignore"})
        path = f"/data/{endpoint}/data.json?{query}"

        for attempt in range(2):
            conn: http.client.HTTPSConnection | None = getattr(self._local, "conn", None)
            try:
                if conn is None:
                    conn = self._connect()
                conn.request(
                    "GET",
                    path,
                    headers={
                        "Host": RIPE_HOST,
                        "Accept": "application/json",
                        "User-Agent": "BiGPerm/8.5.0",
                        "Connection": "keep-alive",
                    },
                )
                resp = conn.getresponse()
                body = resp.read()
                if resp.status != 200:
                    raise OSError(f"HTTP {resp.status}")
                parsed = json.loads(body.decode("utf-8", errors="replace"))
                if isinstance(parsed, dict) and isinstance(parsed.get("data"), dict):
                    return parsed["data"]
                raise ValueError("Malformed RIPEstat JSON envelope")
            except (OSError, http.client.HTTPException, ValueError):
                try:
                    if conn:
                        conn.close()
                except OSError:
                    pass
                self._local.conn = None
                if attempt == 0:
                    time.sleep(0.35)
                    continue
                raise
        raise OSError("Unreachable")


class BgpRibCache:
    """Granular 24-hour disk cache for RIPE RIS neighbors, prefixes, holders, and AS paths."""

    def __init__(self, data_dir: Path):
        self.directory = data_dir / "bgp_rib_cache"
        self.directory.mkdir(parents=True, exist_ok=True)
        self.store_path = self.directory / "ripestat_v8_cache.json"
        self._lock = threading.Lock()
        self._data: dict[str, dict[str, Any]] = {"asns": {}, "prefixes": {}, "holders": {}, "paths": {}}
        self._loaded = False

    def _ensure_loaded(self) -> None:
        if self._loaded:
            return
        self._loaded = True
        if not self.store_path.exists():
            return
        try:
            raw = json.loads(self.store_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                for bucket in ("asns", "prefixes", "holders", "paths"):
                    if isinstance(raw.get(bucket), dict):
                        self._data[bucket] = raw[bucket]
        except (OSError, ValueError):
            pass

    def get(self, bucket: str, key: str) -> Any | None:
        now = time.time()
        with self._lock:
            self._ensure_loaded()
            entry = self._data.get(bucket, {}).get(key)
            if not isinstance(entry, dict):
                return None
            if now - float(entry.get("ts", 0)) > CACHE_TTL_SECONDS:
                return None
            return entry.get("val")

    def put_many(self, updates: list[tuple[str, str, Any]]) -> None:
        if not updates:
            return
        now = time.time()
        with self._lock:
            self._ensure_loaded()
            for bucket, key, val in updates:
                self._data.setdefault(bucket, {})[key] = {"ts": now, "val": val}
            tmp = self.store_path.with_suffix(".tmp")
            try:
                tmp.write_text(json.dumps(self._data, separators=(",", ":")), encoding="utf-8")
                os.replace(tmp, self.store_path)
            except OSError:
                pass


def _select_prefixes_to_probe(records: list[InventoryRecord], cache: BgpRibCache) -> tuple[list[str], dict[str, Any]]:
    by_prefix: dict[str, tuple[int, int]] = {}
    for rec in records:
        p = rec.probe_prefix
        priority = 1 if len(rec.source_asns) != 1 else 0
        prev_prio, prev_ips = by_prefix.get(p, (0, 0))
        by_prefix[p] = (max(prev_prio, priority), prev_ips + rec.ip_count)

    cached_results: dict[str, Any] = {}
    uncached: list[tuple[int, int, str]] = []
    for prefix, (prio, ips) in by_prefix.items():
        hit = cache.get("prefixes", prefix)
        origins = hit.get("origin_asns") if isinstance(hit, dict) else None
        # Legacy empty entries are misses, not evidence that a route is absent.
        if (isinstance(origins, list) and origins
                and all(type(asn) is int and 0 < asn <= 0xFFFFFFFF for asn in origins)):
            cached_results[prefix] = hit
        else:
            uncached.append((prio, ips, prefix))

    uncached.sort(key=_uncached_sort_key, reverse=True)
    to_fetch = [pfx for _, _, pfx in uncached[:MAX_PREFIX_PROBES_PER_RUN]]
    return to_fetch, cached_results


def _dedup_as_path(raw_path: Any) -> list[int]:
    if not isinstance(raw_path, list):
        return []
    out: list[int] = []
    for tok in raw_path:
        if isinstance(tok, int) and tok > 0:
            last_val = next(reversed(out), 0)
            if last_val != tok:
                out.append(tok)
        elif isinstance(tok, str) and tok.isdigit():
            val = int(tok)
            last_val = next(reversed(out), 0)
            if val > 0 and last_val != val:
                out.append(val)
    return out


def extract_multi_hop_dao_transits(
    paths_by_prefix: dict[str, list[list[int]]],
    dao_asns: set[int],
    direct_pairs: set[tuple[int, int]],
) -> list[dict[str, Any]]:
    """
    Extract shortest observed multi-hop `AS_PATH` chains connecting any two
    uploaded DAO ASNs (`chain_asns`: full ordered list of ASNs along the route).
    """
    if len(dao_asns) < 2:
        return []

    best_path_by_pair: dict[tuple[int, int], list[int]] = {}
    sightings_by_pair: dict[tuple[int, int], int] = defaultdict(int)

    for pfx_paths in paths_by_prefix.values():
        for raw_p in pfx_paths:
            clean_p = _dedup_as_path(raw_p)
            if len(clean_p) < 3:
                continue
            hits = [(idx, a) for idx, a in enumerate(clean_p) if a in dao_asns]
            if len(hits) < 2:
                continue
            for i_pos, (idx_a, asn_a) in enumerate(hits):
                for idx_b, asn_b in hits[i_pos + 1:]:
                    if asn_a == asn_b:
                        continue
                    pair = (min(asn_a, asn_b), max(asn_a, asn_b))
                    if pair in direct_pairs:
                        continue
                    chain = clean_p[idx_a: idx_b + 1]
                    if len(chain) < 3:
                        continue
                    sightings_by_pair[pair] += 1
                    prev_chain = best_path_by_pair.get(pair)
                    if prev_chain is None or len(chain) < len(prev_chain):
                        best_path_by_pair[pair] = chain

    results: list[dict[str, Any]] = []
    for pair, chain in best_path_by_pair.items():
        first_asn, *middle_and_last = chain
        *middle_asns, last_asn = middle_and_last
        hops = len(chain) - 1
        path_str = " → ".join(f"AS{x}" for x in chain)
        pair_a, pair_b = pair
        results.append({
            "a": pair_a,
            "b": pair_b,
            "tier": "dao-transit",
            "hop_count": hops,
            "upstream_asn": first_asn,
            "downstream_asn": last_asn,
            "via_asns": middle_asns,
            "chain_asns": chain,
            "path_text": path_str,
            "observations": sightings_by_pair[pair],
            "relationship": f"DAO {hops}-hop AS_PATH",
            "evidence": f"RIPE RIS bgp-state ({path_str})",
        })

    results.sort(key=lambda r: (int(r["hop_count"]), -int(r["observations"])))
    return results


def observe(
    records: list[InventoryRecord],
    *,
    hops: int = 1,
    cache: BgpRibCache,
    verify_prefixes: bool = True,
    use_bgpreader: bool = False,
    caida_has_asn: Callable[[int], bool] | None = None,
    progress: ProgressCallback | None = None,
    refresh_neighbors: bool = False,
) -> dict[str, Any]:
    client = _ThreadLocalRipeClient(timeout=15)
    prefix_origins: dict[str, dict[str, Any]] = {}
    cache_updates: list[tuple[str, str, Any]] = []
    errors = 0

    def emit(stage: str, done: int, total: int, detail: str) -> None:
        if progress:
            progress({
                "project": "ripe-ris",
                "collector": "stat.ripe.net (rrc00-rrc26)",
                "state": stage,
                "completed": done,
                "total": max(total, 1),
                "progress_text": detail,
            })

    if verify_prefixes:
        to_probe, cached_prefixes = _select_prefixes_to_probe(records, cache)
        prefix_origins.update(cached_prefixes)
        if to_probe:
            emit("running", 0, len(to_probe), f"RIPE RIS origin check: 0 / {len(to_probe)} blocks")
            with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
                fut_map = {
                    pool.submit(client.get_json, "prefix-overview", {"resource": pfx}): pfx
                    for pfx in to_probe
                }
                done_cnt = 0
                for fut in as_completed(fut_map):
                    pfx = fut_map[fut]
                    done_cnt += 1
                    try:
                        data = fut.result()
                        asns_list: list[int] = []
                        holders: dict[str, str] = {}
                        for item in data.get("asns", []):
                            a_num = item.get("asn") if isinstance(item, dict) else None
                            if type(a_num) is int and 0 < a_num <= 0xFFFFFFFF:
                                asns_list.append(a_num)
                                if item.get("holder"):
                                    holders[str(a_num)] = str(item["holder"])[:200]
                        entry = {
                            "announced": bool(data.get("announced", False)),
                            "origin_asns": sorted(set(asns_list)),
                            "queried_prefix": str(data.get("resource", pfx)),
                            "holders": holders,
                        }
                        prefix_origins[pfx] = entry
                        # Keep unresolved results visible to this run, but do not
                        # write them as reusable 24-hour cache entries. A successful
                        # retry replaces a legacy empty entry at the same key.
                        if entry["origin_asns"]:
                            cache_updates.append(("prefixes", pfx, entry))
                        for a_str, h_name in holders.items():
                            cache_updates.append(("holders", a_str, h_name))
                    except Exception:
                        errors += 1
                    if done_cnt % 4 == 0 or done_cnt == len(to_probe):
                        emit("running", done_cnt, len(to_probe), f"RIPE RIS origin check: {done_cnt} / {len(to_probe)} blocks")
            cache.put_many(cache_updates)
            cache_updates.clear()

    candidates_by_index: dict[str, list[int]] = {}
    live_discovered_roots: set[int] = set()
    rep_prefix_by_asn: dict[int, str] = {}
    for idx, rec in enumerate(records):
        p_info = prefix_origins.get(rec.probe_prefix)
        if p_info and p_info.get("origin_asns"):
            origins = [int(x) for x in p_info["origin_asns"] if int(x) > 0]
            if origins:
                candidates_by_index[str(idx)] = origins
                live_discovered_roots.update(origins)
                q_pfx = str(p_info.get("queried_prefix") or rec.probe_prefix)
                first_orig = next(iter(origins))
                rep_prefix_by_asn.setdefault(first_orig, q_pfx)

    root_asns: set[int] = {
        a for rec in records for a in (
            (rec.asn_override,) if rec.asn_override else rec.source_asns
        ) if a and a > 0
    } | live_discovered_roots

    if not root_asns:
        raise BgpError("no_resolvable_asns_in_inventory")

    # Query & Deduplicate Immediate 1-Hop RIPE RIS Neighbors
    neighbors_by_asn: dict[int, list[dict[str, Any]]] = {}
    uncached_asns: list[int] = []
    for asn in sorted(root_asns):
        # A manual refresh bypasses cached neighbors, not cached origin,
        # holder, or AS-path data. Legacy empty lists cannot tell us
        # whether a valid response was empty or a response was unusable.
        cached_nb = None if refresh_neighbors else cache.get("asns", str(asn))
        cached_peers = deduplicate_neighbor_list(cached_nb, self_asn=asn) if isinstance(cached_nb, list) else []
        if cached_peers:
            neighbors_by_asn[asn] = cached_peers
        else:
            uncached_asns.append(asn)

    if uncached_asns:
        emit("running", 0, len(uncached_asns), f"RIPE RIS 1-hop peers: 0 / {len(uncached_asns)} ASNs")
        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
            fut_map = {
                pool.submit(client.get_json, "asn-neighbours", {"resource": f"AS{asn}"}): asn
                for asn in uncached_asns
            }
            done_cnt = 0
            for fut in as_completed(fut_map):
                asn = fut_map[fut]
                done_cnt += 1
                try:
                    data = fut.result()
                    raw_nbs = data.get("neighbours")
                    if not isinstance(raw_nbs, list):
                        raise ValueError("RIPE RIS response missing a usable neighbours list")
                    deduped = deduplicate_neighbor_list(raw_nbs, self_asn=asn)
                    if raw_nbs and not deduped:
                        raise ValueError("RIPE RIS neighbour rows could not be used")
                    neighbors_by_asn[asn] = deduped
                    # An explicitly empty list is a valid result for this
                    # run. Do not reuse it for 24 hours as evidence. Write
                    # a cache-miss marker to supersede any old peers.
                    cache_updates.append(("asns", str(asn), deduped or None))
                except Exception:
                    errors += 1
                if done_cnt % 2 == 0 or done_cnt == len(uncached_asns):
                    emit("running", done_cnt, len(uncached_asns), f"RIPE RIS 1-hop peers: {done_cnt} / {len(uncached_asns)} ASNs")
        cache.put_many(cache_updates)
        cache_updates.clear()

    if not neighbors_by_asn and not prefix_origins:
        raise BgpError("no_usable_public_rib_observations", [
            {"project": "ripe-ris", "collector": "stat.ripe.net", "state": "source_retrieval_failed"}
        ])

    # Lightweight Multi-Hop DAO AS_PATH Check (`rrcs=0,11`)
    paths_by_prefix: dict[str, list[list[int]]] = {}
    rep_prefixes = list(rep_prefix_by_asn.values())[:MAX_PATH_PROBES_PER_RUN]
    if len(root_asns) >= 2 and rep_prefixes:
        uncached_path_pfxs: list[str] = []
        for pfx in rep_prefixes:
            c_paths = cache.get("paths", pfx)
            if isinstance(c_paths, list):
                paths_by_prefix[pfx] = c_paths
            else:
                uncached_path_pfxs.append(pfx)

        if uncached_path_pfxs:
            batches = [uncached_path_pfxs[i: i + 4] for i in range(0, len(uncached_path_pfxs), 4)]
            emit("running", 0, len(batches), f"RIPE RIS multi-hop DAO check: 0 / {len(batches)}")
            with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
                fut_map = {
                    pool.submit(
                        client.get_json,
                        "bgp-state",
                        {"resource": ",".join(b), "rrcs": "0,11"},
                    ): b
                    for b in batches
                }
                b_done = 0
                for fut in as_completed(fut_map):
                    batch_pfxs = fut_map[fut]
                    b_done += 1
                    try:
                        data = fut.result()
                        grouped: dict[str, list[list[int]]] = {bp: [] for bp in batch_pfxs}
                        for route in data.get("bgp_state") or []:
                            if not isinstance(route, dict):
                                continue
                            dedup = _dedup_as_path(route.get("path"))
                            if len(dedup) < 2:
                                continue
                            tgt = str(route.get("target_prefix") or "")
                            bucket_key = tgt if tgt in grouped else next(iter(batch_pfxs))
                            if dedup not in grouped[bucket_key] and len(grouped[bucket_key]) < 30:
                                grouped[bucket_key].append(dedup)
                        for bp, p_list in grouped.items():
                            paths_by_prefix[bp] = p_list
                            cache_updates.append(("paths", bp, p_list))
                    except Exception:
                        pass
                    emit("running", b_done, len(batches), f"RIPE RIS multi-hop DAO check: {b_done} / {len(batches)}")
            cache.put_many(cache_updates)
            cache_updates.clear()

    pair_power: dict[tuple[int, int], int] = defaultdict(int)
    pair_rel: dict[tuple[int, int], str] = {}
    for src_asn, nbs in neighbors_by_asn.items():
        for nb in nbs:
            dst_asn = int(nb["asn"])
            if src_asn == dst_asn:
                continue
            edge_pair = (min(src_asn, dst_asn), max(src_asn, dst_asn))
            pair_power[edge_pair] = max(pair_power[edge_pair], int(nb["power"]))
            pair_rel[edge_pair] = f"RIPE RIS {nb['type']}"

    direct_dao_pairs = {
        (a_n, b_n) for (a_n, b_n) in pair_power.keys()
        if a_n in root_asns and b_n in root_asns
    }
    transit_dao_links = extract_multi_hop_dao_transits(paths_by_prefix, root_asns, direct_dao_pairs)

    ext_counts: dict[int, int] = defaultdict(int)
    for r_asn in root_asns:
        for nb in neighbors_by_asn.get(r_asn, []):
            if nb["asn"] not in root_asns:
                ext_counts[nb["asn"]] += 1
    bridge_asns = {a for a, cnt in ext_counts.items() if cnt >= 2}
    transit_mid_asns = {int(m) for link in transit_dao_links for m in link.get("via_asns", [])}

    holder_targets = sorted(root_asns | bridge_asns | transit_mid_asns)[:180]
    ripe_holders: dict[str, str] = {}
    missing_holders: list[int] = []
    for a in holder_targets:
        if caida_has_asn is not None and caida_has_asn(a):
            continue  # Skip slow RIPE WHOIS HTTP call — CAIDA already has this ASN in RAM!
        h = cache.get("holders", str(a))
        if isinstance(h, str) and h:
            ripe_holders[str(a)] = h
        else:
            missing_holders.append(a)

    if missing_holders[:50]:
        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
            futs = {pool.submit(client.get_json, "as-overview", {"resource": f"AS{a}"}): a for a in missing_holders[:50]}
            for fut in as_completed(futs):
                a = futs[fut]
                try:
                    h_name = str(fut.result().get("holder") or "").strip()[:200]
                    if h_name:
                        ripe_holders[str(a)] = h_name
                        cache_updates.append(("holders", str(a), h_name))
                except Exception:
                    pass
        cache.put_many(cache_updates)

    all_edges: list[dict[str, Any]] = []
    for (edge_a, edge_b), pwr in sorted(pair_power.items(), key=_edge_power_sort_key, reverse=True):
        is_both_dao = edge_a in root_asns and edge_b in root_asns
        all_edges.append({
            "a": edge_a,
            "b": edge_b,
            "tier": "dao-direct" if is_both_dao else "external",
            "hop_count": 1,
            "path_text": f"AS{edge_a} ↔ AS{edge_b}" if is_both_dao else "",
            "observations": pwr,
            "relationship": pair_rel.get((edge_a, edge_b), "observed-as-path"),
            "evidence": f"RIPE RIS rrc00-rrc26 ({pwr} sightings)",
        })

    all_edges.extend(transit_dao_links)
    coverage = "bounded" if errors else ("complete" if all_edges else "no_peers")

    source_statuses = [{
        "project": "ripe-ris",
        "collector": "stat.ripe.net (rrc00-rrc26 + rrc00/11 paths)",
        "state": "complete" if errors == 0 else "complete_bounded",
    }]

    return {
        "candidates": candidates_by_index,
        "prefix_origins": prefix_origins,
        "neighbors_by_asn": {str(k): v for k, v in neighbors_by_asn.items()},
        "transit_dao_links": transit_dao_links,
        "ripe_holders": ripe_holders,
        "all_edges": all_edges,
        "edges": all_edges,
        "provenance": {
            "retrieved_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "source_coverage": coverage,
            "live_neighbor_queries": len(uncached_asns),
            "hop_depth": 1,
            "queried_root_asns": len(root_asns),
            "probed_prefixes": len(prefix_origins),
            "bridge_transit_asns": len(bridge_asns),
            "transit_dao_pairs": len(transit_dao_links),
            "total_observed_pairs": len(all_edges),
            "source_statuses": source_statuses,
        },
    }
