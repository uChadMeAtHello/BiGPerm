"""
BiGPerm v8.5.0 — High-Concurrency Orchestrator (orchestrator.py).

SPEEDUP IN v8.5.0:
  - Executes Cortex Xpanse enrichment AND RIPE RIS BGP observation IN PARALLEL
    simultaneously during `2a. Enrich Xpanse + RIPE` instead of waiting for
    Xpanse to finish before starting RIPE RIS!
  - Passes `caida_has_asn` into `observe()` so `bgp.py` skips up to 50 redundant
    `stat.ripe.net` WHOIS lookups whenever CAIDA already knows the ASN!
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from hashlib import sha256
from loaded_ips import enrichment_summary, panel_page
from job_progress import describe_job
import json
from pathlib import Path
import threading
from typing import Any

from bgp import BgpError, BgpRibCache, observe
from caida import CaidaCache, CaidaError
from inventory import InventoryRecord, inventory_summary, parse_inventory
from real_topology import (
    asn_neighbors_drawer,
    build_real_topology,
    empty_topology,
    inventory_details,
)
from schemas import ValidationError, validate_topology
from topology_data import build_demo_neighbors, build_demo_ranges, build_topology
from xpanse_client import XpanseApiError, XpanseManager


def _empty_observation() -> dict[str, Any]:
    return {
        "candidates": {},
        "prefix_origins": {},
        "neighbors_by_asn": {},
        "transit_dao_links": [],
        "ripe_holders": {},
        "all_edges": [],
        "edges": [],
        "provenance": {"retrieved_at": "Inventory loaded (pending RIPE RIS)", "source_coverage": "pending"},
    }


def _inventory_fingerprint(records: list[InventoryRecord]) -> str:
    h = sha256()
    for r in records:
        h.update(f"{r.network}|{r.range_end}|{r.probe_prefix}|{r.source_asns}|{r.organization_label}\n".encode("utf-8"))
    return h.hexdigest()[:24]


class BiGPermOrchestrator:
    """Central Manager coordinating workers, snapshot caches, and parallel Xpanse+RIPE fusion."""

    def __init__(self, data_dir: Path, version: str = "8.5.0", *, auto_warm_caida: bool = True):
        self.version = version
        self.data_dir = data_dir
        self.snapshots_dir = data_dir / "obs_snapshots"
        self.snapshots_dir.mkdir(parents=True, exist_ok=True)

        self.caida_cache = CaidaCache(data_dir)
        self.bgp_cache = BgpRibCache(data_dir)
        self.xpanse = XpanseManager(data_dir)

        self._lock = threading.Lock()
        self.records: list[InventoryRecord] = []
        self._loaded_ip_generation = 0
        self.inventory_hash: str = ""
        self.observation: dict[str, Any] = _empty_observation()
        self.xpanse_enrichment: dict[str, Any] | None = None
        self.pinned_asns: set[int] = set()
        self.pending_bgp: bool = True
        self._topology: dict[str, Any] = validate_topology(empty_topology(version))

        self.bgp_job: dict[str, Any] = {
            "state": "idle", "code": "ready", "progress_text": "Idle", "completed": 0, "total": 0, "source_statuses": []
        }
        self.xpanse_job: dict[str, Any] = {
            "state": "idle", "progress_text": "Idle"
        }
        self.caida_job: dict[str, Any] = {
            "state": "idle", "topology_rebuilt": False, "error": ""
        }

        if auto_warm_caida and not self.caida_cache.status().get("available"):
            self.start_caida_refresh()

    def _caida_has_asn(self, asn: int) -> bool:
        return self.caida_cache.lookup(asn) is not None

    def _snapshot_file(self, inv_hash: str) -> Path:
        return self.snapshots_dir / f"obs_v84_{inv_hash}.json"

    def _load_cached_snapshot(self, inv_hash: str) -> dict[str, Any] | None:
        if not inv_hash:
            return None
        p = self._snapshot_file(inv_hash)
        if not p.exists():
            return None
        try:
            parsed = json.loads(p.read_text(encoding="utf-8"))
            # Do not restore a legacy empty observation as a successful
            # snapshot. Its on-disk copy is left intact.
            if (isinstance(parsed, dict) and "neighbors_by_asn" in parsed
                    and (parsed.get("all_edges") or parsed.get("edges"))):
                return parsed
        except (OSError, ValueError):
            pass
        return None

    def _save_cached_snapshot(self, inv_hash: str, obs: dict[str, Any]) -> None:
        if not inv_hash:
            return
        try:
            self._snapshot_file(inv_hash).write_text(
                json.dumps(obs, separators=(",", ":")), encoding="utf-8"
            )
        except OSError:
            pass

    def _rebuild_locked(self) -> None:
        if not self.records:
            self._topology = validate_topology(empty_topology(self.version))
            return
        if all(r.fixture_mode == "synthetic-demo" for r in self.records):
            self._topology = validate_topology(build_topology(self.version))
            return
        raw_model = build_real_topology(
            self.records,
            self.observation,
            self.caida_cache,
            xpanse_enrichment=self.xpanse_enrichment,
            pinned_asns=self.pinned_asns,
            pending=self.pending_bgp,
            version=self.version,
        )
        self._topology = validate_topology(raw_model)

    def get_topology(self) -> dict[str, Any]:
        with self._lock:
            return self._topology

    def clear_workspace(self) -> dict[str, Any]:
        with self._lock:
            self._loaded_ip_generation += 1
            self.records = []
            self.inventory_hash = ""
            self.observation = _empty_observation()
            self.xpanse_enrichment = None
            self.pinned_asns.clear()
            self.pending_bgp = True
            self.bgp_job = {
                "state": "idle", "code": "ready", "progress_text": "Idle",
                "completed": 0, "total": 0, "source_statuses": [],
            }
            self.xpanse_job = {"state": "idle", "progress_text": "Idle"}
            self._topology = validate_topology(empty_topology(self.version))
        return {"cleared": True, "mode": "blank", "version": self.version}

    def _apply_records_locked(
        self,
        parsed: list[InventoryRecord],
        enrichment: dict[str, Any] | None = None,
        live_obs: dict[str, Any] | None = None,
    ) -> bool:
        inv_hash = _inventory_fingerprint(parsed)
        cached_obs = live_obs or self._load_cached_snapshot(inv_hash)
        self.records = parsed
        self.inventory_hash = inv_hash
        self.xpanse_enrichment = enrichment
        self.pinned_asns.clear()
        if cached_obs is not None:
            self.observation = cached_obs
            self.pending_bgp = False
            self.bgp_job = {
                "state": "complete",
                "code": "observation_complete",
                "progress_text": "RIPE RIS peers cached & active",
                "completed": 1,
                "total": 1,
                "source_statuses": cached_obs.get("provenance", {}).get("source_statuses", []),
            }
        else:
            self.observation = _empty_observation()
            self.pending_bgp = True
            self.bgp_job = {
                "state": "idle", "code": "inventory_loaded", "progress_text": "Inventory ready",
                "completed": 0, "total": 0, "source_statuses": [],
            }
        self._rebuild_locked()
        return cached_obs is not None

    def import_inventory(self, fmt: str, content: str) -> dict[str, Any]:
        parsed = [replace(rec, organization_label="Pending Xpanse Check", xpanse_status="unchecked",
                          source_asns=(), active_responsive_ip_count=None, business_unit="", battle_station="",
                          fixture_mode="")
                  for rec in parse_inventory(fmt, content)]
        with self._lock:
            self._loaded_ip_generation += 1
            self.xpanse_job = {"state": "idle", "progress_text": "Idle"}
            restored = self._apply_records_locked(parsed, enrichment=None)
        summary = inventory_summary(parsed)
        summary["cached_topology_restored"] = restored
        return summary

    def load_synthetic_demo(self) -> dict[str, Any]:
        with self._lock:
            self._loaded_ip_generation += 1
            self.xpanse_job = {"state": "idle", "progress_text": "Idle"}
            self.records = parse_inventory(
                "json",
                '[{"ip_or_cidr":"198.18.1.1/32","hostname":"demo","fixture_mode":"synthetic-demo"}]',
            )
            self.inventory_hash = "synthetic-demo"
            self.xpanse_enrichment = None
            self.pinned_asns.clear()
            self.pending_bgp = False
            self._topology = validate_topology(build_topology(self.version))
        return {"mode": "synthetic-demo", "version": self.version}

    def get_loaded_ips(self, offset, limit, query, status):
        with self._lock:
            demo = self.inventory_hash == "synthetic-demo"
            records = () if demo else self.records
            bundle, observation = self.xpanse_enrichment, self.observation
            job = self.xpanse_job.get("state", "idle")
            revision = self._loaded_ip_generation
        page = panel_page(records, bundle, observation, job, offset, limit, query, status)
        page.update(revision=revision, demo=demo)
        return page

    def get_range_details(self, asn: int, offset: int, limit: int) -> dict[str, Any]:
        with self._lock:
            if self.inventory_hash == "synthetic-demo":
                return build_demo_ranges(asn, self.version)
            recs = list(self.records)
            obs = self.observation
            xp_enr = self.xpanse_enrichment
        return inventory_details(recs, obs, asn, offset, limit, xpanse_enrichment=xp_enr)

    def get_neighbors(self, asn: int) -> dict[str, Any]:
        with self._lock:
            if self.inventory_hash == "synthetic-demo":
                return build_demo_neighbors(asn, self.version)
            recs = list(self.records)
            obs = self.observation
            pins = set(self.pinned_asns)
        return asn_neighbors_drawer(asn, recs, obs, self.caida_cache, pins)

    def update_pins(self, action: str, *, asn: int = 0, target_asn: int = 0, top_n: int = 5) -> dict[str, Any]:
        with self._lock:
            nbs = self.observation.get("neighbors_by_asn", {}).get(str(asn), [])
            if action == "pin" and target_asn > 0:
                self.pinned_asns.add(target_asn)
            elif action == "unpin" and target_asn > 0:
                self.pinned_asns.discard(target_asn)
            elif action == "pin_top":
                cap = max(1, min(500, int(top_n)))
                for nb in nbs[:cap]:
                    self.pinned_asns.add(int(nb["asn"]))
            elif action == "pin_all":
                for nb in nbs[:500]:
                    self.pinned_asns.add(int(nb["asn"]))
            elif action == "clear":
                self.pinned_asns.clear()
            self._rebuild_locked()
            return {"pinned_count": len(self.pinned_asns)}

    def xpanse_status(self) -> dict[str, Any]:
        st = self.xpanse.status()
        with self._lock:
            st["job"] = dict(self.xpanse_job)
        return st

    def start_xpanse_pipeline(
        self, *, mode: str = "enrich", dao_filter: str = "", chain_ripe: bool = True,
    ) -> dict[str, Any]:
        if not self.xpanse.status().get("configured"):
            raise XpanseApiError("xpanse_not_connected")
        with self._lock:
            if self.xpanse_job.get("state") == "running":
                return dict(self.xpanse_job)
            if mode == "enrich" and not self.records:
                raise XpanseApiError("no_inventory_loaded")
            if mode == "enrich" and self.inventory_hash == "synthetic-demo":
                raise XpanseApiError("demo_is_not_live_inventory")
            generation = self._loaded_ip_generation
            seed_records = [replace(rec, organization_label="Pending Xpanse Check", xpanse_status="unchecked",
                                    source_asns=(), active_responsive_ip_count=None, business_unit="", battle_station="")
                            for rec in self.records]
            self.xpanse_job = {"state": "running", "progress_text": "Starting Xpanse API checks"}

        def progress(message):
            with self._lock:
                if generation == self._loaded_ip_generation:
                    self.xpanse_job = {"state": "running", "progress_text": message}

        def worker():
            applying = False
            try:
                base = (self.xpanse.pull_ranges_as_inventory(dao_filter=dao_filter, progress=progress)
                        if mode == "pull" else seed_records)
                records, bundle = self.xpanse.enrich_inventory(base, progress=progress)
                progress("Applying Xpanse results")
                with self._lock:
                    if generation != self._loaded_ip_generation:
                        return
                    applying = True
                    # Build and validate first, otherwise preserve the last usable view
                    # and its attribution when topology application raises.
                    keys = ("records", "inventory_hash", "xpanse_enrichment", "pinned_asns",
                            "observation", "pending_bgp", "bgp_job", "_topology")
                    before = {name: getattr(self, name) for name in keys}
                    before["pinned_asns"] = set(before["pinned_asns"])
                    try:
                        self._apply_records_locked(records, enrichment=bundle)
                    except Exception:
                        for name, prior in before.items():
                            setattr(self, name, prior)
                        raise
                    if mode == "pull":
                        self._loaded_ip_generation += 1
                    published_generation = self._loaded_ip_generation
                    self.xpanse_job = {"state": "complete", "progress_text": enrichment_summary(bundle)}
            except Exception as exc:
                with self._lock:
                    if generation != self._loaded_ip_generation:
                        return
                    if applying:
                        code, message = "xpanse_apply_failed", "Xpanse results could not be applied to the topology"
                    elif isinstance(exc, XpanseApiError) and str(exc) == "xpanse_catalog_wait_timeout":
                        code, message = "xpanse_catalog_wait_timeout", "Xpanse catalog still busy; enrichment did not run"
                    elif isinstance(exc, XpanseApiError) and str(exc) in {"xpanse_not_connected", "xpanse_connection_changed"}:
                        code, message = "xpanse_connection", "Xpanse connection unavailable or changed"
                    else:
                        code, message = "xpanse_lookup_failed", "Xpanse lookup did not complete; no new results applied"
                    self.xpanse_job = {"state": "failed", "code": code, "progress_text": message}
                print("[BiGPerm] Xpanse job failed: " + message)
                return

            # RIPE is a separate stage: never wait for it before applying Xpanse results.
            if chain_ripe:
                try:
                    self.start_observation(force_refresh=False, _inventory_generation=published_generation)
                except (BgpError, ValidationError):
                    pass

        threading.Thread(target=worker, name="bigperm-xpanse-worker", daemon=True).start()
        return self.xpanse_status()["job"]

    def activity_status(self) -> dict[str, Any]:
        # Snapshot only worker telemetry. Do not read caches or query providers from polling.
        with self._lock:
            jobs = (("caida", dict(self.caida_job)), ("ripe", dict(self.bgp_job)),
                    ("xpanse", dict(self.xpanse_job)))
        return {kind: describe_job(kind, job) for kind, job in jobs}

    def import_caida_snapshot(self, compressed: bytes, filename: str) -> dict[str, Any]:
        # Reserve one writer without holding the workspace lock during gzip
        # validation. A live refresh cannot begin while an import is active.
        with self._lock:
            if self.caida_job.get('state') == 'running' or getattr(self, '_bp883_caida_importing', False):
                return {'busy': True}
            self._bp883_caida_importing = True
        try:
            self.caida_cache.import_manual_snapshot(compressed, filename)
            rebuilt = False
            warning = ''
            with self._lock:
                if self.records and not all(r.fixture_mode == 'synthetic-demo' for r in self.records):
                    try:
                        self._rebuild_locked()  # local data only; no provider refresh
                        rebuilt = True
                    except Exception:
                        # The snapshot is already valid and saved. A separate
                        # topology issue must not be reported as a failed import.
                        warning = 'Snapshot saved, but the current map could not be refreshed.'
            # Do not overwrite caida_job. It records the last LIVE refresh.
            return {'busy': False, 'topology_rebuilt': rebuilt, 'warning': warning,
                    'status': self.caida_status()}
        finally:
            with self._lock:
                self._bp883_caida_importing = False

    def caida_status(self) -> dict[str, Any]:
        base = self.caida_cache.status()
        with self._lock:
            base["refresh"] = dict(self.caida_job)
        return base

    def start_caida_refresh(self) -> dict[str, Any]:
        with self._lock:
            busy = (self.caida_job.get("state") == "running"
                    or getattr(self, "_bp883_caida_importing", False))
            if not busy:
                self.caida_job = {"state": "running", "topology_rebuilt": False, "error": ""}
        if busy:
            return self.caida_status()

        def progress(phase, completed=None, total=None):
            with self._lock:
                self.caida_job.update(progress_phase=phase, completed=completed, total=total)

        def _worker() -> None:
            try:
                progress("index")
                self.caida_cache.refresh_from_public(progress=progress)
                progress("apply")
                with self._lock:
                    rebuilt = False
                    if self.records and not all(r.fixture_mode == "synthetic-demo" for r in self.records):
                        self._rebuild_locked()
                        rebuilt = True
                    self.caida_job = {"state": "complete", "topology_rebuilt": rebuilt, "error": ""}
            except (CaidaError, ValidationError, Exception) as exc:
                print(f"[BiGPerm] CAIDA refresh error: {exc}")
                with self._lock:
                    self.caida_job = {"state": "failed", "topology_rebuilt": False, "error": str(exc)[:160]}

        threading.Thread(target=_worker, name="bigperm-caida-worker", daemon=True).start()
        return self.caida_status()

    def observation_status(self) -> dict[str, Any]:
        with self._lock:
            return dict(self.bgp_job)

    def start_observation(
        self,
        *,
        hops: int = 1,
        verify_prefixes: bool = True,
        use_bgpreader: bool = False,
        force_refresh: bool = False,
        _inventory_generation: int | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            if _inventory_generation is not None and _inventory_generation != self._loaded_ip_generation:
                return dict(self.bgp_job)
            generation = self._loaded_ip_generation
            if not self.records:
                raise BgpError("no_inventory_loaded")
            if self.bgp_job.get("state") == "running":
                return dict(self.bgp_job)

            if not force_refresh:
                if not self.pending_bgp and (self.observation.get("all_edges")
                                             or self.observation.get("edges")):
                    self.bgp_job = {
                        "state": "complete",
                        "code": "cached_in_memory",
                        "progress_text": "Loaded instantaneously from cache",
                        "completed": 1,
                        "total": 1,
                        "source_statuses": self.observation.get("provenance", {}).get("source_statuses", []),
                    }
                    return dict(self.bgp_job)

                snap = self._load_cached_snapshot(self.inventory_hash)
                if snap is not None:
                    self.observation = snap
                    self.pending_bgp = False
                    self._rebuild_locked()
                    self.bgp_job = {
                        "state": "complete",
                        "code": "cached_on_disk",
                        "progress_text": "Loaded instantaneously from disk cache",
                        "completed": 1,
                        "total": 1,
                        "source_statuses": snap.get("provenance", {}).get("source_statuses", []),
                    }
                    return dict(self.bgp_job)

            snapshot_records = list(self.records)
            snap_hash = self.inventory_hash
            self.bgp_job = {
                "state": "running",
                "code": "starting",
                "progress_text": "Connecting to RIPE RIS (stat.ripe.net)...",
                "completed": 0,
                "total": 1,
                "source_statuses": [{"project": "ripe-ris", "collector": "stat.ripe.net", "state": "running"}],
            }

        def _progress(ev: dict[str, Any]) -> None:
            with self._lock:
                if generation != self._loaded_ip_generation or snapshot_records != self.records:
                    return
                self.bgp_job = {
                    "state": "running",
                    "code": "running",
                    "progress_text": str(ev.get("progress_text", "Querying RIPE RIS...")),
                    "completed": int(ev.get("completed", 0)),
                    "total": int(ev.get("total", 1)),
                    "source_statuses": [{
                        "project": ev.get("project", "ripe-ris"),
                        "collector": ev.get("collector", "stat.ripe.net"),
                        "state": ev.get("state", "running"),
                    }],
                }

        def _worker() -> None:
            try:
                result = observe(
                    snapshot_records,
                    hops=1,
                    cache=self.bgp_cache,
                    refresh_neighbors=force_refresh,
                    verify_prefixes=verify_prefixes,
                    use_bgpreader=use_bgpreader,
                    caida_has_asn=self._caida_has_asn,
                    progress=_progress,
                )
                self._save_cached_snapshot(snap_hash, result)
                with self._lock:
                    if generation != self._loaded_ip_generation or snapshot_records != self.records:
                        return
                    self.observation = result
                    self.pending_bgp = False
                    self._rebuild_locked()
                    cov = str(result.get("provenance", {}).get("source_coverage", "complete"))
                    pair_count = len(result.get("all_edges") or result.get("edges") or [])
                    detail = (
                        "RIPE RIS limited: no usable pairs in this run" if cov == "bounded" and not pair_count else
                        "RIPE RIS finished: no BGP pairs observed" if not pair_count else
                        f"RIPE RIS: {pair_count:,} observed BGP pair(s)"
                    )
                    self.bgp_job = {
                        "state": "complete",
                        "code": f"observation_{cov}",
                        "progress_text": detail,
                        "completed": 1,
                        "total": 1,
                        "source_statuses": result.get("provenance", {}).get("source_statuses", []),
                    }
            except BgpError as exc:
                print(f"[BiGPerm] BGP observation failed: {exc.code}")
                with self._lock:
                    if generation != self._loaded_ip_generation or snapshot_records != self.records:
                        return
                    self.bgp_job = {
                        "state": "failed",
                        "code": exc.code,
                        "progress_text": f"Failed: {exc.code}",
                        "completed": 0,
                        "total": 1,
                        "source_statuses": exc.source_statuses,
                    }
            except (ValidationError, Exception) as exc:
                print(f"[BiGPerm] BGP unexpected error: {exc}")
                with self._lock:
                    if generation != self._loaded_ip_generation or snapshot_records != self.records:
                        return
                    self.bgp_job = {
                        "state": "failed",
                        "code": "topology_build_failed",
                        "progress_text": "Failed during topology validation",
                        "completed": 0,
                        "total": 1,
                        "source_statuses": [],
                    }

        threading.Thread(target=_worker, name="bigperm-ripe-worker", daemon=True).start()
        return self.observation_status()
