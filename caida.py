"""
BiGPerm v8.0.1 — Worker 1: Fault-Tolerant CAIDA AS-to-Organization Engine (caida.py).

KEY DESIGN NOTES:
  - Supports both `.as-org2info.txt.gz` (5-column & 6-column pipe-delimited) and
    `.as-org2info.jsonl.gz` (JSON Lines) snapshots from CAIDA.
  - Handles synthetic `@aut-<ASN>-<RIR>` IDs, `&` characters, and Latin-1 WHOIS
    accents cleanly without aborting the dataset.
  - Uses IPv4-first sockets + `open_public_pai_tls_socket` so managed Windows
    workstations behind DoD TLS inspection proxies connect fast and reliably.
"""
from __future__ import annotations

from datetime import datetime, timezone
import gzip
import hashlib
import http.client
from io import BytesIO
import json
import os
from pathlib import Path
import re
import socket
import threading
import tempfile as _bp883_tempfile
import zlib as _bp883_zlib
from typing import Any
from urllib.parse import urljoin, urlsplit

from job_progress import read_caida_body

from tls_helper import open_public_pai_tls_socket

CAIDA_INDEX_URLS = (
    "https://publicdata.caida.org/datasets/as-organizations/",
    "https://data.caida.org/datasets/as-organizations/",
)
CAIDA_ALLOWED_HOSTS = frozenset({"publicdata.caida.org", "data.caida.org"})

MAX_INDEX_BYTES = 2 * 1024 * 1024
MAX_COMPRESSED_BYTES = 64 * 1024 * 1024
MAX_DECOMPRESSED_BYTES = 256 * 1024 * 1024
MAX_LINE_BYTES = 32 * 1024
MAX_RECORDS = 3_000_000

TXT_FILE_RE = re.compile(r"(?<!\d)(\d{8}\.as-org2info\.txt\.gz)(?![\w.-])")
JSONL_FILE_RE = re.compile(r"(?<!\d)(\d{8}\.as-org2info\.jsonl\.gz)(?![\w.-])")
ASN_RE = re.compile(r"^\d{1,10}$")


# Manual imports are smaller than the general live-download ceiling. Bound the
# decompressed input independently, including comments and overlong lines.
BP883_CAIDA_MAX_UPLOAD = 16 * 1024 * 1024
_BP883_CAIDA_MAX_EXPANDED = 64 * 1024 * 1024
_BP883_CAIDA_MAX_LINES = 750_000
_BP883_CAIDA_FILE = re.compile(r'([0-9]{8})\.as-org2info(?:\.v[0-9]{1,6})?\.(txt|jsonl)\.gz', re.ASCII)


class CaidaError(RuntimeError):
    """Browser-safe exception raised when CAIDA retrieval or parsing fails."""


def _clean_whois_text(value: str, max_len: int = 256) -> str:
    """Strip control characters from WHOIS strings while keeping readable punctuation."""
    cleaned = "".join(ch if ch >= " " and ch != "\x7f" else " " for ch in value).strip()
    return cleaned[:max_len]


def _https_get_ipv4_first(url: str, *, max_bytes: int, timeout: int = 35, max_redirects: int = 4, progress=None) -> bytes:
    """Fetch HTTPS bytes strictly from allowlisted CAIDA hosts with IPv4-first sockets."""
    current_url = url

    for _ in range(max_redirects + 1):
        parts = urlsplit(current_url)
        host = (parts.hostname or "").lower()
        if parts.scheme != "https" or host not in CAIDA_ALLOWED_HOSTS or parts.port not in (None, 443):
            raise CaidaError(f"Blocked non-allowlisted CAIDA URL: {current_url}")

        path = parts.path or "/"
        if parts.query:
            path = f"{path}?{parts.query}"

        tls_sock = None
        tls_ctx = None
        last_err: Exception | None = None
        for family in (socket.AF_INET, socket.AF_UNSPEC):
            try:
                infos = socket.getaddrinfo(host, 443, family, socket.SOCK_STREAM)
                if not infos:
                    continue
                af, _, _, _, sockaddr = infos[0]
                tls_sock, tls_ctx = open_public_pai_tls_socket(af, sockaddr, host, timeout)
                break
            except OSError as err:
                last_err = err

        if tls_sock is None or tls_ctx is None:
            raise CaidaError(f"Cannot connect to {host}: {last_err}")

        conn = http.client.HTTPSConnection(host, 443, timeout=timeout, context=tls_ctx)
        conn.sock = tls_sock
        try:
            conn.request(
                "GET",
                path,
                headers={
                    "Host": host,
                    "User-Agent": "BiGPerm/8.0.1 (Local Network Topology Mapper)",
                    "Accept": "*/*",
                    "Connection": "close",
                },
            )
            resp = conn.getresponse()
            if resp.status in (301, 302, 303, 307, 308):
                location = resp.getheader("Location")
                if not location:
                    raise CaidaError("CAIDA redirect missing Location header")
                current_url = urljoin(current_url, location)
                continue
            if resp.status != 200:
                raise CaidaError(f"CAIDA HTTP {resp.status} for {current_url}")
            if progress is not None:
                return read_caida_body(resp, max_bytes, progress, CaidaError)
            data = resp.read(max_bytes + 1)
            if len(data) > max_bytes:
                raise CaidaError("CAIDA response exceeded configured byte limit")
            return data
        finally:
            conn.close()

    raise CaidaError("CAIDA exceeded maximum allowed redirects")


def parse_as_org2info(
    compressed: bytes,
    *,
    filename: str = "snapshot.as-org2info.txt.gz",
) -> tuple[dict[int, dict[str, str]], dict[str, Any]]:
    """
    Parse `.as-org2info.txt.gz` or `.as-org2info.jsonl.gz` in two passes
    (collecting organization entries and ASN rows first, then joining) so
    ordering, `@aut-` synthetic org IDs, and Latin-1 bytes never fail.
    """
    if len(compressed) > MAX_COMPRESSED_BYTES:
        raise CaidaError("Compressed CAIDA archive exceeds 64 MB safety cap")

    is_jsonl = filename.endswith(".jsonl.gz")
    organizations: dict[str, dict[str, str]] = {}
    pending_asns: list[tuple[int, str, str, str]] = []
    decoded_bytes = 0
    total_rows = 0
    skipped_rows = 0
    saw_org_decl = False
    saw_aut_decl = False
    aut_width_allowed = {5, 6}

    try:
        with gzip.GzipFile(fileobj=BytesIO(compressed), mode="rb") as gz:
            while True:
                raw = gz.readline(MAX_LINE_BYTES + 1)
                if not raw:
                    break
                if len(raw) > MAX_LINE_BYTES:
                    skipped_rows += 1
                    continue
                decoded_bytes += len(raw)
                if decoded_bytes > MAX_DECOMPRESSED_BYTES:
                    raise CaidaError("Decompressed CAIDA stream exceeds 256 MB cap")

                line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                if not line:
                    continue

                if is_jsonl or (line.startswith("{") and line.endswith("}")):
                    total_rows += 1
                    if total_rows > MAX_RECORDS:
                        raise CaidaError("CAIDA file exceeds maximum record limit")
                    try:
                        obj = json.loads(line)
                    except json.JSONDecodeError:
                        skipped_rows += 1
                        continue
                    if not isinstance(obj, dict):
                        skipped_rows += 1
                        continue
                    rtype = str(obj.get("type", "")).lower()
                    if rtype == "organization":
                        saw_org_decl = True
                        oid = _clean_whois_text(str(obj.get("organizationId", "")), 128)
                        oname = _clean_whois_text(str(obj.get("name", "")), 256)
                        if oid and oname:
                            organizations[oid] = {
                                "name": oname,
                                "country": _clean_whois_text(str(obj.get("country", "")), 16),
                                "source": _clean_whois_text(str(obj.get("source", "")), 32),
                            }
                    elif rtype == "asn":
                        saw_aut_decl = True
                        asn_str = str(obj.get("asn", "")).strip()
                        if ASN_RE.fullmatch(asn_str):
                            asn_int = int(asn_str)
                            if 0 < asn_int <= 4_294_967_295:
                                pending_asns.append((
                                    asn_int,
                                    _clean_whois_text(str(obj.get("name", "")), 128) or f"AS{asn_int}",
                                    _clean_whois_text(str(obj.get("organizationId", "")), 128),
                                    _clean_whois_text(str(obj.get("source", "")), 32),
                                ))
                    continue

                if line.startswith("#"):
                    decl = line.lstrip("# ").lower().replace(" ", "")
                    if decl.startswith("format:"):
                        cols = decl.split(":", 1)[1].split("|")
                        if len(cols) == 5 and cols[0] == "org_id" and cols[1] == "changed" and cols[2] in {"org_name", "name"}:
                            saw_org_decl = True
                        elif (
                            len(cols) in {5, 6}
                            and cols[0] == "aut"
                            and cols[1] == "changed"
                            and cols[2] == "aut_name"
                            and cols[3] == "org_id"
                            and cols[-1] == "source"
                        ):
                            saw_aut_decl = True
                            aut_width_allowed = {len(cols)}
                    continue

                total_rows += 1
                if total_rows > MAX_RECORDS:
                    raise CaidaError("CAIDA file exceeds maximum record limit")

                parts = line.split("|")
                first_col = parts[0].strip()
                if ASN_RE.fullmatch(first_col):
                    if len(parts) not in aut_width_allowed:
                        skipped_rows += 1
                        continue
                    asn_int = int(first_col)
                    if not (0 < asn_int <= 4_294_967_295):
                        skipped_rows += 1
                        continue
                    aut_name = _clean_whois_text(parts[2], 128) or f"AS{asn_int}"
                    oid = _clean_whois_text(parts[3], 128)
                    rir = _clean_whois_text(parts[-1], 32)
                    pending_asns.append((asn_int, aut_name, oid, rir))
                else:
                    if len(parts) < 5:
                        skipped_rows += 1
                        continue
                    oid = _clean_whois_text(parts[0], 128)
                    oname = _clean_whois_text(parts[2], 256) or oid
                    if not oid:
                        skipped_rows += 1
                        continue
                    organizations[oid] = {
                        "name": oname,
                        "country": _clean_whois_text(parts[3], 16),
                        "source": _clean_whois_text(parts[4], 32),
                    }
    except OSError as exc:
        raise CaidaError(f"Invalid gzip stream in CAIDA dataset: {exc}") from exc

    mapping: dict[int, dict[str, str]] = {}
    for asn_int, aut_name, oid, rir in pending_asns:
        org_info = organizations.get(oid, {})
        org_name = org_info.get("name") or aut_name
        mapping[asn_int] = {
            "organization": org_name,
            "asn_name": aut_name,
            "organization_id": oid or f"AS{asn_int}",
            "country": org_info.get("country", ""),
            "source": rir or org_info.get("source", ""),
        }

    if not (saw_org_decl and saw_aut_decl) or not mapping:
        raise CaidaError("CAIDA dataset missing expected format headers or yielded zero ASNs")

    return mapping, {
        "format_verified": True,
        "asn_records": len(mapping),
        "organization_records": len(organizations),
        "skipped_rows": skipped_rows,
    }


class CaidaCache:
    """Thread-safe disk & O(1) memory cache for CAIDA AS-to-Organization mappings."""

    def __init__(self, data_dir: Path):
        self.data_dir = data_dir
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.path = self.data_dir / "caida_as_org_cache.json"
        self._lock = threading.Lock()
        self._memory_map: dict[str, dict[str, str]] | None = None
        self._memory_prov: dict[str, Any] | None = None

    def _ensure_loaded(self) -> None:
        if self._memory_map is not None or not self.path.exists():
            return
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(payload.get("mapping"), dict):
                self._memory_map = payload["mapping"]
                self._memory_prov = payload.get("provenance", {})
        except (OSError, ValueError, json.JSONDecodeError):
            self._memory_map = None
            self._memory_prov = None

    def status(self) -> dict[str, Any]:
        with self._lock:
            self._ensure_loaded()
            if not self._memory_map:
                return {"available": False, "snapshot": "not loaded", "asn_records": 0}
            prov = self._memory_prov or {}
            return {
                "available": True,
                "snapshot": str(prov.get("snapshot", "cached")),
                "source": "manual_import" if prov.get("source") == "manual_import" else "live_cache",
                "retrieved_at": str(prov.get("retrieved_at", "")),
                "asn_records": len(self._memory_map),
                "skipped_rows": int(prov.get("skipped_rows", 0)),
            }

    def import_manual_snapshot(self, compressed: bytes, filename: str) -> None:
        """Validate a dated archive and atomically store it on the existing volume.

        A local digest identifies the input; it does not authenticate the publisher.
        Never use the browser-supplied filename as a filesystem path.
        """
        match = _BP883_CAIDA_FILE.fullmatch(filename)
        if not match:
            raise CaidaError('Choose a dated CAIDA .as-org2info archive from the versions index.')
        try:
            stamp = datetime.strptime(match[1], '%Y%m%d').date()
        except ValueError:
            raise CaidaError('The archive filename has an invalid date.') from None
        if stamp > datetime.now(timezone.utc).date():
            raise CaidaError('The archive filename claims a future snapshot date.')
        if not 0 < len(compressed) <= BP883_CAIDA_MAX_UPLOAD:
            raise CaidaError('CAIDA archive must be between 1 byte and 16 MiB.')
        if not compressed.startswith(b'\x1f\x8b'):
            raise CaidaError('Choose the original gzip archive, not an extracted file.')
        # Consume the full gzip stream so CRC/length errors fail before any
        # cache write. Limit lines as well as bytes to bound parser allocation.
        count = 0
        try:
            with gzip.GzipFile(fileobj=BytesIO(compressed), mode='rb') as stream:
                for _ in range(_BP883_CAIDA_MAX_LINES + 1):
                    raw = stream.readline(MAX_LINE_BYTES + 1)
                    if not raw:
                        break
                    count += len(raw)
                    if len(raw) > MAX_LINE_BYTES or count > _BP883_CAIDA_MAX_EXPANDED:
                        raise CaidaError('CAIDA archive exceeds the expanded size or line-length limit.')
                else:
                    raise CaidaError('CAIDA archive exceeds the line-count limit.')
            parsed, meta = parse_as_org2info(compressed, filename=filename)
        except (OSError, EOFError, ValueError, RecursionError, _bp883_zlib.error):
            raise CaidaError('CAIDA archive is corrupt or not in the expected format.') from None
        if not parsed or not meta.get('format_verified') or not meta.get('organization_records'):
            raise CaidaError('Archive did not contain a usable CAIDA ASN-to-organization mapping.')
        string_map = {str(k): value for k, value in parsed.items()}
        provenance = {
            **meta,
            'snapshot': match[1], 'filename': filename, 'source': 'manual_import',
            'sha256': hashlib.sha256(compressed).hexdigest(),
            'retrieved_at': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
        }
        payload = {'provenance': provenance, 'mapping': string_map}
        stage = None
        try:
            with _bp883_tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=self.path.parent,
                                                     prefix='.caida-import-', delete=False) as handle:
                stage = Path(handle.name)
                # Iterative encoding avoids building a second giant JSON string.
                json.dump(payload, handle, separators=(',', ':'))
                handle.flush()
                os.fsync(handle.fileno())
            with self._lock:
                os.replace(stage, self.path)
                self._memory_map = string_map
                self._memory_prov = provenance
        finally:
            if stage is not None:
                stage.unlink(missing_ok=True)

    def lookup(self, asn: int) -> dict[str, str] | None:
        if isinstance(asn, bool) or not isinstance(asn, int) or not (0 <= asn <= 4_294_967_295):
            return None
        with self._lock:
            self._ensure_loaded()
            if not self._memory_map:
                return None
            rec = self._memory_map.get(str(asn))
            return dict(rec) if isinstance(rec, dict) else None

    def refresh_from_public(self, *, progress=None) -> dict[str, Any]:
        index_html = ""
        used_base = CAIDA_INDEX_URLS[0]
        last_err: Exception | None = None

        for candidate_url in CAIDA_INDEX_URLS:
            try:
                raw_idx = _https_get_ipv4_first(candidate_url, max_bytes=MAX_INDEX_BYTES, timeout=25)
                index_html = raw_idx.decode("utf-8", errors="replace")
                used_base = candidate_url
                break
            except CaidaError as err:
                last_err = err

        if not index_html:
            raise CaidaError(f"Could not reach CAIDA dataset directory: {last_err}")

        txt_matches = sorted(set(TXT_FILE_RE.findall(index_html)))
        jsonl_matches = sorted(set(JSONL_FILE_RE.findall(index_html)))
        candidates: list[str] = []
        if txt_matches:
            candidates.append(txt_matches[-1])
        if jsonl_matches:
            candidates.append(jsonl_matches[-1])
        if not candidates:
            raise CaidaError("No YYYYMMDD.as-org2info archive found in CAIDA directory listing")

        chosen_file = candidates[0]
        archive_url = urljoin(used_base, chosen_file)
        if progress is not None:
            progress("download")
        compressed = _https_get_ipv4_first(
            archive_url, max_bytes=MAX_COMPRESSED_BYTES, timeout=60,
            **({"progress": progress} if progress is not None else {}),
        )
        if progress is not None:
            progress("parse")
        sha256_hex = hashlib.sha256(compressed).hexdigest()

        parsed_map, meta = parse_as_org2info(compressed, filename=chosen_file)
        str_map = {str(k): v for k, v in parsed_map.items()}
        provenance = {
            "source_url": archive_url,
            "snapshot": chosen_file[:8],
            "filename": chosen_file,
            "sha256": sha256_hex,
            "retrieved_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            **meta,
        }

        payload = {"provenance": provenance, "mapping": str_map}
        tmp_path = self.path.with_suffix(".tmp")
        if progress is not None:
            progress("save")
        tmp_path.write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")
        try:
            tmp_path.chmod(0o600)
        except OSError:
            pass

        with self._lock:
            os.replace(tmp_path, self.path)
            self._memory_map = str_map
            self._memory_prov = provenance

        return self.status()
