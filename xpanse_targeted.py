"""Read-only Xpanse lookup fast path. Nonempty, locally verified API rows are
usable even when a filter or an offset cannot provide exhaustive coverage.
No CSV, routing data, or configuration value can supply a DAO name.
"""
from bisect import bisect_left
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED
from dataclasses import dataclass
from ipaddress import IPv4Address, ip_network
import json
from threading import Event, Lock
import time

from loaded_ips import _checked_page, dao_names, ipv4_bounds, checked_pages

KEY = 'external_ip_address_ranges'
DETAILS = '/public_api/v1/assets/get_external_ip_address_range/'
STOP = {'HTTP 401', 'HTTP 403', 'HTTP 429'}
RANGE_POOL = ThreadPoolExecutor(max_workers=4, thread_name_prefix='xp-range')
SUPERVISORS = ThreadPoolExecutor(max_workers=2, thread_name_prefix='xp-coordinator')
LOOKUP_SECONDS = 45
DEFAULT_PAGE_SOCKET_TIMEOUT = 20
DEFAULT_PAGE_STAGE = 'default-order first page'
MAX_COMPAT = 64
CACHE_SECONDS = 900


class JobSession:
    """Share a rate-limit stop between asset, service and range work."""
    def __init__(self, transport, *, rate_limited=None):
        self.transport = transport
        # The slower first-page transport shares the same job-wide 429 stop.
        self.rate_limited = Event() if rate_limited is None else rate_limited

    def post(self, *args, **kwargs):
        if self.rate_limited.is_set():
            return 429, {}
        result = self.transport.post(*args, **kwargs)
        if result[0] == 429:
            self.rate_limited.set()
        return result


def bounds(row):
    """Accept explicit endpoints, or an unambiguous explicit CIDR if neither exists."""
    try:
        start, end = row.get('first_ip'), row.get('last_ip')
        if not start and not end and isinstance(row.get('cidr'), str) and '/' in row['cidr']:
            n = ip_network(row['cidr'], strict=True)
            if n.version != 4:
                return None
            return int(n.network_address), int(n.broadcast_address)
        a, b = int(IPv4Address(str(start).strip())), int(IPv4Address(str(end).strip()))
        return (a, b) if a <= b else None
    except (TypeError, ValueError):
        return None


def row_id(row):
    value = row.get('range_id')
    return str(value).strip() if type(value) in (str, int) else ''


def merge_rows(rows):
    """Deduplicate identical evidence, not distinct spans/DAO data sharing IDs."""
    unique = {}
    for row in rows:
        span = bounds(row)
        if span is None:
            continue
        a, b = span
        key = (row_id(row), a, b, json.dumps(row.get('dodin_area_of_operations'), sort_keys=True))
        unique[key] = dict(row, first_ip=str(IPv4Address(a)), last_ip=str(IPv4Address(b)))
    return list(unique.values())


def batch(values, size):
    return (values[i:i+size] for i in range(0, len(values), size))


def filter_by(field, operator, value):
    return {'field': field, 'operator': operator, 'value': value}


def merged_spans(spans):
    """Merge only overlapping/adjacent address intervals; never enumerate large ranges."""
    merged = []
    for a, b in sorted(spans):
        if merged and a <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(b, merged[-1][1]))
        else:
            merged.append((a, b))
    return merged


@dataclass
class LookupResult:
    rows: list
    stats: dict
    complete_catalog: bool = False


def settings(path):
    """Optional local query hints; never carry labels into an evidence record."""
    try:
        if path.is_symlink():
            return {}, 'invalid hint file'
        with path.open('rb') as stream:
            raw = stream.read(8193)
        if len(raw) > 8192:
            return {}, 'hint file too large'
        obj = json.loads(raw)
        if not isinstance(obj, dict) or set(obj) - {'business_units', 'organization_handles', 'range_ids'}:
            return {}, 'invalid hint file'
        clean = {}
        for key, values in obj.items():
            if not isinstance(values, list) or len(values) > 32:
                return {}, 'invalid hint file'
            if not all(type(v) in (str, int) and 0 < len(str(v).strip()) <= 160
                       and all(c.isprintable() for c in str(v)) for v in values):
                return {}, 'invalid hint file'
            clean[key] = list(dict.fromkeys(str(v).strip() for v in values))
        return clean, None
    except FileNotFoundError:
        return {}, None
    except (ValueError, UnicodeError, OSError):
        return {}, 'invalid hint file'


def range_details(session, ids):
    code, payload = session.post(DETAILS, {'request_data': {'range_ids': ids}})
    if code != 200:
        # Lack of access to the detail operation does not establish lack of
        # access to the list operation. A 429 still stops all new reads.
        reason = f'HTTP {code}' if type(code) is int and 100 <= code <= 599 else 'request failed'
        return [], None, reason if code == 429 else f'range details: {reason}'
    reply = payload.get('reply') if isinstance(payload, dict) else None
    data = reply if isinstance(reply, list) else None
    if isinstance(reply, dict):
        data = next((reply.get(key) for key in (KEY, 'external_ip_address_range', 'ip_address_ranges')
                     if isinstance(reply.get(key), (dict, list))), None)
        if data is None and row_id(reply):
            data = reply
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        return [], None, 'unexpected range detail response'
    exact = [row for row in data if isinstance(row, dict) and row_id(row) in ids][:256]
    return exact, None, None if exact else 'no matching range ID returned'


def lookup_ranges(session, path, records, *, extract, cached_rows=(), hints=None, hint_issue=None,
                  default_page_session=None):
    targets = sorted({span for record in records if (span := ipv4_bounds(record)) is not None})
    original = merged_spans(targets)
    target_ends = [b for _, b in original]
    counters = Counter()
    problems = Counter()
    named_rows = defaultdict(list)
    kept = []
    deadline = time.monotonic() + LOOKUP_SECONDS
    complete = False
    edge_samples = {}
    if hint_issue:
        problems[hint_issue] += 1

    def overlaps(span):
        if span is None:
            return False
        a, b = span
        i = bisect_left(target_ends, a)
        return i < len(original) and original[i][0] <= b

    def retain(rows):
        for row in rows:
            span = bounds(row)
            if overlaps(span):
                kept.append(row)
                if dao_names(row.get('dodin_area_of_operations'), extract):
                    named_rows[span].append(row)
            elif span is None:
                problems['unusable IPv4 boundaries'] += 1

    retain(cached_rows)

    def unresolved():
        available = merged_spans(named_rows)
        ends = [b for _, b in available]
        result = []
        for a, b in targets:
            i = bisect_left(ends, b)
            if i == len(ends) or available[i][0] > a:
                result.append((a, b))
        return result

    def run(label, jobs, work, consume):
        pending = set()
        jobs = iter(jobs)
        stop = False
        try:
            while not stop and time.monotonic() < deadline:
                while len(pending) < 4 and not STOP.intersection(problems):
                    job = next(jobs, None)
                    if job is None:
                        break
                    counters[label] += 1
                    pending.add(RANGE_POOL.submit(work, job))
                if not pending:
                    break
                done, pending = wait(pending, timeout=max(0, deadline-time.monotonic()), return_when=FIRST_COMPLETED)
                for f in done:
                    try:
                        consume(f.result())
                    except Exception:
                        problems['request failed'] += 1
                stop = not done
            if pending and time.monotonic() >= deadline:
                problems['range time budget reached'] += 1
        finally:
            for f in pending:
                f.cancel()

    def page(filters, start=0, end=200, sort=None):
        if time.monotonic() >= deadline:
            return [], None, 'range time budget reached'
        return _checked_page(session, path, KEY, filters, start, end, sort=sort)

    def accept(response):
        rows, total, problem = response
        if problem:
            problems[problem] += 1
        if rows:
            retain(rows)
        return rows, total, problem

    rest = unresolved()
    hints = hints or {}
    # Query by known IDs before paging. The returned ID AND address interval
    # must match; an ID or BU in the hints is never an attribution label.
    if rest and hints.get('range_ids'):
        run('range-ID details', batch(hints['range_ids'], 10), lambda ids: range_details(session, ids), accept)
    if unresolved():
        scoped = [(key, [value]) for key in ('business_units', 'organization_handles')
                  for value in hints.get(key, ())][:12]
        def scope(job):
            field, values = job
            return page([filter_by(field, 'in', values)], end=500)
        run('BU / org-handle filters', scoped, scope, accept)

    # This list request is unfiltered and omits sort entirely. Some sorted
    # pages return HTTP 200 and named rows but no usable IP bounds. Read
    # the small default-order page first, while time remains. It supplies
    # matching positive evidence only: it does not certify a catalog miss.
    if unresolved() and not STOP.intersection(problems):
        first_page = session if default_page_session is None else default_page_session
        def read_first_page(_):
            if time.monotonic() >= deadline:
                return [], None, 'range time budget reached'
            return _checked_page(first_page, path, KEY, [], 0, 100)

        run(DEFAULT_PAGE_STAGE, [()], read_first_page, accept)

    # Boundary membership is a compatibility optimization, not a documented
    # universal IP-search contract. Filter responses are always intersected
    # with the original inputs, and empty responses never establish absence.
    rest = unresolved()
    starts = sorted({a for a, _ in rest})
    if starts:
        def start_batch(group):
            rows, total, problem = page([filter_by('first_ip', 'in', [str(IPv4Address(i)) for i in group])])
            group = set(group)
            exact = [row for row in rows if (span := bounds(row)) and span[0] in group]
            # Even if the server ignored the filter, genuine in-scope rows
            # are retained as positives, but the filter gets no coverage credit.
            return rows, total, problem or ('boundary filter not selective' if len(exact) != len(rows) else None)
        run('boundary batches', batch(starts[:MAX_COMPAT*40], 40), start_batch, accept)

    def interval(job):
        a, b, lo, hi = job
        return page([filter_by('first_ip', lo, str(IPv4Address(b))),
                     filter_by('last_ip', hi, str(IPv4Address(a)))])

    rest = unresolved()
    windows = merged_spans(rest)[:MAX_COMPAT]
    if windows and not STOP.intersection(problems):
        # One compatibility check per spelling. Require a response small
        # enough to plausibly be filtered and only matching returned IPv4 rows.
        # Even a plausible response can never certify a negative.
        a, b = windows[0]
        style = None
        for lo, hi in (('lte', 'gte'), ('le', 'ge')):
            if STOP.intersection(problems) or time.monotonic() >= deadline:
                break
            probe_results = []
            run('overlap probe requests', [(a, b, lo, hi)], interval,
                lambda result: probe_results.append(accept(result)))
            if probe_results:
                sample, total, err = probe_results[0]
                if err is None and total is not None and (0 < total <= 200) and sample and all(
                    (span := bounds(r)) and span[0] <= b and span[1] >= a for r in sample
                ):
                    style = (lo, hi)
                    break
            if not unresolved():
                break
        if not style and len(windows) > 1:
            # The first sampled window might be a genuine miss. Calibrate
            # on a few more, not an unbounded number of per-target probes.
            sampled = []
            def sample(job):
                return job, interval(job)
            def more_probes(value):
                (a, b, lo, hi), result = value
                rows, total, error = accept(result)
                if not error and total and total <= 200 and rows and all(
                    (span := bounds(r)) and span[0] <= b and span[1] >= a for r in rows
                ):
                    sampled.append((lo, hi))
            run('overlap samples', [(a, b, 'lte', 'gte') for a, b in windows[1:4]], sample, more_probes)
            if sampled:
                style = sampled[0]
        if style:
            more = merged_spans(unresolved())[:MAX_COMPAT]
            run('overlap queries', [(a, b, *style) for a, b in more if (a, b) != windows[0]], interval, accept)

    if unresolved() and not STOP.intersection(problems):
        # Bounded recovery, not an all-tenant fetch. Opposite ordering can
        # expose high-address ranges without ever asking for offset 14,000.
        def edge(job):
            direction, start = job
            return direction, start, page([], start, start + 500, {'field': 'first_ip', 'keyword': direction})
        def edge_result(value):
            nonlocal complete
            direction, start, response = value
            rows, total, problem = accept(response)
            # Keep valid matches on mixed pages, but do not use mixed
            # pages to infer ordering for a midpoint/boundary search.
            if not start and not problem and rows and all(bounds(r) is not None for r in rows):
                edge_samples[direction] = (rows, total)
            if not start and problem in ('HTTP 400', 'HTTP 422'):
                problems['range sort rejected'] += 1
            # Exhaustive only if one valid unfiltered first page covers all
            # advertised rows, has usable IPv4 bounds, and no duplicate IDs.
            ids = [row_id(row) for row in rows]
            if start == 0 and not problem and len(rows) == total and all(bounds(r) for r in rows) and (
                len(set(ids)) == len(ids) and all(ids) or not rows
            ):
                complete = True
        run('shallow unfiltered pages', [('desc', 0), ('asc', 0), ('desc', 500), ('asc', 500)], edge, edge_result)
        # Midpoint search over both sort directions. It searches only the half
        # nearest either edge, never blindly requesting the failed deep tail.
        # The order/snapshot need not be perfect for positive data: read actual
        # bounds, stop on malformed or unsorted pages, and claim no negatives.
        remaining = unresolved()
        if remaining and {'asc', 'desc'} <= edge_samples.keys():
            lock = Lock()
            memo = {}
            asc, total = edge_samples['asc']
            desc, other_total = edge_samples['desc']
            def keys(rows, key):
                return [key(span[0]) for r in rows if (span := bounds(r)) is not None]
            def ordered(values, reverse=False):
                return values == sorted(values, reverse=reverse)
            for encode in (lambda x: x, lambda x: str(IPv4Address(x))):
                first, last = keys(asc, encode), keys(desc, encode)
                if total == other_total and first and last and first[0] < last[0] and ordered(first) and ordered(last, True):
                    break
            else:
                encode = None
            if encode and total > 1000 and not STOP.intersection(problems):
                midpoint = (total//2)//500
                mids = []
                def get_mid(value):
                    rows, remote_total, error = accept(value)
                    if not error and remote_total == total:
                        mids.extend(keys(rows, encode))
                run('ordered midpoint probe', [midpoint],
                    lambda idx: page([], idx*500, min(total,(idx+1)*500),
                                     {'field': 'first_ip', 'keyword': 'asc'}), get_mid)
            else:
                mids = []
            if mids and ordered(mids):
                mid = mids[0]
                # Search one boundary per interval (its first IP). General
                # containment still uses overlap/ID/BU or actual matching rows.
                def locate(span):
                    a, _ = span
                    wanted = encode(a)
                    descending = wanted > mid
                    direction = 'desc' if descending else 'asc'
                    lo, hi = 2, min(48, (total-1)//500, (total+999)//1000 + 1)
                    collected = []
                    issue = None
                    for _ in range(7):
                        if lo > hi or time.monotonic() >= deadline:
                            break
                        index = (lo + hi) // 2
                        cache_key = (direction, index)
                        with lock:
                            known = memo.get(cache_key)
                        if known is None:
                            known = page([], index * 500, min(total, (index + 1)*500),
                                         {'field': 'first_ip', 'keyword': direction})
                            with lock:
                                memo[cache_key] = known
                                counters['ordered page API calls'] += 1
                        rows, reported, issue = known
                        collected.extend(rows)
                        vals = keys(rows, encode)
                        if issue or not vals or reported != total or not ordered(vals, descending):
                            break
                        before, after = (wanted > vals[0], wanted < vals[-1]) if descending else (wanted < vals[0], wanted > vals[-1])
                        if before:
                            hi = index - 1
                        elif after:
                            lo = index + 1
                        else:
                            break
                    return collected, None, issue
                run('ordered boundary searches', remaining[:12], locate, accept)

    rows = merge_rows(kept)
    count_missing = len(unresolved())
    return LookupResult(rows, {'requests_by_stage': dict(counters), 'issues': dict(problems),
                              'targets': len(targets), 'targets_without_named_coverage': count_missing,
                              'matching_range_rows': len(rows),
                              'scope': 'complete small list' if complete else 'positive evidence only'}, complete)


def recover_linked_ranges(session, ids, spans):
    """Ask for the IDs attached to exact in-scope hosts, only once per run."""
    rows, _, issue = range_details(session, ids)
    original = merged_spans(spans)
    ends = [b for _, b in original]
    matching = []
    for row in rows:
        span = bounds(row)
        if not span:
            continue
        a,b = span
        i = bisect_left(ends, a)
        if i < len(original) and original[i][0] <= b:
            matching.append(row)
    return matching, issue


def small_addresses(records, *, max_width=16, budget=4000):
    spans = {span for rec in records if (span := ipv4_bounds(rec)) is not None}
    # Preserve single-address priority. Do not enumerate large ranges, and
    # never imply that a cap represents full verification.
    ips = set()
    for lo, hi in sorted(spans, key=lambda span: (span[1]-span[0], span[0])):
        if hi-lo+1 > max_width:
            break
        if len(ips) + hi-lo+1 > budget:
            break
        ips.update(range(lo, hi+1))
    return [str(IPv4Address(i)) for i in sorted(ips)]


def exact_service_batch(active, path, ips, *, extract):
    """Positive evidence from batched filters, narrowed to actual queried IPs."""
    selected = set(ips)
    diagnostics = {}
    rows, complete = checked_pages(active, path, 'external_services',
        [filter_by('ip_address', 'in', list(ips))], limit=200, page_size=100, diagnostics=diagnostics)
    exact = []
    for row in rows:
        matched = selected.intersection(extract(row.get('ip_address')))
        if matched:
            exact.append(dict(row, ip_address=sorted(matched)))
    issues = set(diagnostics.get('page_issues', ()))
    return exact, complete and len(exact) == len(rows), issues

# BiGPerm 8.5.6 automatic Xpanse verification
DEFAULT_RECOVERY_PREFIX = 'Xpanse default-order range recovery:'
DEFAULT_RECOVERY_STAGE = 'default-order range recovery'
DEFAULT_RECOVERY_SECONDS = 420
DEFAULT_RECOVERY_REQUESTS = 600
DEFAULT_RECOVERY_SOCKET_TIMEOUT = 20
DEFAULT_RECOVERY_ROW_LIMIT = 50_000


def _recover_offset_catalog_for_positives(session, path, records, rows, *, extract, progress=None,
                            check_connection=None, clock=time.monotonic, pool=RANGE_POOL,
                            seconds=DEFAULT_RECOVERY_SECONDS, max_requests=DEFAULT_RECOVERY_REQUESTS):
    """Read a bounded default-order catalog; retain positives even on partial coverage."""
    from hashlib import sha256
    from loaded_ips import catalog_ipv4_rows

    targets = sorted({span for r in records if (span := ipv4_bounds(r)) is not None})
    target_union = merged_spans(targets)
    target_ends = [b for _, b in target_union]
    found, named, seen = [], set(), set()
    issues = Counter()
    calls = checked = received = 0
    total = None
    complete = True
    stop = Event()
    deadline = clock() + seconds
    terminal = STOP | {'HTTP 402'}
    retryable = {'request failed', 'request timed out', 'HTTP 408', 'HTTP 500',
                 'HTTP 502', 'HTTP 503', 'HTTP 504', 'short default-order page'}

    def retain(page, keep):
        for row in page:
            span = bounds(row)
            if span is None:
                continue
            a, b = span
            i = bisect_left(target_ends, a)
            if i < len(target_union) and target_union[i][0] <= b:
                if keep:
                    found.append(row)
                if dao_names(row.get('dodin_area_of_operations'), extract):
                    named.add(span)

    def finish():
        cover = merged_spans(named)
        ends = [b for _, b in cover]
        missing = 0
        for a, b in targets:
            i = bisect_left(ends, b)
            missing += i == len(ends) or cover[i][0] > a
        return found, calls, issues, missing, {
            'rows_received': received, 'advertised_rows': total, 'pages_checked': checked,
            'ipv4_complete': complete and checked > 0 and received == total,
        }

    def fetch(lo, hi):
        if stop.is_set() or clock() >= deadline:
            return [], None, 'default-order recovery time budget reached'
        # Do not sort or filter: the live default-order response exposes bounds
        # that were absent from some successful sorted replies.
        page, advertised, issue = _checked_page(session, path, KEY, [], lo, hi)
        if issue in terminal:
            stop.set()
        return page, advertised, issue

    def wave(windows):
        nonlocal calls
        pending = {}
        for lo, hi in windows:
            if calls >= max_requests or clock() >= deadline or stop.is_set() or session.rate_limited.is_set():
                break
            if check_connection:
                check_connection()
            calls += 1
            pending[pool.submit(fetch, lo, hi)] = (lo, hi)
        if progress:
            progress(f'{DEFAULT_RECOVERY_PREFIX} {calls} / {max_requests} requests attempted')
        if not pending:
            return {}
        done, late = wait(pending, timeout=max(0, deadline-clock()))
        if late:
            stop.set()
            for task in late:
                task.cancel()
            issues['default-order recovery time budget reached'] += len(late)
        return {pending[task]: task.result() for task in done}

    def bad(window, result):
        lo, hi = window
        page, advertised, issue = result
        if issue:
            return issue
        if total is not None and advertised != total:
            return 'default-order advertised total changed'
        expected = min(hi, advertised) - lo
        # The first nonempty reply can establish a smaller server page size.
        if len(page) != expected and not (lo == 0 and 0 < len(page) < expected):
            return 'short default-order page'
        return None

    def accept(page):
        nonlocal checked, received, complete
        checked += 1
        received += len(page)
        keys = {sha256(json.dumps(r, sort_keys=True, separators=(',', ':')).encode()).digest()
                for r in page}
        if len(keys) != len(page) or not keys.isdisjoint(seen):
            complete = False
            issues['default-order row repeated'] += 1
        seen.update(keys)
        _, _, invalid = catalog_ipv4_rows([r for r in page if bounds(r) is None])
        if invalid:
            complete = False
            issues['default-order unusable range boundaries'] += invalid
        retain(page, True)

    retain(rows, False)
    if not finish()[3] or session.rate_limited.is_set():
        return finish()
    try:
        first = (0, 500)
        # Retry the same offset; if a page-size rejection occurs, learn the
        # smaller stride from offset zero. Never jump over a missing page.
        for attempt in range(3):
            result = wave([first]).get(first)
            if result is None:
                break
            problem = bad(first, result)
            if not problem:
                page, total, _ = result
                accept(page)
                break
            retain(result[0], True)
            issues[problem] += 1
            if problem in {'HTTP 400', 'HTTP 422'} and first[1] > 100:
                first = (0, 100)
            elif problem not in retryable:
                break
        if total is None or received == total:
            return finish()
        if total > DEFAULT_RECOVERY_ROW_LIMIT:
            complete = False
            issues['default-order catalog row limit reached'] += 1
        stride, end = received, min(total, DEFAULT_RECOVERY_ROW_LIMIT)
        for start in range(stride, end, stride * 4):
            if calls >= max_requests or clock() >= deadline or stop.is_set() or session.rate_limited.is_set():
                complete = False
                break
            windows = [(lo, min(lo + stride, end))
                       for lo in range(start, min(start + stride * 4, end), stride)]
            results = wave(windows)
            retry = [key for key, response in sorted(results.items()) if bad(key, response) in retryable]
            if retry:
                for key, reply in wave(retry).items():
                    # Recovered pages can establish coverage. Retain genuine
                    # positives from the earlier response too, if it had rows.
                    issues[bad(key, results[key])] += 1
                    retain(results[key][0], True)
                    results[key] = reply
            for key in windows:
                if key not in results:
                    complete = False
                    continue
                reply = results[key]
                problem = bad(key, reply)
                if problem:
                    complete = False
                    issues[problem] += 1
                    retain(reply[0], True)
                else:
                    accept(reply[0])
            if received == total or not finish()[3]:
                break
        if received != total:
            if session.rate_limited.is_set():
                issues['HTTP 429'] += 1
            elif clock() >= deadline:
                issues['default-order recovery time budget reached'] += 1
            elif calls >= max_requests:
                issues['default-order recovery request limit reached'] += 1
        return finish()
    finally:
        stop.set()



# BiGPerm 8.5.6 cursor-scoped Xpanse verification

def _cursor_native_ipv6(row):
    """Recognize the observed dual-family list schema without guessing fields."""
    from ipaddress import IPv6Address

    # The live audit found these exact nulls on the alternate schema. A
    # missing, non-null, or conflicting IPv4 field is not the same shape.
    if 'cidr' in row or not all(key in row and row[key] is None
                               for key in ('first_ip', 'last_ip', 'ips_count')):
        return False
    other_bounds = ('start_ip', 'end_ip', 'from_ip', 'to_ip', 'ip_address',
                    'first_ip_address', 'last_ip_address', 'start_address',
                    'end_address', 'network', 'prefix', 'range', 'ip_range',
                    'ipv4_cidr', 'ipv4_start', 'ipv4_end', 'first_ipv4', 'last_ipv4',
                    'ipv6_cidr', 'ipv6_prefix', 'ipv6_range')
    if any(row.get(key) not in (None, '') for key in other_bounds):
        return False
    values = (row.get('first_ipv6'), row.get('last_ipv6'))
    if not all(isinstance(s, str) and 0 < len(s) <= 64 and '%' not in s for s in values):
        return False
    try:
        lo, hi = (int(IPv6Address(s.strip())) for s in values)
    except ValueError:
        return False
    mapped_start = 0xffff << 32
    mapped_end = mapped_start + 0xffffffff
    # Check the entire interval, not just whether either endpoint is mapped.
    return lo <= hi and (hi < mapped_start or lo > mapped_end)


def _cursor_count(value):
    if isinstance(value, str) and 0 < len(value) <= 10 and value.isascii() and value.isdecimal():
        value = int(value)
    return value if type(value) is int and 0 <= value <= 9_999_999_999 else None


def recover_default_catalog(session, path, records, rows, *, extract, progress=None,
                            check_connection=None, clock=time.monotonic, pool=RANGE_POOL,
                            seconds=DEFAULT_RECOVERY_SECONDS, max_requests=DEFAULT_RECOVERY_REQUESTS,
                            sleep=time.sleep):
    """Follow one live token chain; only it can certify fallback range coverage."""
    from hashlib import sha256
    from loaded_ips import catalog_ipv4_rows

    targets = sorted({span for rec in records if (span := ipv4_bounds(rec)) is not None})
    union = merged_spans(targets)
    ends = [b for _, b in union]
    found, named = [], set()
    row_keys, token_keys = set(), set()
    issues = Counter()
    calls = pages = received = v4 = v6 = invalid = 0
    total = token = None
    deadline = clock() + seconds
    retryable = {408, 500, 502, 503, 504}

    def retain(row, span, *, keep):
        if span is None:
            return
        a, b = span
        i = bisect_left(ends, a)
        if i < len(ends) and union[i][0] <= b:
            if keep:
                found.append(row)
            if dao_names(row.get('dodin_area_of_operations'), extract):
                named.add(span)

    def count_missing():
        cover = merged_spans(named)
        cover_ends = [b for _, b in cover]
        return sum((i := bisect_left(cover_ends, b)) == len(cover) or cover[i][0] > a
                   for a, b in targets)

    def finish(*, terminal=False, fallback=False):
        return found, calls, issues, count_missing(), {
            'rows_received': received, 'advertised_rows': total, 'pages_checked': pages,
            'pagination_complete': terminal,
            'ipv4_complete': terminal and invalid == 0 and v4 + v6 == total,
            'ipv4_rows': v4, 'ipv6_excluded': v6, 'unusable_rows': invalid,
            'offset_positive_fallback': fallback,
        }

    for row in rows:
        retain(row, bounds(row), keep=False)
    if not count_missing():
        return finish()

    while True:
        body = {'search_from': 0, 'search_to': 100, 'filters': [], 'use_page_token': True}
        if token is not None:
            body['next_page_token'] = token
        if progress and not pages and token is None:
            progress('Xpanse range cursor: requesting the first page')
        for attempt in range(3):
            if session.rate_limited.is_set():
                issues['HTTP 429'] += 1
                return finish()
            if clock() >= deadline:
                issues['cursor time budget reached'] += 1
                return finish()
            if calls >= max_requests:
                issues['cursor request limit reached'] += 1
                return finish()
            if check_connection:
                check_connection()
            calls += 1
            status = None
            try:
                status, response = session.post(path, {'request_data': body})
            except TimeoutError:
                issue, retry = 'cursor request timed out', True
            except Exception:
                issue, retry = 'cursor request failed', True
            else:
                if status == 200:
                    break
                issue = f'HTTP {status}' if type(status) is int and 100 <= status <= 599 else 'unexpected cursor status'
                retry = type(status) is int and status in retryable
            issues[issue] += 1
            if not retry or attempt == 2:
                # An explicit initial compatibility rejection can use the
                # previous positive lookup, never as evidence of absence.
                if pages == 0 and status in (400, 422) and calls < max_requests and clock() < deadline:
                    hits, used, notes, _, _ = _recover_offset_catalog_for_positives(
                        session, path, records, rows, extract=extract, progress=progress,
                        check_connection=check_connection, clock=clock, pool=pool,
                        seconds=min(150, deadline-clock()), max_requests=min(48, max_requests-calls))
                    calls += used
                    issues.update(notes)
                    for row in hits:
                        retain(row, bounds(row), keep=True)
                    return finish(fallback=True)
                return finish()
            delay = 2 ** attempt
            if clock() + delay >= deadline:
                issues['cursor time budget reached'] += 1
                return finish()
            sleep(delay)

        reply = response.get('reply') if isinstance(response, dict) else None
        page = reply.get(KEY) if isinstance(reply, dict) else None
        if not isinstance(page, list) or len(page) > 100 or any(not isinstance(row, dict) for row in page):
            issues['unexpected cursor range page schema'] += 1
            return finish()
        # Also retain valid overlapping evidence if metadata on this page
        # prevents using it as part of a completed negative check.
        old_named = len(named)
        spans = [bounds(row) for row in page]
        for row, span in zip(page, spans):
            retain(row, span, keep=True)
        if clock() >= deadline:
            issues['cursor time budget reached'] += 1
            return finish()
        this_total = _cursor_count(reply.get('total_count'))
        result_count = reply.get('result_count')
        if this_total is None or (result_count is not None and _cursor_count(result_count) != len(page)):
            issues['invalid cursor range count metadata'] += 1
            return finish()
        if total is None:
            total = this_total
        elif total != this_total:
            issues['cursor advertised total changed'] += 1
            return finish()
        if total > DEFAULT_RECOVERY_ROW_LIMIT:
            issues['cursor range row limit reached'] += 1
            return finish()
        fingerprints = {sha256(json.dumps(row, sort_keys=True, separators=(',', ':')).encode()).digest()
                        for row in page}
        if len(fingerprints) != len(page) or not fingerprints.isdisjoint(row_keys):
            issues['cursor range row repeated'] += 1
            return finish()
        row_keys.update(fingerprints)
        pages += 1
        received += len(page)
        if received > total:
            issues['cursor received more rows than advertised'] += 1
            return finish()
        for row, span in zip(page, spans):
            alternate_present = row.get('first_ipv6') is not None or row.get('last_ipv6') is not None
            if span is not None and not alternate_present:
                v4 += 1
            elif span is None and (_cursor_native_ipv6(row) or (not alternate_present and 'cidr' not in row
                    and catalog_ipv4_rows([row])[1] == 1)):
                v6 += 1
            else:
                invalid += 1
                issues['cursor unusable range boundaries'] += 1
        if progress and (pages == 1 or pages % 5 == 0 or received == total):
            progress(f'Xpanse range cursor: {received} / {total} rows received')
        token = reply.get('next_page_token')
        if token is None or token == '':
            if received != total:
                issues['cursor ended before advertised total'] += 1
                return finish()
            if check_connection:
                check_connection()
            return finish(terminal=True)
        if not isinstance(token, str) or not token.strip() or len(token) > 65_536 or not page:
            issues['invalid range continuation page'] += 1
            return finish()
        key = sha256(token.encode('utf-8', errors='surrogatepass')).digest()
        if key in token_keys:
            issues['range continuation token repeated'] += 1
            return finish()
        token_keys.add(key)
        if len(named) > old_named and not count_missing():
            # All loaded spans now have named range evidence. No negative
            # depends on finishing this walk, so return positives promptly.
            return finish()
