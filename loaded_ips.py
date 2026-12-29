"""Auditable, bounded results for the Loaded IPs panel. No static inventory lookup."""
from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict, deque
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from ipaddress import IPv4Address, ip_address, ip_network
from hashlib import sha256
import json
from itertools import islice
from threading import Event, Lock
import re
import time

STATUSES = {'named', 'unknown_dao', 'no_match', 'partial', 'incomplete', 'unchecked', 'owned_range_miss'}
MAX_HITS = 256
MAX_LABELS = 16


def _checked_page(session, path, key, filters, start, end, *, sort=None):
    request = {'search_from': start, 'search_to': end, 'filters': filters}
    if sort:
        request['sort'] = sort
    try:
        code, payload = session.post(path, {'request_data': request})
    except TimeoutError:
        return [], None, 'request timed out'
    except Exception:
        return [], None, 'request failed'
    reply = payload.get('reply') if isinstance(payload, dict) else None
    batch = reply.get(key) if isinstance(reply, dict) else None
    total = reply.get('total_count') if isinstance(reply, dict) else None
    if isinstance(total, str) and re.fullmatch(r'[0-9]{1,10}', total):
        total = int(total)
    if code != 200:
        issue = f'HTTP {code}' if type(code) is int and 100 <= code <= 599 else 'unexpected HTTP status'
        return [], None, issue
    if not isinstance(batch, list):
        return [], None, 'missing row list'
    count = reply.get('result_count')
    valid_total = type(total) is int and 0 <= total <= 9_999_999_999
    issue = None
    if not valid_total or total < start + len(batch):
        issue = 'missing or invalid total count'
    elif len(batch) > end-start or not all(isinstance(item, dict) for item in batch):
        issue = 'unexpected page shape'
    elif count is not None and str(count) != str(len(batch)):
        issue = 'inconsistent result count'
    return [item for item in batch[:end-start] if isinstance(item, dict)], total if valid_total else None, issue


def checked_pages(session, path, key, filters, *, limit, page_size, progress=None, workers=1, diagnostics=None):
    """Return positive evidence and whether the advertised offset scope was covered.

    Once the first page establishes the effective stride, fetch known offsets in
    bounded parallel waves. A malformed, missing, short, or repeated page prevents
    a definitive miss but does not erase good evidence from other pages.
    """
    deadline = time.monotonic() + 120
    first, total, issue = _checked_page(session, path, key, filters, 0, min(page_size, limit))
    # Diagnostics contain only local counters and allowlisted reasons, never API bodies.
    issues = Counter()
    pages_checked = 1
    pages_planned = 1
    def finish(rows, complete):
        if pages_checked < pages_planned:
            issues['page scheduling deadline reached'] += pages_planned - pages_checked
        if diagnostics is not None:
            diagnostics.update(advertised_rows=total, pages_checked=pages_checked,
                               pages_planned=pages_planned, page_issues=dict(issues))
        return rows, complete

    if issue:
        issues[issue] += 1
        return finish(first, False)
    if len(first) == total:
        return finish(first, True)
    if not first:
        issues['first page shorter than advertised'] += 1
        return finish([], False)
    stride, stop = len(first), min(total, limit)
    offsets = range(stride, stop, stride)
    pages_planned = 1 + len(offsets[:599])
    if total > limit:
        issues['catalog row limit reached'] += 1
    if len(offsets) > 599:
        issues['catalog page limit reached'] += 1
    complete = not issues
    rows = list(first)
    def signature(batch):
        return sha256(json.dumps(batch, sort_keys=True, separators=(',', ':')).encode()).digest()
    seen = {signature(first)}
    def fetch(start):
        end = min(start + stride, stop)
        batch, reported, problem = _checked_page(session, path, key, filters, start, end)
        if not problem:
            if reported != total:
                problem = 'advertised total changed'
            elif len(batch) != end-start:
                problem = 'short page'
        return batch, problem
    def accept(batch, problem):
        nonlocal complete, pages_checked
        pages_checked += 1
        sig = signature(batch)
        if problem:
            issues[problem] += 1
        if sig in seen:
            issues['repeated page'] += 1
        if problem or sig in seen:
            complete = False
        if batch and sig not in seen:
            seen.add(sig)
            rows.extend(batch)

    width = max(1, min(8, workers))
    if width == 1:
        for start in offsets[:599]:
            if time.monotonic() >= deadline:
                break
            accept(*fetch(start))
    else:
        # Keep a rolling queue: a slow request does not block counting or scheduling
        # the other completed requests. Never queue the entire tenant catalog.
        remaining = iter(offsets[:599])
        total_pages = 1 + len(offsets[:599])
        finished_pages = 1
        by_offset = {0: first}

        def report():
            if progress:
                progress(f'Xpanse catalog pages: {finished_pages:,} / {total_pages:,} pages returned; {len(rows):,} rows received')

        report()
        with ThreadPoolExecutor(max_workers=width) as pool:
            inflight = {}

            def submit():
                if time.monotonic() < deadline and (start := next(remaining, None)) is not None:
                    inflight[pool.submit(fetch, start)] = start

            for _ in range(width):
                submit()
            while inflight:
                done, _ = wait(inflight, return_when=FIRST_COMPLETED)
                for task in done:
                    offset = inflight.pop(task)
                    before = len(rows)
                    accept(*task.result())
                    if len(rows) > before:
                        by_offset[offset] = rows[before:]
                    finished_pages += 1
                    report()
                    submit()
        rows = [row for offset in sorted(by_offset) for row in by_offset[offset]]
    return finish(rows, complete and len(rows) == total)


# Xpanse reports totals for the authorized API scope, not for every tenant user.
# Retry reads only. Do not hammer a rate-limited endpoint or retry access denials.
def _temporary(problem):
    return problem in {'HTTP 408', 'HTTP 500', 'HTTP 502', 'HTTP 503', 'HTTP 504',
                       'request timed out', 'request failed'}


def recover_range_catalog(session, path, *, limit, progress, diagnostics):
    """Fetch Owned IPv4 Ranges; recover only failed offsets, not a second full scan."""
    deadline = time.monotonic() + 180  # scheduling limit, not an in-flight timeout
    key = 'external_ip_address_ranges'
    sort = {'field': 'first_ip', 'keyword': 'asc'}
    attempts = Counter()
    issues = Counter()
    planned = attempted = retry_calls = recovered = 0
    total = None
    # Results use the same explicit order and advertised total for both passes.
    def page(start, end):
        return _checked_page(session, path, key, [], start, end, sort=sort)

    def check(start, end):
        rows, reported, reason = page(start, end)
        if reason is None:
            if reported != total:
                reason = 'advertised total changed'
            elif len(rows) != end - start:
                reason = 'short page'
        return rows, reason

    first, total, first_issue = page(0, min(500, limit))
    if first_issue in {'HTTP 400', 'HTTP 422'} and time.monotonic() < deadline:
        # Some deployments may reject the documented sort. In that case keep
        # their default ordering consistently across all requests in this run.
        attempts[first_issue] += 1
        retry_calls += 1
        sort = None
        first, total, first_issue = page(0, min(500, limit))
    if _temporary(first_issue) and time.monotonic() < deadline:
        attempts[first_issue] += 1
        retry_calls += 1
        time.sleep(0.35)
        first, total, first_issue = page(0, min(100, limit))
    by_offset = {0: first}
    failed = []
    planned = attempted = 1
    if first_issue:
        issues[first_issue] += 1
    elif not first and total:
        issues['first page shorter than advertised'] += 1
    elif first and total > len(first):
        stop, stride = min(limit, total), len(first)
        offsets = range(stride, stop, stride)
        if len(offsets) > 599:
            issues['catalog page limit reached'] += 1
        planned += len(offsets[:599])
        # Small waves reduce backend load; a 429 stops scheduling new waves.
        pending = iter(offsets[:599])
        with ThreadPoolExecutor(max_workers=3) as pool:
            while time.monotonic() < deadline:
                wave = list(islice(pending, 3))
                if not wave:
                    break
                jobs = [(start, min(start + stride, stop),
                         pool.submit(check, start, min(start + stride, stop))) for start in wave]
                for start, end, job in jobs:
                    rows, reason = job.result()
                    attempted += 1
                    if rows:
                        by_offset[start] = rows
                    if reason:
                        failed.append((start, end, reason))
                        attempts[reason] += 1
                if progress:
                    progress(f'Xpanse catalog pages: {attempted:,} / {planned:,} page requests finished')
                if any(reason == 'HTTP 429' for _, _, reason in failed[-3:]):
                    break
        if attempted < planned:
            issues['page scheduling stopped'] += planned - attempted

        stop_retry = any(reason == 'HTTP 429' for _, _, reason in failed)
        for start, end, first_reason in failed:
            # A smaller window may avoid an expensive or oversized server response.
            # Commit the replacements only if every offset in this gap validates.
            if (_temporary(first_reason) or first_reason == 'short page') and not stop_retry:
                if progress and not recovered:
                    progress('Xpanse: recovering failed owned IPv4 range pages')
                parts = []
                reason = None
                for lo in range(start, end, 100):
                    if retry_calls >= 150 or time.monotonic() >= deadline:
                        reason = 'range recovery budget reached'
                        break
                    retry_calls += 1
                    time.sleep(0.12)
                    sub, reason = check(lo, min(lo + 100, end))
                    if reason:
                        if reason in {'HTTP 429', 'HTTP 401', 'HTTP 403', 'advertised total changed'}:
                            stop_retry = True
                        break
                    parts.extend(sub)
                if reason is None and len(parts) == end - start:
                    by_offset[start] = parts
                    recovered += 1
                    continue
                # Keep any genuine rows returned in the failed window, but do
                # not concatenate overlapping original/recovery windows.
                if len(parts) > len(by_offset.get(start, ())):
                    by_offset[start] = parts
                if reason and reason != first_reason:
                    issues[reason] += 1
            issues[first_reason] += 1

    if total is not None and total > limit:
        issues['catalog row limit reached'] += 1
    seen_pages = set()
    seen_ids = set()
    rows = []
    for _, batch in sorted(by_offset.items()):
        if not batch:
            continue
        sig = sha256(json.dumps(batch, sort_keys=True, separators=(',', ':')).encode()).digest()
        if sig in seen_pages:
            issues['repeated page'] += 1
            continue
        seen_pages.add(sig)
        for row in batch:
            rid = row.get('range_id')
            if type(rid) in (int, str) and str(rid).strip():
                if str(rid) in seen_ids:
                    issues['repeated range ID'] += 1
                    continue
                seen_ids.add(str(rid))
            rows.append(row)
    # Keep only a few offset counters for troubleshooting; never provider bodies.
    missing = [start for start, end, _ in failed if len(by_offset.get(start, ())) < end - start]
    diagnostics.update(advertised_rows=total, pages_checked=attempted, pages_planned=planned,
                       failed_offsets=missing[:6],
                       recovered_pages=recovered, retry_requests=retry_calls,
                       initial_page_issues=dict(attempts), page_issues=dict(issues))
    return rows, not issues and total == len(rows)


ASSET_IP_FIELDS = ('ip_address', 'public_ips', 'external_ips', 'ips', 'recent_ips', 'last_sampled_ip')
_RESPONSIVE_TYPES = frozenset({'OWNED_RESPONSIVE_IP', 'UNASSOCIATED_RESPONSIVE_IP', 'RESPONSIVE_IP'})


def is_responsive_asset(row):
    return any(re.sub(r'[^A-Z0-9]+', '_', str(row.get(key) or '').strip().upper()) in _RESPONSIVE_TYPES
               for key in ('asset_type', 'type'))


def asset_ipv4s(row, extract):
    """Read structured address fields; allow an IP name only for a responsive-IP asset."""
    values = [item for key in ASSET_IP_FIELDS for item in extract(row.get(key))]
    if is_responsive_asset(row):
        values.extend(item for key in ('name', 'asset_name') for item in extract(row.get(key)))
    ips = set()
    for value in values:
        try:
            ips.add(str(IPv4Address(value)))
        except (TypeError, ValueError):
            continue
    return sorted(ips)


def _bp871_legacy_asset_window(session, path, batch, *, by_name=False, extract):
    # Preserve the normal IP filter; the documented name filter is a targeted
    # compatibility path, not proof that no general or responsive asset exists.
    field, value = ('name', batch[0]) if by_name else ('ip_address', list(batch))
    diagnostics = {}
    rows, complete = checked_pages(session, path, 'assets_internet_exposure',
        [{'field': field, 'operator': 'in', 'value': value}], limit=200, page_size=100, diagnostics=diagnostics)
    selected = set(batch)
    exact = []
    named_rows = 0
    for row in rows:
        ips = selected.intersection(asset_ipv4s(row, extract))
        if not ips:
            continue
        if by_name:
            if not is_responsive_asset(row):
                continue
            if not any(selected.intersection(extract(row.get(key))) for key in ('name', 'asset_name')):
                continue
        named_rows += 1
        # Limit returned address evidence to the queried IPs; a result's other
        # addresses are not used to mark an unrelated input as responsive.
        exact.append(dict(row, _bigperm_exact_ips=sorted(ips)))
    problems = list(diagnostics.get('page_issues', {}))
    if rows and named_rows != len(rows):
        problems.append('response contains rows outside the exact query or missing IP evidence')
    if not complete and not problems:
        problems.append('pagination not verified')
    return exact, complete and named_rows == len(rows), problems


class AssetRecoveryBudget:
    """Cap extra asset queries per enrichment, shared by all batch workers."""
    def __init__(self, limit=64):
        self.remaining = limit
        self.lock = Lock()
        self.stopped = False

    def allow(self):
        with self.lock:
            if self.stopped or not self.remaining:
                return False
            self.remaining -= 1
            return True

    def stop(self):
        with self.lock:
            self.stopped = True


# Share the pool across enrichments: even an OS-level DNS or I/O stall cannot
# create a new set of straggler threads every time the user reruns a lookup.
_TARGET_POOL = ThreadPoolExecutor(max_workers=12, thread_name_prefix='xpanse-target')
TARGET_IDLE_SECONDS = 40
TARGET_MAX_SECONDS = 180


class _TargetSession:
    """Stop scheduling API calls on expiry; never accept a late reply."""
    def __init__(self, session, deadline):
        self._session = session
        self._deadline = deadline
        self.stopped = Event()

    def post(self, *args, **kwargs):
        if self.stopped.is_set() or time.monotonic() >= self._deadline:
            raise TimeoutError('target lookup deadline')
        result = self._session.post(*args, **kwargs)
        if self.stopped.is_set() or time.monotonic() >= self._deadline:
            raise TimeoutError('target lookup deadline')
        return result


def _run_target_queue(initial, session, work, accept, *, progress=None):
    """Publish completed work; cancel unstarted work and detach from late calls."""
    service_queue = deque(task for task in initial if task[0] == 'service')
    asset_queue = deque(task for task in initial if task[0] != 'service')
    total = len(initial)
    started = time.monotonic()
    deadline = started + min(TARGET_MAX_SECONDS, 90 + max(0, total - 24))
    idle_deadline = started + TARGET_IDLE_SECONDS
    target_session = _TargetSession(session, deadline)
    pending = {}
    done = 0
    def report():
        if progress:
            progress(f'Xpanse: {done:,} / {total:,} asset/service lookups finished')

    report()
    asset_active = 0
    try:
        while service_queue or asset_queue or pending:
            now = time.monotonic()
            if now < min(deadline, idle_deadline):
                while len(pending) < 12:
                    if asset_queue and asset_active < 3:
                        task = asset_queue.popleft()
                        asset_active += 1
                    elif service_queue:
                        task = service_queue.popleft()
                    else:
                        break
                    pending[_TARGET_POOL.submit(work, target_session, task)] = task
            finished = [f for f in pending if f.done()]
            if not finished:
                remaining = min(deadline, idle_deadline) - time.monotonic()
                if remaining > 0 and pending:
                    finished, _ = wait(pending, timeout=remaining, return_when=FIRST_COMPLETED)
                if not finished:
                    break
            for future in finished:
                task = pending.pop(future)
                asset_active -= task[0] != 'service'
                try:
                    result = future.result()
                except Exception:
                    result = None  # never expose raw tenant errors in telemetry
                extra = accept(task, result)
                for task in extra:
                    (service_queue if task[0] == 'service' else asset_queue).append(task)
                total += len(extra)
                done += 1
            report()
            if time.monotonic() >= deadline:
                break
            idle_deadline = time.monotonic() + TARGET_IDLE_SECONDS
    finally:
        target_session.stopped.set()
        for future in pending:
            future.cancel()
        # No executor context manager here: shutdown(wait=True) would recreate
        # the hang if a worker is still blocked in the resolver or transport.
    unfinished = [*pending.values(), *asset_queue, *service_queue]
    return unfinished


_ASSET_STOP = frozenset({'HTTP 429', 'HTTP 401', 'HTTP 402', 'HTTP 403'})


def _first_target_assets(session, path, batch, *, extract, budget):
    rows, ok, problems = _asset_window(session, path, batch, extract=extract)
    if ok:
        note = 'Get All Assets IP filter complete (includes responsive-IP asset rows returned by the API).'
        return rows, set(batch), {ip: note for ip in batch}, []
    if any(p in _ASSET_STOP for p in problems):
        budget.stop()
    note = 'Get All Assets IP filter: ' + ', '.join(problems) + '.'
    return rows, set(), {ip: note for ip in batch}, problems


def _recover_target_asset(session, path, ip, *, multi, problems, extract, budget):
    rows, verified, detail = [], set(), []
    # A failed initial batch never certifies a miss. The single-IP filter can;
    # an exact responsive name remains a positive-evidence-only fallback.
    if (multi or any(_temporary(p) for p in problems)) and budget.allow():
        if any(_temporary(p) for p in problems):
            time.sleep(0.25)
        recovered, good, why = _bp871_recover_exact_assets(session, path, [ip], extract=extract)
        rows.extend(recovered)
        if good:
            return rows, {ip}, {ip: 'Exact single-IP asset retry complete.'}
        detail.append('Exact single-IP asset retry: ' + ', '.join(why) + '.')
        if any(p in _ASSET_STOP for p in why):
            budget.stop()
        if recovered:
            # Exact positive rows are useful even when the endpoint was not
            # fully paged. Do not risk losing them on a subsequent name call.
            return rows, verified, {ip: ' '.join(detail)}
    if budget.allow():
        found, _, why = _asset_window(session, path, [ip], by_name=True, extract=extract)
        rows.extend(found)
        if any(p in _ASSET_STOP for p in why):
            budget.stop()
        if found:
            detail.append('Responsive IP matched by exact asset name.')
        elif why:
            detail.append('Responsive-IP name lookup: ' + ', '.join(why) + '.')
        else:
            detail.append('No exact responsive-IP name match; this does not replace the asset IP check.')
    else:
        detail.append('Responsive-IP name lookup not run (recovery limit or API access/rate response).')
    return rows, verified, {ip: ' '.join(detail)}


def fetch_target_assets(session, path, batch, *, extract, budget):
    """Single-call compatibility helper for endpoint fixtures and direct callers."""
    rows, verified, notes, problems = _first_target_assets(session, path, batch, extract=extract, budget=budget)
    if problems and not any(p in _ASSET_STOP for p in problems):
        for ip in batch:
            got, checked, extra = _recover_target_asset(session, path, ip, multi=len(batch) > 1,
                problems=problems, extract=extract, budget=budget)
            rows.extend(got)
            verified.update(checked)
            notes[ip] += ' ' + extra[ip]
    return rows, verified, notes


def run_target_lookups(session, service_targets, batches, *, asset_path, query_service, extract, progress, recovery_ips=None):
    """Schedule responsive-IP recovery per IP, not as a long serial batch future."""
    service_rows, asset_rows = [], []
    service_ok, asset_ok = set(), set()
    service_notes, asset_notes = {}, {}
    budget = AssetRecoveryBudget()
    exact_followups = 48
    initial = [('asset', batch) for batch in batches] + [('service', target) for target in service_targets]
    if not initial:
        return service_rows, asset_rows, service_ok, asset_ok, service_notes, asset_notes, {}

    def work(active, task):
        kind, target = task
        if kind == 'service':
            return query_service(active, *target)
        if kind == 'asset':
            return _first_target_assets(active, asset_path, target, extract=extract, budget=budget)
        ip, multi, problems = target
        return _recover_target_asset(active, asset_path, ip, multi=multi, problems=problems,
                                     extract=extract, budget=budget)

    def append(notes, ip, text):
        notes[ip] = (notes.get(ip, '') + ' ' + text).strip()

    def accept(task, result):
        nonlocal exact_followups
        kind, target = task
        if kind == 'service' and target[0] == 'ip_batch':
            ips = target[1]
            rows, plausible, issues = result if result else ([], False, {'request failed'})
            service_rows.extend(rows)
            hit = {ip for row in rows for ip in extract(row.get('ip_address'))}
            # A usable batch response with a hit can verify hit IPs only;
            # silently ignored/empty filters must not prove no match.
            if plausible:
                service_ok.update(int(IPv4Address(ip)) for ip in hit)
            retry = []
            for ip in ips:
                if ip in hit and plausible:
                    continue
                if (recovery_ips is None or ip in recovery_ips) and exact_followups and not _ASSET_STOP.intersection(issues):
                    exact_followups -= 1
                    retry.append(('service', ('eq_ip', ip, '')))
                else:
                    service_notes[ip] = 'Batched services did not verify this IP.'
            return retry
        if kind == 'service':
            selector, ip, _ = target
            rows, verified, note = result if result is not None else ([], False, 'External services lookup failed.')
            service_rows.extend(rows)
            if selector == 'eq_ip':
                if verified:
                    service_ok.add(int(IPv4Address(ip)))
                if note:
                    service_notes[ip] = note
        elif result is not None:
            rows, checked, notes = result[:3]
            asset_rows.extend(rows)
            asset_ok.update(int(IPv4Address(ip)) for ip in checked)
            for ip, note in notes.items():
                append(asset_notes, ip, note)
            if kind == 'asset':
                problems = result[3]
                if problems and not any(p in _ASSET_STOP for p in problems):
                    return [('retry', (ip, len(target) > 1, tuple(problems))) for ip in target
                            if recovery_ips is None or ip in recovery_ips]
        else:
            for ip in (target if kind == 'asset' else [target[0]]):
                append(asset_notes, ip, 'Get All Assets lookup failed.')
        return []

    counts = Counter()
    for kind, target in _run_target_queue(initial, session, work, accept, progress=progress):
        if kind == 'service':
            counts['services_unfinished'] += 1
            if target[0] == 'eq_ip':
                service_notes[target[1]] = 'External services lookup did not finish before the time limit.'
        else:
            ips = target if kind == 'asset' else [target[0]]
            counts['asset_ips_unfinished'] += len(ips)
            for ip in ips:
                append(asset_notes, ip, 'Get All Assets lookup or recovery did not finish before the time limit.')
    return service_rows, asset_rows, service_ok, asset_ok, service_notes, asset_notes, dict(counts)


def catalog_ipv4_rows(rows):
    """Separate valid out-of-scope IPv6 from unusable evidence.

    A valid IPv6 interval cannot cover any IPv4 input. Malformed or mixed-family
    rows cannot safely be excluded from scope; keep negative results provisional.
    """
    ipv4 = []
    ipv6 = invalid = 0
    for row in rows:
        try:
            first, last = (ip_address(str(row.get(key) or '').strip())
                           for key in ('first_ip', 'last_ip'))
            if first.version != last.version or int(first) > int(last):
                raise ValueError('invalid range')
            if first.version == 6:
                # Mapped IPv6 isn't necessarily out of IPv4 scope.
                if int(first) <= int(ip_address('::ffff:ffff:ffff')) and int(last) >= int(ip_address('::ffff:0:0')):
                    raise ValueError('potential IPv4-mapped range')
                if first.scope_id is not None or last.scope_id is not None:
                    raise ValueError('scoped IPv6 is not a valid catalog interval')
                ipv6 += 1
            else:
                ipv4.append(row)
        except (AttributeError, ValueError):
            invalid += 1
    return ipv4, ipv6, invalid


def catalog_evidence(summary):
    if not summary:
        return ''
    total = summary['advertised_rows']
    received = summary['rows_received']
    row_count = f'{received:,} / {total:,}' if total is not None else f'{received:,} (total unavailable)'
    outcome = 'complete' if summary['ipv4_complete'] else 'incomplete'
    line = (f'IPv4 catalog {outcome} (Owned IPv4 Ranges): {row_count} rows received; '
            f'{summary["ipv4_indexed"]:,} IPv4 ranges indexed, '
            f'{summary["ipv6_excluded"]:,} valid IPv6 rows excluded, '
            f'{summary["invalid_rows"]:,} unusable rows. '
            f'{summary["pages_checked"]:,} / {summary["pages_planned"]:,} planned first-pass page requests finished.')
    if summary.get('retry_requests'):
        line += (f' Recovery: {summary.get("recovered_pages", 0):,} page windows recovered '
                 f'with {summary["retry_requests"]:,} extra requests.')
    reasons = sorted(summary['page_issues'].items(), key=lambda it: (-it[1], it[0]))
    if summary.get('failed_offsets'):
        line += ' First unresolved offsets: ' + ', '.join(str(n) for n in summary['failed_offsets']) + '.' 
    if reasons:
        reason_text = ', '.join(f'{label} ({count:,})' for label, count in reasons[:5])
        line += ' Catalog issues: ' + reason_text + ('; additional issue types omitted.' if len(reasons) > 5 else '.')
    return line


def enrichment_summary(bundle):
    counts = Counter(row['status'] for row in bundle.get('loaded_ip_audit', []))
    line = (f"Xpanse: {counts['named'] + counts['unknown_dao']:,} matched, "
            f"{counts['no_match']:,} no match, {counts['partial']:,} partial, "
            f"{counts['incomplete']:,} incomplete")
    if counts['owned_range_miss']:
        line += f"; {counts['owned_range_miss']:,} owned-range misses"
    stopped = bundle.get('target_lookup_limits') or {}
    if stopped:
        line += (f"; timed out: {stopped.get('services_unfinished', 0):,} service lookups, "
                 f"{stopped.get('asset_ips_unfinished', 0):,} asset IPs")
    return line


def dao_names(value, extract):
    values = set()
    for raw in extract(value):
        for segment in re.split(r'[,;]|\s+/\s+', raw):
            name = ''.join(ch for ch in segment if ch.isprintable()).strip()[:96]
            if name and name.upper() not in {'UNKNOWN', 'NONE', 'N/A', 'NA', 'N.A.', 'NULL', 'NAN', 'NOT APPLICABLE'} and not name.isdecimal():
                values.add(name)
    return values


def ipv4_bounds(record):
    try:
        if record.range_end:
            return int(IPv4Address(record.network)), int(IPv4Address(record.range_end))
        net = ip_network(record.network, strict=False)
        if net.version == 4:
            return int(net.network_address), int(net.broadcast_address)
    except ValueError:
        pass
    return None


class RangeEvidence:
    """Segment tree of maximum range ends; skip nonoverlapping subtrees."""
    def __init__(self, indexed):
        self.rows = indexed
        self.starts = [row[0] for row in indexed]
        self.size = 1 << max(0, (len(indexed)-1).bit_length())
        self.ends = [-1] * (2*self.size)
        for i, (_, end, _, _) in enumerate(indexed):
            self.ends[self.size+i] = end
        for i in range(self.size-1, 0, -1):
            self.ends[i] = max(self.ends[2*i], self.ends[2*i+1])

    def overlaps(self, low, high):
        stop = bisect_right(self.starts, high)
        hits, stack = [], [(1, 0, self.size)]
        while stack and len(hits) <= MAX_HITS:
            ix, left, right = stack.pop()
            if left >= stop or self.ends[ix] < low:
                continue
            if right-left == 1:
                hits.append(self.rows[left])
                continue
            middle = (left+right)//2
            stack.extend(((ix*2+1, middle, right), (ix*2, left, middle)))
        return hits[:MAX_HITS], len(hits) > MAX_HITS


def attribution_rows(records, indexed, services, assets, *, range_ok, service_ok, asset_ok, extract,
                     asset_details=None, service_details=None):
    ranges = RangeEvidence(indexed)
    hosts = defaultdict(set)
    responsive = set()
    for row in services:
        labels = dao_names(row.get('dodin_area_of_operations'), extract)
        for addr in extract(row.get('ip_address')):
            try:
                hosts[int(IPv4Address(addr))].update(labels)
            except (TypeError, ValueError):
                continue
    for row in assets:
        labels = dao_names(row.get('dodin_area_of_operations'), extract)
        addresses = row.get('_bigperm_exact_ips')
        if addresses is None:
            addresses = asset_ipv4s(row, extract)
        for addr in addresses:
            key = int(IPv4Address(addr))
            hosts[key].update(labels)
            if is_responsive_asset(row):
                responsive.add(key)
    host_ips = sorted(hosts)
    results = []
    for rec in records:
        bounds = ipv4_bounds(rec)
        if not bounds:
            results.append({'status': 'incomplete', 'daos': [], 'coverage': 'not_checked', 'complete': False, 'evidence': [], 'detail': 'This lookup supports IPv4 only.'})
            continue
        low, high = bounds
        matches, limited = ranges.overlaps(low, high)
        left, right = bisect_left(host_ips, low), bisect_right(host_ips, high)
        nearby = host_ips[left:min(right, left+MAX_HITS)]
        labelset = set()
        named_intervals = []
        intervals = [(max(low, s), min(high, e)) for s, e, _, _ in matches]
        for s, e, _, row in matches:
            labels = dao_names(row.get('dodin_area_of_operations'), extract)
            labelset.update(labels)
            if labels:
                named_intervals.append((max(low, s), min(high, e)))
        for ip in nearby:
            labelset.update(hosts[ip])
            intervals.append((ip, ip))
            if hosts[ip]:
                named_intervals.append((ip, ip))
        cursor = low
        for start, end in sorted(intervals):
            if start > cursor:
                break
            cursor = max(cursor, end+1)
        full = cursor > high
        complete = (low == high and range_ok and low in service_ok and low in asset_ok
                    and not limited and right-left <= MAX_HITS and len(labelset) <= MAX_LABELS)
        named_end = low
        for start, end in sorted(named_intervals):
            if start > named_end:
                break
            named_end = max(named_end, end+1)
        if full and named_end > high:
            status = 'named'
        elif full and not labelset:
            status = 'unknown_dao'
        elif intervals:
            status = 'partial'
        else:
            note = (asset_details or {}).get(str(IPv4Address(low)), '')
            asset_timed_out = note.startswith((
                'Exact-IP Get All Assets retry: timed out (retry time limit reached).',
                'Exact-IP Get All Assets retry: timed out; no verified result.',
            ))
            if (not complete and low == high and range_ok is True and not limited
                    and low in service_ok and low not in asset_ok and asset_timed_out):
                status = 'owned_range_miss'
            else:
                status = 'no_match' if complete else 'incomplete'
        results.append({'status': status, 'daos': sorted(labelset)[:MAX_LABELS],
                        'coverage': 'full' if full else 'partial' if intervals else 'none', 'complete': complete,
                        'evidence': [f'{IPv4Address(s)} – {IPv4Address(e)}' for s, e, _, _ in matches[:6]],
                        'detail': (('Named Xpanse API evidence covers the input interval.' if status == 'named' else
                                    'Full interval verification is not established by the asset and service checks.') if low != high
                                   else ('Incomplete: ' + ', '.join(
                                       label for ok, label in ((range_ok, 'Owned IPv4 Ranges'), (low in service_ok, 'external services'),
                                                                (low in asset_ok, 'Get All Assets / responsive IPs'),
                                                                (not limited and right-left <= MAX_HITS and len(labelset) <= MAX_LABELS, 'evidence limits'))
                                       if not ok) + '.') if not complete else '')})
        if low == high and asset_details is not None:
            note = asset_details.get(str(IPv4Address(low)), 'Get All Assets IP check not attempted for this entry.')
            if low in responsive:
                note = 'Owned Responsive IP match returned by Get All Assets. ' + note
            services_note = (service_details or {}).get(str(IPv4Address(low)), '')
            results[-1]['detail'] = ' '.join(text for text in (results[-1]['detail'], note, services_note) if text)
    return results


def panel_page(records, bundle, observation, job, offset, limit, query, status):
    audit = (bundle or {}).get('loaded_ip_audit')
    audited = isinstance(audit, list) and len(audit) == len(records)
    catalog = catalog_evidence((bundle or {}).get('catalog_coverage')) if audited else ''
    stats = (bundle or {}).get('targeted_range_evidence') if audited else None
    if stats:
        stages = ', '.join(f'{k}: {v:,}' for k,v in stats['requests_by_stage'].items()) or 'reused API evidence / no new completed query'
        issues = ', '.join(f'{k} ({v:,})' for k,v in sorted(stats['issues'].items(), key=lambda kv: (-kv[1], kv[0]))[:7])
        catalog = (f"Targeted Owned IPv4 Ranges: {stats['matching_range_rows']:,} matching API rows; {stats['scope']}. "
                   f"Range request activity: {stages}."
                   f" Xpanse jobs elapsed: {(bundle or {}).get('lookup_elapsed_seconds', 0):.1f}s." + (f" Issues: {issues}." if issues else ""))
        # BiGPerm 8.5.6 verified Xpanse miss status
        # BiGPerm 8.5.6 cursor-scoped Xpanse verification
        recovery = stats.get('default_order_coverage')
        if recovery and recovery.get('offset_positive_fallback'):
            catalog += ' Cursor rejected; offset fallback retained positive evidence only.'
        elif recovery and 'pagination_complete' in recovery and recovery['pages_checked']:
            total = recovery['advertised_rows']
            outcome = 'complete' if recovery['ipv4_complete'] else 'incomplete'
            catalog += (f" IPv4 range cursor {outcome}: {recovery['rows_received']:,} / {total:,} rows"
                        f" across {recovery['pages_checked']:,} pages; {recovery['ipv4_rows']:,} IPv4,"
                        f" {recovery['ipv6_excluded']:,} IPv6 excluded, {recovery['unusable_rows']:,} unresolved.")
    prefixes = observation.get('prefix_origins') or {}
    totals, matches = Counter(), 0
    items = []
    for i, rec in enumerate(records):
        row = audit[i] if audited else {'status': 'incomplete' if job == 'failed' else 'unchecked',
                                       'daos': [], 'evidence': [], 'detail': 'The Xpanse enrichment job did not complete.' if job == 'failed' else '',
                                       'complete': False, 'coverage': 'not_checked'}
        totals[row['status']] += 1
        if status != 'all' and status != row['status'] and not (status == 'multiple' and len(row['daos']) > 1):
            continue
        address = f'{rec.network} – {rec.range_end}' if rec.range_end else rec.network
        origin = prefixes.get(rec.probe_prefix) or {}
        asns = sorted({n for n in (origin.get('origin_asns') or []) if type(n) is int and 0 < n <= 4294967295})[:32]
        if query and query not in f'{address} {" ".join(row["daos"])} {" ".join(f"AS{n}" for n in asns)}'.casefold():
            continue
        if offset <= matches < offset + limit:
            detail = ' '.join(text for text in (row['detail'], catalog) if text)
            items.append(dict(row, detail=detail, address=address, origins=asns, origin_checked=origin.get('announced') is False or bool(asns),
                              routing_query=rec.probe_prefix, lookup_time=(bundle or {}).get('retrieved_at') if audited else None,
                              catalog_time=(bundle or {}).get('catalog_retrieved_at') if audited else None))
        matches += 1
    return {'items': items, 'totals': totals, 'total': len(records), 'matches': matches, 'job': job, 'catalog': (bundle or {}).get('catalog_state') if audited else None}


# BiGPerm 8.7.1 exact IPv4 asset cursor
from hashlib import sha256 as _bp871_sha256
from ipaddress import IPv4Address as _bp871_ipv4
import json as _bp871_json
from time import monotonic as _bp871_clock

_BP871_ASSET_PATH = '/public_api/v1/assets/get_assets_internet_exposure/'
_BP871_PAGE_SIZE = 50
_BP871_MAX_PAGES = 4
_BP871_ASSET_DENIAL = frozenset({'HTTP 401', 'HTTP 402', 'HTTP 403', 'HTTP 429'})


def _bp871_asset_count(value):
    # bool is an int subclass, but True is not a genuine API row count.
    if type(value) is int and 0 <= value <= 5000:
        return value
    if isinstance(value, str) and 1 <= len(value) <= 4 and value.isascii() and value.isdecimal():
        number = int(value)
        if number <= 5000:
            return number
    return None


def _bp871_exact_asset_match(row, ip, extract):
    if ip in asset_ipv4s(row, extract):
        return True
    # The API also models recent_ips as objects with a numeric IPv4 `ip`.
    recent = row.get('recent_ips')
    for item in recent if isinstance(recent, list) else ():
        if not isinstance(item, dict):
            continue
        value = item.get('ip')
        if type(value) not in (int, str):
            continue
        try:
            if str(_bp871_ipv4(value)) == ip:
                return True
        except ValueError:
            continue
    return False


def _bp871_read_exact_assets(session, path, ip, *, extract, scalar):
    """Check the asset collection by exact address (not by asset name).

    The singleton form keeps the value scalar; compatibility recovery uses the
    existing array form. Both use the same IP filter and token API. An empty
    response is usable only when the exact filtered cursor proves completion.
    """
    if path != _BP871_ASSET_PATH or str(_bp871_ipv4(ip)) != ip:
        raise ValueError('expected the existing Xpanse asset endpoint and an exact IPv4')
    value = ip if scalar else [ip]
    token, advertised, found, received = None, None, [], 0
    seen_tokens, seen_rows = set(), set()
    started = _bp871_clock()
    stage = 'scalar' if scalar else 'array'

    def fail(page, reason, code=None):
        # Never return an exception, asset data, cursor, tenant URL, or IP in
        # diagnostics. Exact rows accepted on other pages still prove presence.
        elapsed = max(0, _bp871_clock() - started)
        notes = [f'{stage} asset cursor page {page}: {reason} ({elapsed:.1f}s)']
        if code is not None:
            notes.insert(0, code)
        return found, False, notes

    for page in range(1, _BP871_MAX_PAGES + 1):
        data = {'search_from': 0, 'search_to': _BP871_PAGE_SIZE,
                'filters': [{'field': 'ip_address', 'operator': 'in', 'value': value}],
                'use_page_token': True}
        if token is not None:
            data['next_page_token'] = token
        try:
            status, payload = session.post(path, {'request_data': data})
        except TimeoutError:
            return fail(page, 'request timed out', 'request timed out')
        except Exception:
            return fail(page, 'request failed', 'request failed')
        if type(status) is not int or not 100 <= status <= 599:
            return fail(page, 'unexpected HTTP status')
        if status != 200:
            return fail(page, f'HTTP {status}', f'HTTP {status}')
        reply = payload.get('reply') if isinstance(payload, dict) else None
        rows = reply.get('assets_internet_exposure') if isinstance(reply, dict) else None
        if not isinstance(rows, list) or len(rows) > _BP871_PAGE_SIZE:
            return fail(page, 'invalid asset rows')

        malformed = unrelated = repeated = False
        for row in rows:
            if not isinstance(row, dict):
                malformed = True
                continue
            # Stable asset IDs detect replay even when volatile fields change.
            asset_id = row.get('asset_id') or row.get('asm_asset_id')
            fingerprint = (_bp871_json.dumps(row, sort_keys=True, separators=(',', ':'))
                           if not isinstance(asset_id, (str, int)) else 'id:' + str(asset_id))
            key = _bp871_sha256(fingerprint.encode('utf-8', errors='surrogatepass')).digest()
            if key in seen_rows:
                repeated = True
                continue
            seen_rows.add(key)
            if not _bp871_exact_asset_match(row, ip, extract):
                unrelated = True
                continue
            found.append(dict(row, _bigperm_exact_ips=[ip]))
        if malformed or unrelated or repeated:
            return fail(page, 'malformed, repeated, or out-of-scope asset rows')

        this_total = _bp871_asset_count(reply.get('total_count'))
        result_count = _bp871_asset_count(reply.get('result_count'))
        if this_total is None or result_count != len(rows):
            return fail(page, 'missing or inconsistent asset counts')
        if advertised is None:
            advertised = this_total
        elif advertised != this_total:
            return fail(page, 'asset total changed during paging')
        received += len(rows)
        if received > advertised:
            return fail(page, 'more rows than advertised')
        token = reply.get('next_page_token')
        if token is None or token == '':
            if received != advertised:
                return fail(page, 'cursor ended before advertised total')
            return found, True, []
        if (not isinstance(token, str) or not token.strip() or len(token) > 65_536
                or not rows or received >= advertised):
            return fail(page, 'invalid asset continuation')
        key = _bp871_sha256(token.encode('utf-8', errors='surrogatepass')).digest()
        if key in seen_tokens:
            return fail(page, 'repeated asset continuation')
        seen_tokens.add(key)
    return fail(_BP871_MAX_PAGES, 'asset page budget exhausted')


def _bp871_recover_exact_assets(session, path, batch, *, extract):
    """Use the alternate request shape; retain guarded offset compatibility."""
    ip, = batch
    rows, complete, issues = _bp871_read_exact_assets(session, path, ip, extract=extract, scalar=False)
    if rows or complete or _BP871_ASSET_DENIAL.intersection(issues):
        return rows, complete, issues
    # Some server versions reject token mode. An explicit first-page rejection
    # is the only reason to try the existing checked offset reader. Never hide
    # a truncated, malformed or stalled token chain by calling it an empty list.
    if set(issues).intersection({'HTTP 400', 'HTTP 422'}) and any('cursor page 1:' in a for a in issues):
        rows, complete, offset = _bp871_legacy_asset_window(session, path, batch, extract=extract)
        if rows or complete:
            return rows, complete, offset
        issues.extend(offset)
    return rows, complete, issues


def _asset_window(session, path, batch, *, by_name=False, extract):
    """Replace the singleton's old broad-window request, not its acceptance gate."""
    if by_name or len(batch) != 1:
        return _bp871_legacy_asset_window(session, path, batch, by_name=by_name, extract=extract)
    rows, complete, issues = _bp871_read_exact_assets(session, path, batch[0], extract=extract, scalar=True)
    if rows or complete or _BP871_ASSET_DENIAL.intersection(issues):
        return rows, complete, issues
    # A rejected value shape is not a miss. Try the compatible array, so a
    # server that doesn't accept a scalar can still verify on its first run.
    if set(issues).intersection({'HTTP 400', 'HTTP 422'}) and any('cursor page 1:' in a for a in issues):
        return _bp871_recover_exact_assets(session, path, batch, extract=extract)
    return rows, complete, issues
