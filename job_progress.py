"""Map existing job telemetry to a small safe UI payload. Never expose raw errors."""
from __future__ import annotations

import re

COUNTS = re.compile(r'([0-9][0-9,]{0,12}) / ([0-9][0-9,]{0,12})')
XP_SUMMARY = re.compile(r'Xpanse: ([0-9][0-9,]{0,12}) matched, ([0-9][0-9,]{0,12}) no match, ([0-9][0-9,]{0,12}) partial, ([0-9][0-9,]{0,12}) incomplete(?:; ([0-9][0-9,]{0,12}) owned-range misses)?(?:; timed out: ([0-9][0-9,]{0,12}) service lookups, ([0-9][0-9,]{0,12}) asset IPs)?')
XP_PHASES = (  # BiGPerm 8.5.6 automatic Xpanse verification
    ('Xpanse range cursor:', 'Checking the live Xpanse range catalog', 'rows received'),  # BiGPerm 8.5.6 cursor-scoped Xpanse verification
    ('Xpanse exact-IP verification:', 'Finishing exact-IP asset and service checks', 'lookups finished'),
    ('Xpanse default-order range recovery:', 'Searching Owned IPv4 Ranges in default order', 'requests attempted'),
    ('Xpanse catalog pages:', 'Retrieving Owned IPv4 Ranges', 'page requests finished'),
    ('Xpanse API range catalog:', 'Receiving API range catalog', 'rows'),
    ('Xpanse IPv4 ranges:', 'Receiving API ranges', 'rows'),
)
RIPE_PHASES = (
    ('RIPE RIS origin check:', 'Checking prefix origins', 'prefix checks'),
    ('RIPE RIS 1-hop peers:', 'Looking up first-hop peers', 'ASN checks'),
    ('RIPE RIS multi-hop DAO path scan:', 'Looking up multi-hop paths', 'batches'),
)


def read_caida_body(response, max_bytes, progress, error_type):
    """Use read1 for prompt updates without compromising the existing byte cap."""
    advertised = response.length  # http.client ignores Content-Length for chunked responses.
    total = advertised if type(advertised) is int and advertised > 0 else None
    if total is not None and total > max_bytes:
        raise error_type('CAIDA response exceeded configured byte limit')
    body = bytearray()
    progress('download', 0, total)
    while True:
        part = response.read1(min(131072, max_bytes + 1 - len(body)))
        if not part:
            break
        body.extend(part)
        if len(body) > max_bytes:
            raise error_type('CAIDA response exceeded configured byte limit')
        progress('download', len(body), total)
    if total is not None and len(body) != total:
        raise error_type('CAIDA download ended before the expected byte count')
    return bytes(body)


def describe_job(kind, job):
    """Counts are for the current step, not a percentage of the overall job."""
    state = job.get('state', 'idle')
    text = str(job.get('progress_text') or '')[:240]
    code = job.get('code')
    done = total = None
    unit = ''
    label = 'Ready'
    if state == 'running':
        if kind == 'caida':
            phase = job.get('progress_phase')
            label = {'index': 'Finding the latest snapshot', 'download': 'Downloading snapshot',
                     'parse': 'Parsing and validating snapshot', 'save': 'Saving validated snapshot',
                     'apply': 'Applying ASN enrichment'}.get(phase, 'Starting refresh')
            if phase == 'download':
                done, total, unit = job.get('completed'), job.get('total'), 'bytes'
        elif kind == 'ripe':
            label = 'Preparing or applying RIPE results'
            for prefix, step, units in RIPE_PHASES:
                if text.startswith(prefix):
                    label, unit = step, units
                    done, total = job.get('completed'), job.get('total')
                    break
        elif kind == 'xpanse':
            label = 'Starting Xpanse API checks'
            if text.startswith('Xpanse:'):
                label = 'Finding or reusing the API range catalog'
            labels = {
                'Xpanse: finding or joining the range catalog': 'Waiting for the shared Xpanse range catalog',
                'Xpanse: requesting the owned IPv4 range catalog from the API': 'Waiting for the first Xpanse range page',
                'Xpanse: retrying range catalog with smaller pages': 'Waiting for the first smaller Xpanse range page',
                'Xpanse: using verified API catalog': 'Reusing verified Xpanse range catalog',
                'Xpanse: reusing partial API catalog': 'Using partial Xpanse catalog; absence cannot be verified',
                'Xpanse: range catalog refreshing in parallel with asset/service checks': 'Range catalog refreshing; starting independent checks',
                'Xpanse: waiting to apply the shared range catalog': 'Waiting for the range catalog before applying results',
                'Xpanse: recovering failed owned IPv4 range pages': 'Retrying missing IPv4 range pages',
                'Xpanse: checking loaded entries directly': 'Checking loaded entries through the Xpanse API',
                'Xpanse: finishing targeted owned-range checks': 'Finishing targeted Owned IPv4 Range checks',
                'Xpanse: preparing cloud metadata': 'Preparing cloud metadata before Xpanse requests',
            }
            for prefix, value in labels.items():
                if text.startswith(prefix):
                    label = value
                    break
            for prefix, step, units in XP_PHASES:
                if text.startswith(prefix):
                    label, unit = step, units
                    break
            if text.startswith('Xpanse:') and 'asset/service lookups finished' in text:
                label, unit = 'Checking assets and services', 'lookups finished'
            elif text.startswith('Xpanse: checking ') and 'service targets and' in text:
                label = 'Checking assets and services'
            elif text == 'Applying Xpanse results':
                label = text
            if unit and (match := COUNTS.search(text)):
                done, total = (int(n.replace(',', '')) for n in match.groups())
    elif state == 'complete':
        label = 'Complete'
        if kind == 'ripe' and (code in ('cached_in_memory', 'cached_on_disk') or 'from cache' in text.lower()):
            state, label = 'cached', 'Loaded from cache'
        if kind == 'ripe' and code in ('observation_partial', 'observation_unavailable', 'observation_bounded'):
            state, label = 'partial', 'Finished with limited routing coverage'
        if kind == 'xpanse' and (match := XP_SUMMARY.fullmatch(text)):
            matched, missed, partial, incomplete, scoped, services, assets = (int(n.replace(',', '')) if n else 0 for n in match.groups())
            label = f'{matched:,} matched · {missed:,} no match · {partial:,} partial · {incomplete:,} incomplete'
            if scoped:
                label += f' · {scoped:,} owned-range miss (assets timed out)' if scoped == 1 else (
                    f' · {scoped:,} owned-range misses (assets timed out)')
            if services or assets:
                timed = [text for n, text in ((services, f'{services:,} service checks'), (assets, f'{assets:,} asset IPs')) if n]
                label += ' · Time limit: ' + ' and '.join(timed)
            if partial or incomplete or scoped or services or assets:
                state = 'partial'
    elif state == 'failed':
        label = 'Did not complete — check the source status'
        if kind == 'xpanse':
            label = {
                'xpanse_catalog_wait_timeout': 'Xpanse catalog still busy; enrichment did not run',
                'xpanse_connection': 'Xpanse connection unavailable or changed',
                'xpanse_apply_failed': 'Xpanse results could not be applied to the topology',
                'xpanse_lookup_failed': 'Xpanse lookup did not complete; no new results applied',
            }.get(code, label)
    else:
        state = 'idle'
    if type(total) is not int or not 0 < total <= 100_000_000:
        total = None
    if type(done) is not int or not 0 <= done <= 100_000_000 or (total is not None and done > total):
        done = None
    if done is None:
        total = None
    return {'state': state, 'label': label, 'completed': done, 'total': total, 'unit': unit}
