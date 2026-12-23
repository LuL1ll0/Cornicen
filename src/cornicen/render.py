# script-purpose: Render plain notification text for delivery adapters.
# script-class: pipeline-tool
# script-trigger: Notification delivery and digest rendering.
# script-tests: tests/test_render_urgency.py, tests/test_f3a.py, tests/test_task1_a.py, tests/test_cvelist_gap.py
"""Read notifications; return text without writing files. Library API, no exit codes."""

from datetime import datetime, timezone
from decimal import Decimal
import re
import unicodedata

from cornicen.model import Notification
from cornicen.public_text import epss_crossing_text
from cornicen.gap_protocol import DAYS_OPEN, NOTICE_INCOMPLETE, OLDEST_OPEN, SOURCE as GAP_SOURCE
from cornicen.gap_protocol import valid_health_component
from cornicen.sources.cvelist_gap import health_detail, iso_day


_EOL = 'unsupported by the vendor — fixes unlikely; isolate or replace'
_TRIAGE_LABEL = 'CISA forensic triage: '
_TRIAGE_VALUES = ('Yes', 'No')
_KEV_DATE = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}')

WATCHLIST_HEALTH_DETAILS = {
    'rejected': 'Watchlist reload rejected',
    'retries': 'Watchlist work still pending',
    'rejected+retries': 'Watchlist reload rejected and watchlist work still pending',
}

_HEALTH_MESSAGES = {
    'acceptance': 'acceptance self-test failed',
    'cvelist': 'CVE List ingest failed',
    GAP_SOURCE: NOTICE_INCOMPLETE,
    'kev': 'KEV fetch failed',
    'epss': 'EPSS fetch failed',
    'releases': 'Release fetch failed',
    'engine': 'processing cycle failed',
    'scheduler': 'scheduler cycle failed',
    'watchlist': 'watch list reload rejected',
    'records': 'stored record missing',
}


_HEALTH_REASONS = frozenset(('failed', 'incomplete', 'stale', 'future-dated',
                             'rejected', 'missing', 'recovered'))


def health_reason(component, body):
    reason = body.get('reason')
    if component == 'watchlist' and reason == 'rejected' and body.get('explicit') is not True:
        return None  # Legacy notices used "rejected" even without a verdict.
    return reason


def health_body(component, state, error=None, reason=None, since=None, *, days_open=None, oldest_open=None):
    """Allow only operational metadata across the notifier boundary."""
    if not valid_health_component(component):
        component = 'component'
    state = 'healthy' if state == 'healthy' else 'unhealthy'
    body = {'record_id': component, 'state': state,
            'detail': 'component recovered' if state == 'healthy' else
                      _HEALTH_MESSAGES.get(component, 'component health failed')}
    if state == 'healthy':
        reason = 'recovered'
    elif component == 'watchlist' and isinstance(reason, str) and reason in WATCHLIST_HEALTH_DETAILS:
        body['detail'] = WATCHLIST_HEALTH_DETAILS[reason]
        if reason == 'rejected':
            body['explicit'] = True
    elif not isinstance(reason, str) or reason not in _HEALTH_REASONS - {'recovered'}:
        reason = {'records': 'missing', 'watchlist': 'rejected'}.get(component, 'failed')
    body['reason'] = reason
    if isinstance(since, str) and re.fullmatch(
            r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,6})?)?(?:Z|[+-]\d{2}:\d{2})', since):
        try:
            body['since'] = datetime.fromisoformat(since.replace('Z', '+00:00')).astimezone(
                timezone.utc).strftime('%Y-%m-%dT%H:%MZ')
        except ValueError:
            pass
    if component == GAP_SOURCE:
        oldest = iso_day(oldest_open)
        if state == 'unhealthy' and type(days_open) is int and days_open > 0 and oldest is not None:
            body.update(days_open=days_open, oldest_open=oldest.isoformat())
    elif isinstance(error, str) and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,99}', error):
        body['error'] = error
    return body


def _ordinal(value):
    suffix = 'th' if 10 <= value % 100 <= 20 else {1: 'st', 2: 'nd', 3: 'rd'}.get(value % 10, 'th')
    return f'{value}{suffix}'


def _percentage(score, threshold):
    value = Decimal(str(score)) * 100
    boundary = Decimal(str(threshold)) * 100
    precision = 2
    text = format(value, f'.{precision}g')
    # Preserve which side of the configured urgency threshold the score is on.
    while value < boundary <= Decimal(text):
        precision += 1
        text = format(value, f'.{precision}g')
    return format(Decimal(text), 'f')


def render(n: Notification) -> tuple[str, str, int, list[str]]:
    body = n.body
    if 'items' in body:
        items = [Notification(**({'watch_id': '', **item})) for item in body['items']]
        if len(items) == 1:
            title, text, _, _ = render(items[0])
            return 'Cornicen digest: 1 items', title + '\n' + text, 3, ['information_source']
        return _digest(items)
    if not n.watch_id:
        state = next((reason for reason in n.reasons if reason in ('healthy', 'unhealthy')), None)
        title = f'Cornicen: {n.record_id}'
        detail = body.get('detail', ' · '.join(n.reasons))
        if state:
            body = health_body(n.record_id, state, reason=health_reason(n.record_id, body), since=body.get('since'),
                               days_open=body.get(DAYS_OPEN), oldest_open=body.get(OLDEST_OPEN))
            title = f'Cornicen: {body["record_id"]}'
            title += ' recovered' if state == 'healthy' else ' unhealthy'
            detail = f'{body["record_id"]}: recovered' if state == 'healthy' else (
                f'{body["record_id"]}: unhealthy — {body["reason"]}'
                + (f' since {body["since"]}' if 'since' in body else ''))
            if DAYS_OPEN in body:
                detail = health_detail(body[DAYS_OPEN], body[OLDEST_OPEN])
            elif (body['record_id'] == 'watchlist' and state == 'unhealthy'
                  and health_reason('watchlist', body) in WATCHLIST_HEALTH_DETAILS):
                detail = body['detail']
        return title, detail, 5 if state == 'unhealthy' else 3, ['information_source']
    name, product, version = _inventory(n)
    lines = ['EOL: ' + _EOL] if body.get('eol') else []
    if body.get('release_behind'):
        lines.extend((f'{product} {version}', 'Latest release: ' + _clean_reason(body['tag'])))
        return (f'Cornicen: you are behind — {name}',
                '\n'.join(lines), 3, ['information_source'])
    title = f'Cornicen: {n.record_id} — {name} ({product} {version})'
    if n.urgency == 'urgent':
        title = '🚨 ' + title
    if 'epss_crossed' in n.reasons:
        lines.append(epss_crossing_text(n.record_id))
    lines.append('Why: ' + ' · '.join(n.reasons))
    accepted = body.get('accepted')
    lapsed = body.get('acceptance_lapsed')
    if accepted and not accepted.get('held'):
        until = accepted.get('until') or 'version change'
        why = 'KEV listed' if body.get('kev') or 'KEV added' in n.reasons else 'exploited'
        lines.append(f"Accepted: {_clean_reason(accepted['reason'])} (until {until}) — alerting anyway: {why}")
    if lapsed:
        lines.append(f"Acceptance lapsed ({lapsed['why']}): {_clean_reason(lapsed['reason'])}")
    kev = body.get('kev')
    if kev:
        added = _kev_date(kev.get('dateAdded'), 'date unknown')
        due = _kev_date(kev.get('dueDate'), 'not stated')
        text = f'KEV: listed {added}, CISA due {due}'
        if kev.get('knownRansomwareCampaignUse') == 'Known':
            text += ' · known ransomware use'
        lines.append(text)
        eligible = 'correction' not in n.reasons and ('new match' in n.reasons or 'KEV added' in n.reasons)
        if eligible:
            triage = kev.get('forensicTriage')
            if type(triage) is str and triage in _TRIAGE_VALUES:
                lines.append(_TRIAGE_LABEL + triage)
            action = kev.get('requiredAction')
            if isinstance(action, str) and (cleaned := _clean_reason(action)):
                lines.append('CISA required action: ' + cleaned)
    else:
        lines.append('KEV: not listed')
    ssvc = body.get('ssvc')
    if ssvc:
        lines.append('SSVC (CISA): exploitation ' + ssvc.get('Exploitation', 'unknown')
                     + ' · automatable ' + ssvc.get('Automatable', 'unknown')
                     + ' · technical impact ' + ssvc.get('Technical Impact', 'unknown'))
    else:
        lines.append('SSVC: not assessed')
    epss = body.get('epss')
    if epss:
        percent = _percentage(epss['score'], body.get('epss_threshold', .10))
        percentile = _ordinal(round(epss['pct'] * 100))
        lines.append(f'EPSS {percent}% ({percentile} pct, {epss.get("date") or "date unknown"})')
    else:
        lines.append('EPSS: not yet scored')
    state = body.get('state', 'unknown').replace('_', ' ')
    lines.append(f'Match: {body.get("evidence", "evidence unknown")} — {state}')
    unclear = body.get('unclear')
    if isinstance(unclear, dict):
        # One line: drop control and format characters, flatten line separators,
        # and keep private-use characters, which an opaque version may carry.
        evidence = ''.join(
            ' ' if char in '\u2028\u2029' else char
            for char in (unclear.get('evidence') or '')
            if '\ue000' <= char <= '\uf8ff' or not unicodedata.category(char).startswith('C')) or 'evidence unknown'
        lines.append(f'Was affected: {evidence} — can no longer tell; treat as affected until checked')
    if body.get('fix'):
        lines.append('Fix: ' + ''.join(
            char for char in body['fix'] if not unicodedata.category(char).startswith('C')))
    if n.record_id.startswith('advisory:'):
        url = body.get('advisory_url') or body.get('url')
        if url:
            lines.append(url)
    else:
        lines.append('https://www.cve.org/CVERecord?id=' + n.record_id)
    cve_title = body.get('cve_title')
    if isinstance(cve_title, str):
        cve_title = ' '.join(''.join(
            ' ' if unicodedata.category(char).startswith('C') else char
            for char in cve_title).split())[:160]
    else:
        cve_title = None
    lines.append('CVE title: ' + (cve_title or 'unknown'))
    score = body.get('cna_cvss_score')
    lines.append('CNA CVSS score: ' + (str(score) if type(score) in (int, float) else 'unknown'))
    return title, '\n'.join(lines), 5 if n.urgency == 'urgent' else 3, ['rotating_light'] if n.urgency == 'urgent' else ['information_source']


def _kev_date(value, fallback):
    return value if isinstance(value, str) and _KEV_DATE.fullmatch(value) else fallback


def _clean_reason(reason):
    return ' '.join(''.join(' ' if unicodedata.category(char).startswith('C') else char
                            for char in reason).split())[:160]


def unknown_section_candidates(data):
    """Yield complete sections, largest watch list first."""
    if not data:
        return
    if data.get('unavailable'):
        yield 'Unknown applicability: not available'
        return

    def why(counts):
        return ', '.join(f'{n} {label}' for label, n in counts)

    total, watches = data['total'], data['watches']
    heading = [f'Unknown applicability (not alerting): {total} pairs on {watches} watches',
               'Why: ' + why(data['why'])]
    blocks = []
    for watch in data['list']:
        ids = '  ' + ', '.join(watch['ids'])
        if watch['more']:
            ids += f" and {watch['more']} more"
        blocks.append(f"{watch['name']} ({watch['product']} {watch['version']}): "
                      f"{watch['count']} — {why(watch['why'])}\n" + ids)
    for count in range(len(blocks), -1, -1):
        lines = heading + blocks[:count]
        more = watches - count
        if more:
            lines.append(f'and {more} more watches: cornicen report --group unknown')
        text = '\n'.join(lines)
        if len(text.encode('utf-8')) <= 2048:
            yield text


def _epss_score(item):
    return (item.body.get('epss') or {}).get('score', -1)


def _inventory(item):
    """Use the same inventory defaults in individual titles and block context."""
    return (item.body.get('name', item.watch_id),
            item.body.get('product', 'product unknown'),
            item.body.get('version', 'version unknown'))


def _digest(items):
    """Group presentation only; leave durable membership and row ordering alone."""
    watches = {}
    for item in items:
        watches.setdefault(item.watch_id, []).append(item)
    kinds = (('new match', 'new matches'), ('KEV added', 'KEV added'),
             ('correction', 'correction'), ('acceptance lapsed', 'acceptance lapsed'))
    counts = [(sum(kind in item.reasons for item in items), label) for kind, label in kinds]
    summary = f'{len(items)} items on {len(watches)} watches'
    present = [f'{count} {label}' for count, label in counts if count]
    if present:
        summary += ': ' + ', '.join(present)
    blocks = [summary]
    ordered = sorted(watches, key=lambda watch: (
        -max(item.body.get('severity', 0) for item in watches[watch]),
        -max(_epss_score(item) for item in watches[watch]),
        (watch is not None, watch or '')))
    for watch in ordered:
        members = sorted(watches[watch],
                         key=lambda item: (-_epss_score(item), item.record_id) + (item.key,))
        representative = next((item for item in members if 'correction' not in item.reasons), members[0])
        inventory = _inventory(representative)
        name, product, version = inventory
        header = f'{name} ({product} {version}): {len(members)} items'
        lines = [header]
        for index, item in enumerate(members):
            body = item.body
            if (index < 3 or 'correction' in item.reasons or 'acceptance lapsed' in item.reasons
                    or body.get('release_behind') or body.get('acceptance_lapsed') or body.get('eol')
                    or isinstance(body.get('unclear'), dict)
                    or _inventory(item) != inventory or not item.watch_id):
                title, text, _, _ = render(item)
                lines.append(title + '\n' + text)
            else:
                epss = body.get('epss')
                score = ('EPSS ' + _percentage(epss['score'], body.get('epss_threshold', .10)) + '%'
                         if epss else 'EPSS: not yet scored')
                state = body.get('state', 'unknown').replace('_', ' ')
                kev = 'KEV listed' if body.get('kev') else 'KEV not listed'
                ssvc = body.get('ssvc')
                active = isinstance(ssvc, dict) and ssvc.get('Exploitation') == 'active'
                lines.append(f'{item.record_id} — {score} · {state} · {kev}'
                             + (' · SSVC exploitation active' if active else ''))
        blocks.append('\n'.join(lines))
    return f'Cornicen digest: {len(items)} items', '\n\n'.join(blocks), 3, ['information_source']
