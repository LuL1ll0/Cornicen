# script-purpose: Run Cornicen and expose its local state and maintenance commands.
# script-class: pipeline-tool
# script-trigger: The cornicen command entry point.
# script-tests: tests/test_cli.py, tests/test_cvelist_gap.py, tests/test_f2a.py, tests/test_f3a.py, tests/test_r11_differential.py, tests/test_package_matching.py, tests/test_stored_event_keys.py, tests/test_t3a_owners.py
"""Operator commands; read configuration, watches and the local database.

Run and maintenance commands write database state; diagnostics read stored state.
Exit 0 on success, 1 on operational failure; argparse exits 2 for usage errors.
"""

import argparse
from contextlib import nullcontext, redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import sys
import sqlite3
import tomllib
import zlib

from cornicen.applicability import resolve, State, watch_identities
from cornicen import accept, unknowns
from cornicen import acceptance, versionsfile
from cornicen.config import load_config
from cornicen import importer
from cornicen.diagnostics import (FixedDiagnostic, alias_diagnostic, file_error,
                                  read_text, toml_error, token_permissions)
from cornicen.counts import report_counts, watch_filter
from cornicen.github import github_status
from cornicen.engine import Engine
from cornicen.fetch import Http
from cornicen.health import active_sources, assess, container_healthy
from cornicen.identity import AliasMap, normalise, normalise_identity, is_placeholder
from cornicen.maintenance import backup
from cornicen.model import Notification
from cornicen.notify.file import FileNotifier
from cornicen.notify.ntfy import NtfyNotifier, post
from cornicen.notify.webhook import WebhookNotifier
from cornicen.public_text import public_text, public_token
from cornicen.render import _clean_reason
from cornicen.scheduler import Scheduler, redact_tokens, safe_message
from cornicen.sources.cvelist import CveListSource
from cornicen.sources import cvelist_gap
from cornicen.sources.epss import EpssSource
from cornicen.sources.kev import KevSource
from cornicen.store import Store
from cornicen.watchlist import (_ValidatedDocument, collisions, document_stamp, load_watchlist,
                               load_document, package_key,
                               package_only, validate_watch_transition, WatchlistError)
from cornicen.versions import Scheme, compare


EOL_COVERAGE_NOTICE = ('coverage limited: the vendor issues no advisories for unsupported versions; '
                       'absence of alerts is not evidence of safety')


def _eol_ids(config, document=None, watch_ids=None):
    if document is None:
        document, _ = _diagnostic_document(config, None)
    watch_ids = {watch_id.casefold() for watch_id in watch_ids or ()}
    return [watch.id for watch in (document[0] if document else ())
            if watch.eol and (not watch_ids or watch.id.casefold() in watch_ids)]


_notice_printed = False


def _mark_notice_printed():
    global _notice_printed
    _notice_printed = True


def _coverage_notice(watch_ids, *, file=None, output=None):
    # Once per invocation: the error path re-prints only if a failure came before the notice.
    if _notice_printed:
        return
    if output is None:
        _mark_notice_printed()
    else:
        output.defer(_mark_notice_printed)
    for watch_id in watch_ids:
        print(f'{watch_id}: {EOL_COVERAGE_NOTICE}', file=file)


def _notifier(config):
    if config.notifier == 'file':
        return FileNotifier(config.notification_path)
    if config.notifier == 'webhook':
        return WebhookNotifier(post, config.webhook_url, config.webhook_secret, config.webhook_format)
    return NtfyNotifier(post, config.ntfy_url, config.ntfy_topic, config.ntfy_token)


def _record(row):
    raw = row['json']
    return json.loads(zlib.decompress(raw) if isinstance(raw, bytes) else raw)


def _active(result):
    return result is not None and (result.state == State.AFFECTED
                                   or (result.state == State.UNKNOWN and result.exploited))


def _near(record, watch, aliases):
    containers = record.get('containers', {})
    cna = containers.get('cna') if isinstance(containers, dict) else None
    entries = cna.get('affected') if isinstance(cna, dict) else None
    if not isinstance(entries, list):
        return False
    identities = set().union(*(aliases.expand(i) for i in watch.match))
    selectors = {(s.collection_url, s.package_name) for s in watch.package}
    names = {name for _, name in selectors}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        key = package_key(entry) if selectors else None
        if key is not None and key not in selectors and key[1] in names:
            return True
        vendor, product = entry.get('vendor', ''), entry.get('product', '')
        if not isinstance(vendor, str) or not isinstance(product, str):
            continue
        if is_placeholder(vendor) or is_placeholder(product):
            continue
        vendor, product = normalise_identity(vendor), normalise_identity(product)
        if product in watch.product_only or any(vendor == v or product == p for v, p in identities):
            return True
    return False


def _scheme_warnings(watches, aliases):
    """Name CPython watches whose scheme cannot order CPython pre-releases."""
    warnings = []
    for watch in watches:
        identities, product_only = watch_identities(watch, aliases)
        cpython = 'cpython' in product_only or any(
            product == 'cpython' and vendor.startswith('python') for vendor, product in identities)
        # A distribution package watch follows the distribution's version order.
        if cpython and watch.scheme != Scheme.PYTHON and not watch.osv:
            warnings.append(f'{watch.id}: CPython watches need scheme = "python"; '
                            f'"{watch.scheme.value}" does not order CPython pre-releases, '
                            'so a match can read unknown or be wrong')
    return warnings


def watch_check(store, watches, aliases, days, now):
    for warning in aliases.warnings:
        print('alias warning: ' + warning)
    for collision in collisions(watches, aliases):
        print('collision: ' + collision)
    for warning in _scheme_warnings(watches, aliases):
        print('scheme warning: ' + warning)
    matched = {watch.id: [] for watch in watches}
    near = {watch.id: [] for watch in watches}
    earliest = datetime.min.replace(tzinfo=now.tzinfo)
    cutoff = now - timedelta(days=days) if days <= (now - earliest).days else earliest
    rows = store.connection.execute('SELECT * FROM records ORDER BY id') if store else ()
    found = False
    for row in rows:
        found = True
        record = _record(row)
        if not isinstance(record, dict):
            continue
        metadata = record.get('cveMetadata')
        text = metadata.get('datePublished') if isinstance(metadata, dict) else None
        text = text or row['ingested_at']
        try:
            if not isinstance(text, str):
                raise ValueError('Publication date must be a string')
            published = datetime.fromisoformat(text.replace('Z', '+00:00'))
            if published.tzinfo is None:
                published = published.replace(tzinfo=timezone.utc)
        except (ValueError, TypeError):
            published = datetime.fromisoformat(row['ingested_at'])
        if published < cutoff:
            continue
        kev = store.connection.execute('SELECT json FROM kev WHERE cve=?', (row['id'],)).fetchone()
        for watch in watches:
            result = resolve(record, json.loads(kev[0]) if kev else None, watch, aliases, packages=True)
            if _active(result):
                matched[watch.id].append(row['id'])
            elif result is not None or _near(record, watch, aliases):
                near[watch.id].append(row['id'])
    if not found:
        print('no records ingested yet')
    for watch in watches:
        print(f'{watch.id}: matched {", ".join(matched[watch.id]) or "none"}; '
              f'near misses {", ".join(near[watch.id]) or "none"}')
    _coverage_notice(watch.id for watch in watches if watch.eol)
    return 0


def replay(store, watches, aliases, path):
    text = read_text(path, 'acceptance list')
    try:
        document = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, RecursionError) as error:
        raise ValueError(toml_error('acceptance list', error, text)) from None
    expected = document.get('expect')
    if not isinstance(expected, list) or not expected:
        raise ValueError(FixedDiagnostic('Acceptance list requires [[expect]] entries'))
    by_id = {watch.id: watch for watch in watches}
    entries = []
    for number, entry in enumerate(expected, 1):
        if (not isinstance(entry, dict) or set(entry) != {'watch_id', 'cve'}
                or not isinstance(entry['watch_id'], str) or entry['watch_id'] not in by_id
                or not isinstance(entry['cve'], str)
                or not re.fullmatch(r'CVE-[0-9]{4}-[0-9]{4,}', entry['cve'])):
            raise ValueError(FixedDiagnostic(f'acceptance list entry {number}: invalid entry'))
        entries.append((by_id[entry['watch_id']], entry['cve']))
    success = True
    for watch, cve in entries:
        row = store.connection.execute('SELECT json FROM records WHERE id=?', (cve,)).fetchone()
        kev = store.connection.execute('SELECT json FROM kev WHERE cve=?', (cve,)).fetchone()
        record = _record(row) if row else {'cveMetadata': {'cveId': cve}}
        matched = _active(resolve(record, json.loads(kev[0]) if kev else None, watch, aliases, packages=True))
        print(f'{watch.id} {cve}: {"matched" if matched else "not matched"}')
        success &= matched
    return 0 if success else 1


def _adapter_schema_present(store):
    """The migration marker is authoritative for read-only adapter diagnostics."""
    return store is not None and store.get_meta('adapter_schema_version') is not None


def _synology_notices(db, cve):
    """Include evidence-free owners and owners retained through retraction."""
    rows = db.execute("""SELECT a.source, a.json,
        EXISTS(SELECT 1 FROM json_each(a.json, '$.cves') WHERE json_extract(value, '$.value') = ?) AS listed
        FROM advisories a
        WHERE listed OR EXISTS (
            SELECT 1 FROM advisory_support s
            WHERE s.source=a.source AND s.source_id=a.source_id AND s.identity=?
        )
        ORDER BY a.source, a.source_id""", (cve, cve)).fetchall()
    notices = [json.loads(row['json']) for row in rows if row['source'] == 'synology' and row['listed']]
    return notices, all(row['source'] == 'synology' for row in rows)


def _print_synology_notices(notices, cve):
    for notice in notices:
        print('Synology advisory (no version data)')
        print(f"  ID: {notice['source_id']}")
        print(f"  Title: {notice['title']}")
        print(f"  URL: {notice['url']}")
        print(f"  Published: {notice['published']}")
        names = ', '.join(p['name'].removeprefix('synology:') for p in notice['products'])
        print('  Products: ' + (names or 'none recognised'))
        if (notice.get('vendor_statement') == 'none_affected'
                and cve in notice.get('statement_cves', ())):
            print('  none affected (vendor statement)')


def explain(store, watches, aliases, cve, watch_id):
    watch = next((watch for watch in watches if watch.id == watch_id), None)
    if watch is None:
        print('unknown watch ID: ' + watch_id)
        return 1
    from cornicen import advisory, advisory_verdict
    with store.transaction():
        db = store.connection
        row = db.execute('SELECT json FROM records WHERE id=?', (cve,)).fetchone()
        notices = []
        routed = False
        if _adapter_schema_present(store):
            routed = Engine.route_for(db, cve, watch, aliases) == 'advisory'
            notices, synology_only = _synology_notices(db, cve)
        applied_watches = store.get_meta('applied_watches_hash')
        applied_aliases = store.get_meta('applied_aliases_hash')
        skew = bool(applied_watches and applied_aliases and
                    (applied_watches != Engine.watch_definitions_hash(watches)
                     or applied_aliases != aliases.fingerprint()))
        if not applied_watches or not applied_aliases:
            print('applied configuration unknown')
        elif skew:
            print('matching configuration differs from what the daemon applied')
        if not routed and row is None and notices and synology_only:
            _print_synology_notices(notices, cve)
            return 0
        print(f'Current-file evaluation: {watch.id} {cve}; version={watch.version}; '
              f'scheme={watch.scheme.value}; alias_map_version={aliases.version}')
        pair = store.connection.execute(
            'SELECT * FROM pairs WHERE watch_id=? AND record_id=?', (watch_id, cve)).fetchone()
        label = 'Applied pair state: ' if skew else 'Stored pair state: '
        print(label + (json.dumps(dict(pair), sort_keys=True) if pair else 'none'))
        if routed:
            record = _record(row) if row else None
            result = advisory_verdict.debian_verdict(db, cve, watch, aliases, record=record)
            if result is None:
                result = advisory.resolve(db, cve, watch, aliases, record=record)
            print(f'Current decision: applicability={result.state.value}; confidence={result.confidence}')
            print('Evidence: ' + result.evidence)
            _print_synology_notices(notices, cve)
            return 0
        if row is None:
            print('Current decision: retained record unavailable; applicability unknown')
            _print_synology_notices(notices, cve)
            return 1
        kev = store.connection.execute('SELECT json FROM kev WHERE cve=?', (cve,)).fetchone()
        result = resolve(_record(row), json.loads(kev[0]) if kev else None, watch, aliases, packages=True)
        if result is None:
            print('Current decision: identity miss; no identity match')
        else:
            print(f'Current decision: applicability={result.state.value}; '
                  f'exploited={str(result.exploited).lower()}; confidence={result.confidence}')
            print('Evidence: ' + result.evidence)
        _print_synology_notices(notices, cve)
        return 0


def outbox_list(store, failed):
    db = store.connection
    columns = {row['name'] for row in db.execute('PRAGMA table_info(outbox)')}
    legacy_events = 'enqueued_at' not in columns and db.execute('PRAGMA table_info (events)').fetchone()
    query = '''SELECT *, max(due_at,coalesce(next_attempt_at,due_at)) AS eligible_at
               FROM outbox WHERE sent_at IS NULL'''
    if failed:
        query += ' AND attempts > 0'
    count = 0
    for row in db.execute(query + ' ORDER BY eligible_at,id'):
        body = json.loads(row['body_json'])
        item = {key: row[key] for key in ('id', 'urgency', 'due_at',
                                         'attempts', 'next_attempt_at', 'eligible_at')}
        if legacy_events:
            created, = db.execute("SELECT min(created_at) FROM events WHERE watch_id || '|' || record_id = ?",
                                  (row['pair_key'],)).fetchone()
            item['enqueued_at'] = created or row['due_at']
        else:
            item['enqueued_at'] = row['enqueued_at'] if 'enqueued_at' in columns else row['due_at']
        dirty = row['dirty'] if 'dirty' in columns else True
        item.update(watch_id=body.get('watch_id'), record_id=body.get('record_id'),
                    component=None if body.get('watch_id') else body.get('record_id'),
                    pair_key=row['pair_key'], reasons=json.loads(row['reasons_json']),
                    revalidation='awaiting revalidation' if dirty else 'clean')
        if 'accepted' in body:
            item['accepted'] = body['accepted']
        if 'acceptance_lapsed' in body:
            item['acceptance_lapsed'] = body['acceptance_lapsed']
        print(json.dumps(item, sort_keys=True))
        count += 1
    print(f'Pending rows: {count}')
    return 0


_ACCEPTS_UNREADABLE = 'accepted: not applied (watch list unreadable)'


def _diagnostic_document(config, store, *, inventory=None):
    if config is None:
        return (), None
    # A list R-P17 rejects, or cannot check without the store, reads as unreadable (v0.8.0 output).
    try:
        document = load_document(config.watchlist_path)
        if inventory is not None:
            inventory.extend(document[0])
        if store is None and any(package_only(watch) for watch in document[0]):
            return (), None
        validate_watch_transition(store, document[0])
        if config.versions_path is None:
            return document, None
        parsed = versionsfile.parse_versions(versionsfile.read_versions(config.versions_path))
        binding = versionsfile.bind_versions(parsed, document[0])
        if inventory is not None:
            inventory.extend(binding.effective)
        return (binding.effective, document[1]), binding
    except WatchlistError:
        return (), None


def _freshness_rows(binding, now, config):
    return [{versionsfile.WATCH: watch_id,
             versionsfile.CONFIRMED: binding.matched[watch_id].confirmed.isoformat()}
            for watch_id in versionsfile.unconfirmed(binding, now, config.versions_stale_days)]


def _print_freshness(binding, now, config):
    for watch_id in versionsfile.unconfirmed(binding, now, config.versions_stale_days):
        print(versionsfile.UNCONFIRMED_LINE.format(watch_id, binding.matched[watch_id].confirmed.date()))


def _accepted(document, config, store, now):
    watches, entries = document
    by_id = {watch.id.casefold(): watch for watch in watches}
    result = []
    for entry in entries:
        held = 0
        if store is not None and entry.watch.casefold() in by_id:
            for row in store.connection.execute(
                    'SELECT body_json FROM outbox WHERE pair_key=? AND sent_at IS NULL',
                    (f'{by_id[entry.watch.casefold()].id}|{entry.cve}',)):
                held += bool(json.loads(row[0]).get('accepted', {}).get('held'))
        result.append(dict(accept.detail(entry), watch_id=entry.watch, cve=entry.cve,
                           state=accept.state(entry, by_id, now, config.timezone), held=held))
    return result


def _accepted_text(entries):
    for entry in entries:
        until = entry['until'] or 'version change'
        if entry['until'] and entry['version'] is not None:
            until += ' or version change'
        print(f"accepted: {entry['watch_id']}/{entry['cve']} until {until} — "
              f"{entry['state']}; held {entry['held']}; {_clean_reason(entry['reason'])}")
    counts = [sum(e['state'] == state for e in entries) for state in ('active', 'unknown-watch')]
    print(f'accepted: {counts[0]} active, {len(entries) - sum(counts)} lapsed, {counts[1]} unknown watch')


def _accept_warnings(store, watches, entries, aliases, now, config):
    by_id = {watch.id.casefold(): watch for watch in watches}
    warnings = []
    for entry in entries:
        current = accept.state(entry, by_id, now, config.timezone)
        label = f'{entry.watch}/{entry.cve}'
        print(f'accepted: {label} — {current}; {_clean_reason(entry.reason)}')
        if current == 'unknown-watch':
            warnings.append(f'{label}: unknown watch id')
        elif current.startswith('lapsed'):
            warnings.append(f'{label}: lapsed ({accept.lapse_reason(current)})')
        if entry.until:
            from zoneinfo import ZoneInfo
            local_date = now.astimezone(ZoneInfo(config.timezone)).date()
            if (entry.until - local_date).days > config.accept_warn_days:
                warnings.append(f'{label}: long (more than {config.accept_warn_days} days)')
        if store is None:
            print(f'{label}: matches not checked (no database)')
        elif entry.watch.casefold() in by_id:
            row = store.connection.execute('SELECT json FROM records WHERE id=?', (entry.cve,)).fetchone()
            kev = store.connection.execute('SELECT json FROM kev WHERE cve=?', (entry.cve,)).fetchone()
            record = _record(row) if row else None
            if row is None and kev and store.get_meta('kev_only:' + entry.cve):
                record = {'cveMetadata': {'cveId': entry.cve}}
            if not _active(resolve(record, json.loads(kev[0]) if kev else None,
                                   by_id[entry.watch.casefold()], aliases, packages=True)):
                warnings.append(f'{label}: matches nothing')
    for warning in warnings:
        print('accept warning: ' + warning)
    return warnings


def github_status_line(store):
    state = github_status(store)
    descriptions = {
        'token': 'authenticated', 'none': 'unauthenticated', 'unknown': 'authentication unknown',
        'token-unusable': f"token unusable ({state['problem']}), using unauthenticated access",
        'token-rejected': 'token rejected by GitHub (HTTP 401), using unauthenticated access; replace the token file and restart',
    }
    if state['auth'] == 'token-unusable' and state['problem'] == 'permissions':
        descriptions['token-unusable'] = (str(token_permissions('CORNICEN_GITHUB_TOKEN_FILE'))
                                          + '; using unauthenticated access')
    rate = state['rate_limit']
    detail = 'rate limit not seen yet'
    if rate:
        reset = datetime.fromisoformat(rate['reset']).astimezone(timezone.utc).strftime('%H:%M')
        observed = datetime.fromisoformat(rate['observed_at']).astimezone(timezone.utc).strftime('%H:%M')
        detail = f"rate limit {rate['remaining']}/{rate['limit']}, resets {reset} UTC (seen {observed} UTC)"
    return 'github: ' + descriptions[state['auth']] + '; ' + detail


def release_check_count(config, store=None, *, document=None):
    try:
        applied = store.get_meta('applied_watches') if store else None
        if applied is not None:
            return sum(bool(w.get('latest_release')) for w in json.loads(applied))
        if document is None:
            document, _ = _diagnostic_document(config, store)
        return sum(w.latest_release is not None for w in document[0]) if document else 0
    except (WatchlistError, AttributeError, ValueError, TypeError):
        return 0


def _status_source(source, store, now, config):
    state, detail = assess(source, store, now, config)
    if source == 'synology':
        from cornicen.sources.synology_rss import SynologyState
        detail = '; '.join((detail, *SynologyState(store).status_details()))
    secrets = (config.ntfy_token, config.github_token, config.deadman_url,
               config.webhook_url, config.webhook_secret)
    detail = safe_message(RuntimeError(detail), *secrets)
    if source == 'watchlist' and detail.startswith('Dead-letter records:'):
        db = store.connection
        columns = {row['name'] for row in db.execute('PRAGMA table_info (dead_letters)')}
        error_column = 'last_error' if 'last_error' in columns else 'detail'
        rows = db.execute(
            f"SELECT record_id, {error_column} AS last_error FROM dead_letters "
            "WHERE source='watchlist' ORDER BY record_id"
        ).fetchall()
        for row in rows:
            record_id = safe_message(RuntimeError(row['record_id']), *secrets)
            error = safe_message(RuntimeError(row['last_error']), *secrets)
            if len(rows) > 1 or record_id not in detail or error not in detail:
                detail += f'; {record_id}: {error}'
    return state, detail


def status_json(store, now, config, *, document=None, binding=None):
    from cornicen.adapters import status
    if store is not None and document is None:
        document, binding = _diagnostic_document(config, store)
    result = dict(schema_version=1, available=False, container_healthy=False,
                  sources={}, adapters=status(config.adapters if config else None), baseline_complete=False, reconcile_at=None, github=github_status(store),
                  release_checks=release_check_count(config, store, document=document) if store is not None else 0)
    if store is None:
        result['accepted'] = []
        sys.stdout.write(json.dumps(result, sort_keys=True) + '\n')
        return 1
    if store is not None and not _adapter_schema_present(store):
        result.pop('adapters')
    eol_ids = _eol_ids(config, document)
    if eol_ids:
        result['eol_coverage_limited'] = eol_ids
    if store is not None:
        sources = {'cvelist', 'kev', 'epss'}
        sources.update(active_sources(store, config))
        for source in sorted(sources):
            state, detail = _status_source(source, store, now, config)
            cursor = store.connection.execute(
                'SELECT value,content_time FROM cursors WHERE source=?', (source,)).fetchone()
            result['sources'][source] = dict(
                state=state, detail=detail,
                cursor=cursor['value'] if cursor else None,
                content_time=cursor['content_time'] if cursor else None)
        result.update(available=True, container_healthy=container_healthy(store, now, config),
                      baseline_complete=bool(store.get_meta('baseline_complete')),
                      reconcile_at=store.get_meta('reconcile_at'))
        if store.get_meta(cvelist_gap.DAYS) is not None:
            result[cvelist_gap.SOURCE] = cvelist_gap.status(store, now or datetime.now(timezone.utc))
    # v0.8.0: an unreadable list leaves `accepted` out and writes nothing to stderr.
    if config is not None and document:
        result['accepted'] = _accepted(document, config, store, now or datetime.now(timezone.utc))
    if store is not None and binding is not None:
        result[versionsfile.UNCONFIRMED] = _freshness_rows(binding, now, config)
    sys.stdout.write(json.dumps(result, sort_keys=True) + '\n')
    return 0 if result['available'] else 1


DEFAULT_REPORT_GROUPS = ('baseline-affected', 'baseline-exploited', 'open', 'not-affected', 'dead-letters')
REPORT_GROUPS = (*DEFAULT_REPORT_GROUPS, 'unknown')


def report(store, args, eol_ids=(), config=None, now=None, *, document=None, binding=None, output=None):
    watch_ids = {watch_id.casefold() for watch_id in args.watch or ()}
    snapshot = nullcontext() if store.connection.in_transaction else store.transaction()
    with snapshot:
        accepted = None
        watches, entries = (), ()
        now = now or datetime.now(timezone.utc)
        if config is not None:
            if document is None:
                document, binding = _diagnostic_document(config, store)
                eol_ids = _eol_ids(config, document, args.watch)
            if document:
                watches, entries = document
                by_id = {watch.id.casefold(): watch for watch in watches}
                accepted = [dict(accept.detail(entry), watch_id=entry.watch, cve=entry.cve,
                                 state=accept.state(entry, by_id, now, config.timezone))
                            for entry in entries]
        by_pair = {(e['watch_id'].casefold(), e['cve']): e for e in accepted or ()}

        def annotation(row):
            entry = by_pair.get((row['watch_id'].casefold(), row['record_id']))
            return {key: entry[key] for key in ('reason', 'until', 'version', 'state')} if entry else None

        columns = {row['name'] for row in store.connection.execute('PRAGMA table_info(pairs)')}
        selected_columns = 'watch_id,record_id,state,alias_map_version'
        if 'alias_map_version' not in columns:
            selected_columns = selected_columns.replace('alias_map_version', 'NULL AS alias_map_version')
        pair_columns = f'SELECT {selected_columns} FROM pairs WHERE '
        groups = (
            ('Baseline: affected', pair_columns + "baseline=1 AND state='affected'"),
            ('Baseline: exploited (unknown version)', pair_columns +
             "baseline=1 AND state='unknown' AND exploited=1"),
            ('Open matches', pair_columns +
             "baseline=0 AND (state='affected' OR (state='unknown' AND exploited=1))"),
            ('Not affected (recorded, no alert)', pair_columns + "state='not_affected'"),
            ('Dead letters', 'SELECT source,record_id,attempts FROM dead_letters'),
        )
        selected = []
        clause, params = watch_filter(store.connection, watch_ids) if watch_ids else ('', ())
        for (group, (label, query)) in zip(DEFAULT_REPORT_GROUPS, groups):
            if args.group and group not in args.group:
                continue
            if watch_ids and group == 'dead-letters':
                continue
            selected.append((group, label, query + clause, params))
        unknown_selected = 'unknown' in (args.group or ())
        unknown_items = []
        unknown_accepted = 0
        if unknown_selected:
            current_ids = {watch.id.casefold() for watch in watches}
            if watch_ids:
                current_ids.intersection_update(watch_ids)
            if current_ids and 'alias_map_version' not in columns:
                rows = store.connection.execute(f"""SELECT {selected_columns}, evidence FROM pairs
                    WHERE state='unknown' AND exploited = 0 ORDER BY watch_id,record_id""")
                rows = (row for row in rows if row['watch_id'] is not None
                        and row['watch_id'].casefold() in current_ids)
            else:
                rows = unknowns.rows(store.connection, current_ids)
            for row in rows:
                entry = annotation(row)
                unknown_accepted += entry is not None and entry['state'] == 'active'
                unknown_items.append(dict(
                    watch_id=row['watch_id'], record_id=row['record_id'], state=row['state'],
                    alias_map_version=row['alias_map_version'], accepted=entry,
                    reason=unknowns.classify(row['evidence'])))
        if binding is not None:
            # Report rows do not query cursors. Check that schema before emitting freshness.
            versionsfile.probe_report_cursors(store.connection)
        text_format = args.format == 'text'
        if text_format:
            totals = report_counts(store.connection, watches, entries, now,
                                   config.timezone if config else 'UTC',
                                   groups=args.group, watch_ids=watch_ids)
            count_keys = ('affected', 'exploited_unknown', 'open', 'not_affected', 'dead_letters')
            keys_by_group = dict(zip(DEFAULT_REPORT_GROUPS, count_keys))
            counts = [f'{label}: {totals[keys_by_group[group]]}'
                      for group, label, query, params in selected]
            if unknown_selected:
                counts.append(f'Unknown (not alerting): {len(unknown_items) - unknown_accepted}')
            if accepted:
                counts.append(f"Accepted (not alerting): {totals['accepted'] + unknown_accepted}")
            print('Summary: ' + '; '.join(counts))
            _coverage_notice(eol_ids, output=output)
        else:
            _coverage_notice(eol_ids, file=sys.stderr, output=output)
        if config is not None and accepted is None:
            print(_ACCEPTS_UNREADABLE, file=sys.stderr)
        for group, label, query, params in selected:
            if text_format:
                print(label + ':')
            order = 'source,record_id' if group == 'dead-letters' else 'watch_id,record_id'
            for row in store.connection.execute(query + ' ORDER BY ' + order, params):
                item = dict(row)
                if accepted is not None and group != 'dead-letters':
                    item['accepted'] = annotation(row)
                if args.format == 'jsonl':
                    item.update(schema_version=1, group=group)
                print(json.dumps(item, sort_keys=True))
        if unknown_selected:
            if text_format:
                print('Unknown applicability (not alerting):')
            for item in unknown_items:
                if args.format == 'jsonl':
                    item.update(schema_version=1, group='unknown')
                print(json.dumps(item, sort_keys=True))
        if binding is not None:
            if text_format:
                _print_freshness(binding, now, config)
            else:
                result = dict(schema_version=1)
                result[versionsfile.UNCONFIRMED] = _freshness_rows(binding, now, config)
                print(json.dumps(result, sort_keys=True))
        return 0


class _ArgumentParser(argparse.ArgumentParser):
    def parse_known_args(self, args=None, namespace=None):
        if self.prog == 'cornicen run':
            self.root.run_command = True
        return super().parse_known_args(args, namespace)

    def error(self, message):
        if getattr(self.root, 'run_command', False):
            self.exit(2, 'usage: cornicen [--config CONFIG] run\n')
        super().error(message)


def _parser():
    parser = _ArgumentParser(prog='cornicen')
    parser.add_argument('--config', type=Path,
                        default=Path(os.environ.get('CORNICEN_CONFIG', '/config/cornicen.toml')))
    commands = parser.add_subparsers(dest='command', required=True)
    for name in ('run', 'healthcheck'):
        commands.add_parser(name)
    report_parser = commands.add_parser('report')
    report_parser.add_argument('--watch', action='append')
    report_parser.add_argument('--group', choices=REPORT_GROUPS, action='append')
    report_parser.add_argument('--format', choices=('text', 'jsonl'), default='text')
    adapter = commands.add_parser('adapter').add_subparsers(dest='adapter_command', required=True)
    adapter.add_parser('rebaseline').add_argument('name')
    db = commands.add_parser('db').add_subparsers(dest='db_command', required=True)
    db.add_parser('backup').add_argument('--output', type=Path, required=True)
    version = commands.add_parser('version').add_subparsers(dest='version_command', required=True)
    comparison = version.add_parser('compare')
    comparison.add_argument('left')
    comparison.add_argument('right')
    comparison.add_argument('--scheme', choices=[scheme.value for scheme in Scheme], required=True)
    commands.add_parser('status').add_argument('--json', action='store_true')
    gap = commands.add_parser(cvelist_gap.COMMAND).add_subparsers(required=True)
    gap.add_parser(cvelist_gap.ACK).add_argument('date')
    explanation = commands.add_parser('explain')
    explanation.add_argument('cve')
    explanation.add_argument('--watch', required=True)
    queue = commands.add_parser('outbox').add_subparsers(dest='outbox_command', required=True)
    queue.add_parser('list').add_argument('--failed', action='store_true')
    watch = commands.add_parser('watch').add_subparsers(dest='watch_command', required=True)
    importer.register(watch)
    check = watch.add_parser('check')
    check.add_argument('--days', type=int, default=90)
    check.add_argument('--file', type=Path)
    check.add_argument('--strict', action='store_true')
    commands.add_parser('selftest')
    acceptance = commands.add_parser('replay')
    acceptance.add_argument('--list', type=Path, required=True)
    commands.add_parser('notify').add_subparsers(dest='notify_command', required=True).add_parser('test')
    parser.root = parser
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for child in action.choices.values():
                child.root = parser
                for child_action in child._actions:
                    if isinstance(child_action, argparse._SubParsersAction):
                        for grandchild in child_action.choices.values():
                            grandchild.root = parser
    return parser


def main(argv=None):
    return _command(_parser().parse_args(argv))


def _status(store, args, config, now, document, binding, eol_ids, output):
    if args.json:
        return status_json(store, now(), config, document=document, binding=binding)
    sources = {'cvelist', 'kev', 'epss'}
    sources.update(active_sources(store, config))
    for source in sorted(sources):
        state, detail = _status_source(source, store, now(), config)
        print(f'{source}: {state}; {detail}')
    if store.get_meta(cvelist_gap.DAYS) is not None:
        for line in cvelist_gap.status_lines(cvelist_gap.status(store, now())):
            print(line)
    print('release checks: ' + str(release_check_count(config, store, document=document)))
    if _adapter_schema_present(store):
        from cornicen.adapters import status_lines
        adapter_lines = status_lines(config.adapters)
        github_adapter = next(line for line in adapter_lines if line.startswith('github: '))
        print(github_status_line(store) + '; advisory adapter: ' + github_adapter.split(': ', 1)[1])
        for line in adapter_lines:
            if not line.startswith('github: '):
                print(line)
    else:
        print(github_status_line(store))
    print('container: ' + ('healthy' if container_healthy(store, now(), config) else 'unhealthy'))
    print('reconcile: ' + (store.get_meta('reconcile_at') or 'none'))
    if document:
        _accepted_text(_accepted(document, config, store, now()))
    else:
        print('accepted: not checked (watch list unreadable)')
    _coverage_notice(eol_ids, output=output)
    if binding is not None:
        _print_freshness(binding, now(), config)
    return 0


def _command(args, *, config=None):
    store = None
    watches = ()
    declared_watches = ()
    is_status = args.command == 'status'
    is_report = args.command == 'report'
    operator = is_status or is_report
    overlay = False
    flushing = False
    startup_bound = False
    diagnostic_inventory = []
    global _notice_printed
    _notice_printed = False
    eol_ids = []
    notice_file = None
    try:
        if args.command == 'version':
            scheme = Scheme(args.scheme)
            left, right = args.left, args.right
            if scheme == Scheme.OPAQUE:
                left, right = normalise(left), normalise(right)
            relation = compare(left, right, scheme)
            print('unknown' if relation is None else
                  'less' if relation < 0 else 'greater' if relation > 0 else 'equal')
            return 1 if relation is None else 0
        if args.command == 'watch' and args.watch_command == importer.COMMAND:
            print(importer.import_file(args.format, args.input, args.out))
            return 0
        # Diagnostic processes read daemon state, never the GitHub secret file.
        running = args.command == 'run'
        if config is None:
            env = os.environ if running else {
                key: value for key, value in os.environ.items() if key != 'CORNICEN_GITHUB_TOKEN_FILE'}
            config = load_config(args.config, env)
        overlay = operator and config.versions_path is not None
        now = lambda: datetime.now(timezone.utc)
        if args.command == 'notify':
            n = Notification('test-' + now().isoformat(), '', 'notification test', ('test',),
                             'normal', {'detail': 'Cornicen notification channel test'})
            delivered = _notifier(config).send(n)
            print('delivered' if delivered else 'delivery failed')
            return 0 if delivered else 1
        if args.command == 'watch' and args.watch_command == 'check':
            if args.days <= 0:
                raise ValueError('days must be positive')
            path = args.file if args.file is not None else config.watchlist_path
            # Keep the public validation path used by existing CLI integrations.
            load_watchlist(path)
            watches, accepts = load_document(path)
            eol_ids = [watch.id for watch in watches if watch.eol]
            aliases = AliasMap.load(extra=config.aliases_path)
            if Path(config.db_path).is_file():
                store = Store(config.db_path, read_only=True)
            validate_watch_transition(store, watches)
            watch_check(store, watches, aliases, args.days, now())
            warnings = _accept_warnings(store, watches, accepts, aliases, now(), config)
            return 1 if args.strict and (aliases.warnings or collisions(watches, aliases) or warnings
                                         or _scheme_warnings(watches, aliases)) else 0
        if is_report:
            notice_file = sys.stderr if args.format == 'jsonl' else None
        if args.command == 'selftest':
            if config.acceptance_list_path is None:
                raise ValueError('Acceptance self-test is not configured')
            store = Store(config.db_path, read_only=True)
            entries = acceptance.load_entries(config.acceptance_list_path)
            pinned = acceptance.load_watches(config.acceptance_watchlist_path, entries)
            outcomes = acceptance.evaluate(store, entries, pinned, AliasMap.load(extra=config.aliases_path))
            for outcome in outcomes:
                print(outcome.line())
            print(acceptance.verdict(outcomes)[1])
            return (3 if any(item.verdict == 'could not check' for item in outcomes) else
                    1 if any(item.verdict == 'regression' for item in outcomes) else 0)
        versions = None
        validated_document = None
        if running and config.versions_path is not None:
            stamp = document_stamp(config.watchlist_path)
            watches, accepts = load_document(config.watchlist_path)
            loaded_stamp = document_stamp(config.watchlist_path)
            declared_watches = watches
            versions = versionsfile.parse_versions(versionsfile.read_versions(config.versions_path))
            watches = versionsfile.bind_versions(versions, watches).effective
            startup_bound = True
            if stamp is not None and loaded_stamp == stamp:
                validated_document = _ValidatedDocument(config.watchlist_path, stamp, watches, accepts)
        if not running and not Path(config.db_path).is_file():
            if is_status and args.json:
                return status_json(None, now(), config)
            if args.command == 'db':
                raise FileNotFoundError(file_error('database', FileNotFoundError()))
            print('unhealthy: database unavailable')
            _coverage_notice(eol_ids, file=notice_file)
            return 1
        try:
            store = Store(config.db_path, read_only=args.command not in ('run', 'adapter', cvelist_gap.COMMAND))
        except (OSError, sqlite3.Error):
            if args.command == 'db':
                raise ValueError(file_error('database', PermissionError())) from None
            raise
        if operator:
            output = versionsfile.ReportOutput()
            try:
                with redirect_stdout(output.stream(sys.stdout)), redirect_stderr(output.stream(sys.stderr)):
                    if is_report:
                        with store.transaction():
                            document, binding = _diagnostic_document(config, store, inventory=diagnostic_inventory)
                            eol_ids = _eol_ids(config, document, args.watch)
                            code = report(store, args, eol_ids, config, now(), document=document,
                                          binding=binding, output=output)
                    else:
                        document, binding = _diagnostic_document(config, store, inventory=diagnostic_inventory)
                        eol_ids = _eol_ids(config, document)
                        code = _status(store, args, config, now, document, binding, eol_ids, output)
            finally:
                if is_status and args.json:
                    # A close failure must discard the spool too.
                    connection, store = store.connection, None
                    connection.close()
            # Stream errors after a successful read still use the legacy diagnostic.
            flushing = True
            output.flush()
            return code
        if args.command == 'run':
            store.migrate()
        if args.command == cvelist_gap.COMMAND:
            if not cvelist_gap.ack(store, args.date):
                print(cvelist_gap.ACK_NOT_FOUND)
                return 1
            print(cvelist_gap.ACK_OK + args.date)
            return 0
        if args.command == 'adapter':
            from cornicen.adapters import REGISTRY
            from cornicen.adapterstore import AdapterStore
            if args.name not in REGISTRY:
                raise ValueError('unknown adapter')
            store.migrate()
            result = AdapterStore(store, Path(config.db_path).parent).rebaseline(
                args.name, now().isoformat().replace('+00:00', 'Z'))
            print({'complete': 'Adapter rebaselined. Permanent gap history retained',
                   'absence': 'Missing members accepted. Coverage unchanged'}[result])
            return 0
        if args.command == 'healthcheck':
            healthy = container_healthy(store, now(), config)
            print('healthy' if healthy else 'unhealthy')
            return 0 if healthy else 1
        if args.command == 'outbox':
            return outbox_list(store, args.failed)
        if args.command == 'db':
            backup(store.connection, args.output)
            print('SQLite backup created: ' + str(args.output))
            print('Back up watch/config/alias files separately.')
            return 0
        if versions is None:
            stamp = document_stamp(config.watchlist_path) if running else None
            watches, accepts = load_document(config.watchlist_path)
            if stamp is not None and document_stamp(config.watchlist_path) == stamp:
                validated_document = _ValidatedDocument(config.watchlist_path, stamp, watches, accepts)
        aliases = AliasMap.load(extra=config.aliases_path)
        if args.command == 'explain':
            if config.versions_path is not None:
                versions = versionsfile.parse_versions(versionsfile.read_versions(config.versions_path))
                watches = versionsfile.bind_versions(versions, watches).effective
            return explain(store, watches, aliases, args.cve, args.watch)
        if args.command == 'replay':
            return replay(store, watches, aliases, args.list)
        engine = Engine(store, watches, aliases, config, now, _notifier(config), accepts=accepts,
                        validated_document=validated_document)
        http = Http(config.user_agent, config.user_agent_overrides,
                    data_dir=Path(config.db_path).parent,
                    download_budgets=config.download_budgets, github_token=config.github_token)
        from cornicen.releases import ReleaseChecker
        cvelist = CveListSource(http, store, config.github_token_problem,
                                ntfy_token=config.ntfy_token, deadman_url=config.deadman_url,
                                webhook_url=config.webhook_url, webhook_secret=config.webhook_secret)
        engine.release_checker = ReleaseChecker(cvelist)
        scheduler = Scheduler(engine, {'cvelist': cvelist,
                                       'kev': KevSource(http), 'epss': EpssSource(http, store)},
                              versions=versions, watch_stamp=stamp)
        if versions is not None:
            scheduler.declared_watches = declared_watches
        return scheduler.run()
    except Exception as error:
        discarded = not flushing or isinstance(error, UnicodeEncodeError)
        if is_status and args.json:
            return status_json(None, None, config)
        if (args.command == 'watch' and args.watch_command == 'check' and isinstance(error, WatchlistError)
                and (args.file is not None or args.strict
                     or any(problem.startswith('accept entry ') for problem in error.problems))):
            for problem in error.problems:
                print(redact_tokens('watch validation error: ' + problem,
                                    config.ntfy_token if config else None,
                                    config.github_token if config else None,
                                    config.deadman_url if config else None, config.webhook_url if config else None, config.webhook_secret if config else None))
            return 1
        if overlay and not diagnostic_inventory:
            try:
                _diagnostic_document(config, None, inventory=diagnostic_inventory)
            except Exception:
                # Opening the store failed before inventory was loaded.
                pass
        if diagnostic_inventory:
            watches = diagnostic_inventory
        elif config is not None and not watches:
            try:
                watches, _ = load_document(config.watchlist_path)
            except Exception:
                # An unavailable inventory must not replace the original failure.
                pass
        if declared_watches:
            watches = (*declared_watches, *watches)
        error_name = redact_tokens(type(error).__name__, config.ntfy_token if config else None, config.github_token if config else None, config.deadman_url if config else None, config.webhook_url if config else None, config.webhook_secret if config else None)
        error_name = public_token(error_name, watches) or 'Exception'
        if (is_report and overlay and not flushing) or startup_bound:
            print(versionsfile.COMMAND_FAILURE.format(error_name))
            return 1
        fixed = error.args[0] if error.args and type(error.args[0]) is FixedDiagnostic else None
        message = safe_message(error, config.ntfy_token if config else None, config.github_token if config else None, config.deadman_url if config else None, config.webhook_url if config else None, config.webhook_secret if config else None)
        if isinstance(error, acceptance.AcceptanceError):
            if type(error.public_message) is FixedDiagnostic:
                fixed = error.public_message
            else:
                fixed = None
                message = safe_message(ValueError(error.public_message),
                                       config.ntfy_token if config else None,
                                       config.github_token if config else None,
                                       config.deadman_url if config else None, config.webhook_url if config else None, config.webhook_secret if config else None)
        if (isinstance(error, sqlite3.DatabaseError)
                and getattr(error, 'sqlite_errorcode', None) == sqlite3.SQLITE_NOTADB):
            fixed = FixedDiagnostic('file is not a database')
        if isinstance(error, WatchlistError):
            if all(type(problem) is FixedDiagnostic for problem in error.public_problems):
                fixed = '; '.join(error.public_problems)
        # Only explicitly fixed diagnostics bypass inventory and secret filters.
        # Alias validation uses a closed grammar because its source is pinned.
        fixed = fixed if fixed is not None else alias_diagnostic(str(error))
        if fixed is not None:
            message = str(fixed)
        else:
            message = public_text(message, watches)
        print(f'command failed: {error_name}: {message}')
        # Overlay status wrote its buffered notice only after stdout succeeded.
        if not operator or (not discarded and not (is_status and overlay)):
            _coverage_notice(eol_ids, file=notice_file)
        return 2 if args.command == 'selftest' else 1
    finally:
        if store is not None:
            store.connection.close()
