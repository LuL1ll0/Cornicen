# script-purpose: Schedule Cornicen feeds, reload watches, and emit heartbeats.
# script-class: pipeline-tool
# script-trigger: Cornicen daemon ticks.
# script-tests: tests/test_t3a_reload.py, tests/test_t3a_owners.py
"""Read source and inventory state, write cycle state, and emit minute heartbeats.

Library API; run returns 0 on orderly shutdown and reports cycle failures.
"""

from datetime import date, datetime, timedelta, timezone
import json
import re
import signal
import threading
import time
import unicodedata
from urllib.parse import urlsplit, unquote, quote, quote_plus, parse_qsl

from cornicen import acceptance
from cornicen.deadman import ping
from cornicen.diagnostics import CycleFailure
from cornicen.counts import REPORT_KEYS, report_counts
from cornicen.github import github_status
from cornicen.health import assess, active_sources
from cornicen.model import DeferredPoll
from cornicen.public_text import prepare_inventory, public_text, public_token
from cornicen.sources.cvelist_gap import ADAPTER, SOURCE as GAP_SOURCE, GapAudit
from cornicen.store import TransactionAborted
from cornicen.versionsfile import ParsedVersions, UNCONFIRMED, bind_versions, unconfirmed
from cornicen.watchlist import document_stamp, load_document, validate_watch_transition, WatchlistError


FETCH_RETRY_SECONDS = (120, 300, 900)
ACCEPTANCE_RETRY = timedelta(hours=1)


GITHUB_KEYS = ('auth', 'limit', 'remaining', 'reset', 'observed_at')


def redact_tokens(message, *tokens, preserve_layout=False):
    message = ''.join(c for c in str(message) if not unicodedata.category(c).startswith('C')
                      or (preserve_layout and c in '\n\t'))
    secrets = set()
    for token in tokens:
        if token is None:
            continue
        secret = token.reveal()
        values = {secret}
        if secret.lower().startswith(('https://', 'http://')):
            # Include transport and diagnostic representations before public_text.
            for url in (secret, unquote(secret)):
                values.update((url, url.split('#', 1)[0]))
                try:
                    parts = urlsplit(url)
                except ValueError:
                    continue
                host = parts.hostname or ''
                try:
                    values.add(host.encode('idna').decode('ascii'))
                    values.add(host.encode('ascii').decode('idna'))
                except UnicodeError:
                    pass
                values.update((parts.netloc,
                               parts.netloc.rpartition('@')[0], parts.hostname or '',
                               parts.path, parts.query))
                values.update(part for part in parts.path.split('/') if len(unquote(part)) >= 6)
                values.update(value for _, value in parse_qsl(parts.query) if len(value) >= 6)
                values.update(field.partition('=')[2] for field in parts.query.split('&')
                              if len(unquote(field.partition('=')[2])) >= 6)
        values.update(unquote(value) for value in tuple(values))
        values.update(quote(value, safe='') for value in tuple(values))
        values.update(quote(value, safe='/') for value in tuple(values))
        values.update(quote_plus(value, safe='') for value in tuple(values))
        values.update(quote(value, safe=':/?=@') for value in tuple(values))
        for value in values:
            for form in (value, json.dumps(value)[1:-1]):
                form = ''.join(c for c in form if not unicodedata.category(c).startswith('C'))
                if form:
                    secrets.add(form)
    # A component must not leave a suffix of a longer representation behind.
    if secrets:
        # Percent hex digits are case insensitive; ordinary credential text is not.
        def pattern(value):
            return ''.join(''.join('[' + c.lower() + c.upper() + ']' if c.isalpha() else c
                                   for c in part) if re.fullmatch(r'%[0-9A-Fa-f]{2}', part)
                           else re.escape(part)
                           for part in re.split(r'(%[0-9A-Fa-f]{2})', value))
        message = re.sub('|'.join(pattern(value) for value in sorted(secrets, key=lambda v: (-len(v), v))),
                         lambda _: '[redacted]', message)
    return message


def safe_message(error, token=None, *tokens):
    """Keep operational text, never serialize payloads or inventory diagnostics."""
    if isinstance(error, WatchlistError):
        return 'Watchlist validation failed'
    if any(not isinstance(arg, (str, int, float, type(None))) for arg in error.args):
        return 'Exception details withheld (non-text payload)'
    message = redact_tokens(str(error), token, *tokens)
    # Exceptions may embed a whole record, a quoted field, or HTTP headers.
    message = re.split(r'[{}]|\[(?=[\[\{"\'])', message, maxsplit=1)[0]
    message = re.sub(r'(["\']).*?\1', '[redacted]', message)
    message = re.sub(r'(?i)(?<![A-Za-z0-9])(authorization|bearer|token|password|secret|api[_-]?key)[\s:=]+.*',
                     r'\1 [redacted]', message)
    if re.search(r'\b(cveMetadata|containers|affected|descriptions)\b', message):
        return 'Exception details withheld (record payload)'
    return message[:300] or 'Exception details withheld'


_STAMP_UNSET = object()


class Scheduler:
    intervals = {'cvelist': timedelta(hours=1), 'kev': timedelta(hours=6),
                 'epss': timedelta(days=1)}

    def __init__(self, engine, sources, clock=None, output=print, monotonic=None, *,
                 versions: ParsedVersions | None = None, watch_stamp=_STAMP_UNSET):
        self.versions = versions
        self.declared_watches = engine.watches if versions is not None else ()
        self.engine, self.sources = engine, sources
        gap_audit = getattr(sources.get('cvelist'), ADAPTER, None)
        self.gap_audit = gap_audit if isinstance(gap_audit, GapAudit) else None
        self.release_worker = None
        self.release_job = None
        self.release_outcome = []
        self.release_started = None
        self.release_timed_out = False
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.monotonic = monotonic or time.monotonic
        self.output = output
        self.stop = threading.Event()
        self.next_poll = {}
        self._fetch_failures = {}
        self._normal_deadlines = {}
        self._unfinished_polls = {}
        self._attempted_notices = set()
        delay = self._epss_current_date_delay(self.clock())
        if delay is not None:
            self.next_poll['epss'] = self.monotonic() + delay
        self.watch_stamp = self._stamp() if watch_stamp is _STAMP_UNSET else watch_stamp
        self._watch_verdict_pending = False
        self.component = 'scheduler'
        self._watch_apply_failed = False
        self.acceptance_started = False
        self.acceptance_stamp = None
        self.deadman_last_attempt = None
        self.deadman_result = "ok"
        self.deadman_worker = None
        self.deadman_outcome = []
        self.deadman_timed_out = False

    def _epss_current_date_delay(self, now):
        """Return seconds until UTC midnight only for a committed current date."""
        cursor = self.engine.db.execute("SELECT value FROM cursors WHERE source='epss'").fetchone()
        try:
            score_date = date.fromisoformat(cursor[0]) if cursor else None
        except (TypeError, ValueError):
            score_date = None
        utc = now.astimezone(timezone.utc)
        if score_date == utc.date():
            return ((utc + timedelta(days=1)).replace(hour=0, minute=0, second=0,
                                                     microsecond=0) - utc).total_seconds()
        return None

    def _stamp(self):
        return document_stamp(self.engine.config.watchlist_path)

    def _reload(self):
        engine = self.engine
        engine._require_reload_owner(engine.db)
        stamp = self._stamp()
        rejected = engine.store.get_meta('watchlist_rejected')
        if stamp == self.watch_stamp and rejected is None and not self._watch_verdict_pending:
            return
        try:
            watches, accepts = load_document(self.engine.config.watchlist_path)
            if self._stamp() != stamp:
                raise WatchlistError(['Watchlist changed while reading'])
            validate_watch_transition(self.engine.store, watches, previous=self.engine.watches)
            if self.versions is not None:
                declared = watches
                watches = bind_versions(self.versions, watches).effective
        except WatchlistError:
            # Never persist parser errors: they may include private inventory.
            with engine._reload_transaction():
                engine.store.set_meta('watchlist_rejected', json.dumps(stamp))
                engine._watchlist_health()
        else:
            self._watch_verdict_pending = True
            try:
                if watches == engine.watches and engine._identity_version == (engine.aliases, engine.aliases.version):
                    with engine._reload_transaction():
                        if rejected is not None and stamp is not None and self._stamp() == stamp:
                            engine._clear_watchlist_rejection()
                        engine.db.execute('UPDATE outbox SET dirty=1 WHERE sent_at IS NULL')
                        engine._watchlist_health()
                elif rejected is not None:
                    engine.reload_watches(watches, _validated_stamp=stamp)
                else:
                    engine.reload_watches(watches)
            except Exception:
                self._watch_apply_failed = True
                raise
            engine.accepts = accepts
            if self.versions is not None:
                self.declared_watches = declared
            self.watch_stamp = stamp
        self._watch_verdict_pending = False

    def _acceptance_stamps(self):
        stamps = []
        for path in (self.engine.config.acceptance_list_path,
                     self.engine.config.acceptance_watchlist_path):
            try:
                stat = path.stat()
                stamps.append((stat.st_mtime_ns, stat.st_size, stat.st_ino))
            except OSError:
                stamps.append(None)
        return tuple(stamps)

    def _refresh_acceptance_holds(self):
        # This must precede run_cycle's retention pruning. Invalid files retain
        # the previous holds; the main evaluation reports their rejection.
        try:
            engine = self.engine
            if not engine.config.acceptance_list_path:
                return
            entries = acceptance.load_entries(engine.config.acceptance_list_path)
            engine.acceptance_holds = frozenset(cve for _, cve in entries)
            desired = json.dumps(sorted(engine.acceptance_holds))
            if engine.store.get_meta('acceptance_holds') != desired:
                with engine.store.transaction():
                    engine.store.set_meta('acceptance_holds', desired)
        except TransactionAborted:
            raise
        except Exception:
            pass

    def _acceptance(self, now):
        engine = self.engine
        try:
            if not engine.config.acceptance_list_path or not engine.store.get_meta('baseline_complete'):
                return
            stamp = self._acceptance_stamps()
            last = engine.store.get_meta('acceptance_last_run')
            try:
                previous = datetime.fromisoformat(last) if last else None
            except (ValueError, TypeError):
                previous = None
            invalid = previous is None or previous.utcoffset() is None or previous > now
            health = engine.db.execute("SELECT state FROM health WHERE source='acceptance'").fetchone()
            unhealthy = health is not None and health['state'] == 'unhealthy'
            elapsed = None if invalid else now - previous
            due = (not self.acceptance_started or stamp != self.acceptance_stamp or invalid
                   or (elapsed >= ACCEPTANCE_RETRY if unhealthy else
                       elapsed > timedelta(days=engine.config.acceptance_interval_days)))
            if not due:
                return
            try:
                entries = acceptance.load_entries(engine.config.acceptance_list_path)
                watches = acceptance.load_watches(engine.config.acceptance_watchlist_path, entries)
                outcomes = acceptance.evaluate(engine.store, entries, watches, engine.aliases)
                state, detail, reason = acceptance.verdict(outcomes)
            except acceptance.AcceptanceError:
                state, detail, reason = 'unhealthy', 'Acceptance list rejected', 'rejected'
            except TransactionAborted:
                raise
            except Exception:
                state, detail, reason = 'unhealthy', 'Acceptance self-test failed', 'failed'
            with engine.store.transaction():
                engine.store.set_meta('acceptance_last_run', now.isoformat())
                engine._health('acceptance', state, detail, reason)
            self.acceptance_started = True
            self.acceptance_stamp = stamp
            self._flush()
        except TransactionAborted:
            raise
        except Exception:
            # Include baseline reads, health recording and delivery in the guard.
            # Even secondary failures must never expose private exception text.
            pass

    def _collect_releases(self):
        if self.engine.release_checker is None:
            return
        if not any(w.latest_release for w in self.engine.watches):
            if self.engine.release_checker is not None:
                self.engine.release_checker.applied = None
            with self.engine.store.transaction():
                self.engine.db.execute("DELETE FROM health WHERE source='releases'")
            # A still-running worker must be reported again if checks are re-enabled.
            self.release_timed_out = False
        worker = self.release_worker
        if worker is None:
            return
        done = not worker.is_alive()
        if done and self.release_outcome and self.release_outcome[0]:
            # Keep the completed job until commit succeeds; failures roll back
            # metadata, notices and health together and retry on a later tick.
            self.release_job.record(self.engine.release_checker, self.engine)
        elif not self.release_timed_out and (done or self.monotonic() - self.release_started >= 10):
            if any(w.latest_release for w in self.engine.watches):
                with self.engine.store.transaction():
                    self.engine._health('releases', 'unhealthy', 'Release checks failed', 'failed')
                # Only a recorded timeout counts; disabled checks record none.
                self.release_timed_out = True
        if done:
            self.release_worker = None
            self.release_job = None

    def _releases(self):
        if self.release_worker is not None or self.engine.release_checker is None:
            return
        job = self.engine.release_checker.prepare(self.engine)
        if job is None:
            return
        self.release_job = job
        self.release_started = self.monotonic()
        self.release_timed_out = False
        self.release_outcome = outcome = []
        def request():
            try:
                job.fetch()
            except Exception:
                outcome.append(False)
            else:
                outcome.append(True)
        self.release_worker = threading.Thread(target=request, daemon=True)
        self.release_worker.start()

    def _deadman_status(self, now):
        if self.engine.config.deadman_url is None:
            return 'off'
        # due_at is the original delivery deadline. A retry backoff must not
        # hide a still-failing delivery from the external monitor.
        failed = self.engine.db.execute(
            'SELECT 1 FROM outbox WHERE sent_at IS NULL AND attempts>0 AND due_at<=? LIMIT 1',
            (now.isoformat(),)).fetchone()
        return 'skipped' if failed else self.deadman_result

    def _collect_deadman(self):
        worker = self.deadman_worker
        if worker is None:
            return
        elapsed = self.monotonic() - self.deadman_last_attempt
        done = not worker.is_alive()
        if not done and elapsed < 30:
            return
        if not self.deadman_timed_out:
            result, finished = self.deadman_outcome[0] if done else ('failed', elapsed)
            self.deadman_result = result if finished < 30 else 'failed'
            self.deadman_timed_out = True
            # Only the scheduler touches SQLite, including timeout health.
            try:
                with self.engine.store.transaction():
                    self.engine._health('deadman',
                                        'healthy' if self.deadman_result == 'ok' else 'unhealthy',
                                        'Ping complete' if self.deadman_result == 'ok' else 'Ping failed',
                                        None if self.deadman_result == 'ok' else 'failed')
            except Exception:
                pass
        if done:
            self.deadman_worker = None

    def _deadman(self, status):
        if status in ('off', 'skipped') or self.deadman_worker is not None:
            return
        elapsed = self.monotonic()
        if (self.deadman_last_attempt is not None
                and elapsed - self.deadman_last_attempt < self.engine.config.deadman_interval_minutes * 60):
            return
        self.deadman_last_attempt = elapsed
        self.deadman_outcome = outcome = []
        self.deadman_timed_out = False
        url = self.engine.config.deadman_url.reveal()
        monotonic = self.monotonic
        def request():
            try:
                ping(url)
            except Exception:
                result = 'failed'
            else:
                result = 'ok'
            outcome.append((result, monotonic() - elapsed))
        self.deadman_worker = threading.Thread(target=request, daemon=True)
        self.deadman_worker.start()

    def _fetch_attempts(self, source):
        row = self.engine.db.execute(
            "SELECT attempts FROM retry_queue WHERE source=? AND record_id='@fetch'",
            (source,)).fetchone()
        return row[0] if row else 0

    def _record_poll_failure(self, source):
        interval = self.intervals[source].total_seconds()
        if source == 'epss':
            # A missing daily score file is normally polled hourly.
            interval = min(interval, 3600)
        failures = self._fetch_failures.get(source, 0)
        if failures < len(FETCH_RETRY_SECONDS):
            self._fetch_failures[source] = failures + 1
            return min(interval, FETCH_RETRY_SECONDS[failures])
        return interval

    def _reconcile_poll(self, name, attempts):
        if name in self._unfinished_polls:
            before = self._unfinished_polls.pop(name)
            # A later cycle error kept this source due. Reconcile
            # the earlier fetch before counting the new attempt.
            # If one archive clears @fetch and a later failed archive
            # recreates it at the same count, a finaliser error hides
            # that failure here. The next wait is one step shorter.
            if attempts and attempts != before:
                self._record_poll_failure(name)
            elif not attempts and before:
                self._fetch_failures.pop(name, None)

    def tick(self):
        self.component = 'scheduler'
        self._watch_apply_failed = False
        self._attempted_notices.clear()
        if self.engine.config.deadman_url is not None:
            self._collect_deadman()
        now = self.clock()
        elapsed = self.monotonic()
        self.component = 'watchlist'
        self._reload()
        ingests = []
        counts = {}
        next_poll = dict(self.next_poll)
        finished = {}
        # Isolation ends at poll() return. Lazy record iteration happens in
        # the engine and can still fail the cycle. Polls share a connection:
        # each must finish its own transactions or another poll's rollback
        # can discard its writes. A second raiser may already have committed
        # autocommit writes. Inline failure delivery can delay peer polls and
        # their retry deadlines, which start when each poll finishes.
        failed_poll_source = None
        try:
            for name, interval in self.intervals.items():
                counts[name] = 0
                if name not in self.next_poll or elapsed >= self.next_poll[name]:
                    self.component = name
                    attempts = self._fetch_attempts(name)
                    try:
                        results = self.sources[name].poll(now)
                    except Exception as error:
                        # Report the first raise before polling a slow peer.
                        # Every raiser stays due; only returned ingests enter
                        # the normal cycle below.
                        if failed_poll_source is None:
                            failed_poll_source = name
                            self._reconcile_poll(name, attempts)
                            recorded = self._failed_cycle(error, poll_failure=True)
                            if not recorded:
                                # The health write itself failed.
                                return
                        else:
                            self.engine.db.rollback()
                        continue
                    next_poll[name] = elapsed + interval.total_seconds()
                    if isinstance(results, DeferredPoll):
                        # There is no ingest to retry if the finalizer fails.
                        normal = self._normal_deadlines.get(name, elapsed)
                        if normal > elapsed:
                            next_poll[name] = normal
                        self.next_poll[name] = next_poll[name]
                        continue
                    self._reconcile_poll(name, attempts)
                    self._unfinished_polls[name] = attempts
                    self._normal_deadlines[name] = next_poll[name]
                    finished[name] = self.monotonic()
                    ingests.extend(results)
                    counts[name] = sum(len(result.records) + len(result.kev or {})
                                       + len(result.epss or {}) for result in results)
            self.component = 'engine'
            self._refresh_acceptance_holds()
            gap = {}
            cycle_options = {}
            if failed_poll_source is not None:
                cycle_options.update(failed_poll_source=failed_poll_source)
                if self._attempted_notices:
                    cycle_options.update(attempted_notices=self._attempted_notices)
            if self.engine.release_checker is not None:
                cycle_options.update(release_checks=False)
            if self.gap_audit is not None:
                def audit():
                    gap[GAP_SOURCE] = self.gap_audit.tick(self.engine.store, self.engine._health, self.clock())

                cycle_options.update(after_ingest=audit)
            report = self.engine.run_cycle(ingests, **cycle_options)
            for name, end in finished.items():
                if self._fetch_attempts(name):
                    next_poll[name] = end + self._record_poll_failure(name)
                else:
                    self._normal_deadlines.pop(name, None)
                    self._fetch_failures.pop(name, None)
                    if name == 'epss':
                        delay = self._epss_current_date_delay(now)
                        next_poll[name] = elapsed + (3600 if delay is None else delay)
            for name in finished:
                self._unfinished_polls.pop(name, None)
            self._collect_releases()
            self._releases()
            self._acceptance(now)
            # A failed engine cycle must retry its sources on the next minute.
            self.next_poll = next_poll
            if failed_poll_source is None:
                for component in ('engine', 'scheduler'):
                    row = self.engine.store.connection.execute(
                        'SELECT state FROM health WHERE source=?', (component,)).fetchone()
                    if row and row['state'] == 'unhealthy':
                        with self.engine.store.transaction():
                            self.engine._health(component, 'healthy', 'Cycle completed')
                        self.engine._flush()
            self.component = 'scheduler'
            db = self.engine.store.connection
            components = (*self.intervals, 'watchlist')
            health_sources = set(components)
            health_sources.update(active_sources(self.engine.store, self.engine.config))
            health = {name: assess(name, self.engine.store, now, self.engine.config)
                      for name in health_sources}
            statuses = {name: health[name][0] for name in components}
            report_summary = dict.fromkeys(REPORT_KEYS)
            try:
                totals = report_counts(db, self.engine.watches, self.engine.accepts,
                                       now, self.engine.config.timezone)
                report_summary = {key: totals[key] for key in REPORT_KEYS}
            except Exception:
                pass
            github = dict.fromkeys(GITHUB_KEYS)
            github['auth'] = 'unknown'
            try:
                state = github_status(self.engine.store)
                values = dict.fromkeys(GITHUB_KEYS)
                values['auth'] = state['auth']
                rate = state['rate_limit']
                if rate is not None:
                    for key in ('limit', 'remaining'):
                        values[key] = rate[key]
                    for key in ('reset', 'observed_at'):
                        values[key] = int(datetime.fromisoformat(rate[key]).timestamp())
                github = values
            except Exception:
                pass
            freshness = {}
            if self.versions is not None:
                binding = bind_versions(self.versions, self.declared_watches)
                freshness[UNCONFIRMED] = len(unconfirmed(binding, now, self.engine.config.versions_stale_days))
            inventory = self._log_inventory()
            health_details = {}
            withheld = 0
            for name, verdict in health.items():
                # The audit has a fixed machine field name. Only its detail
                # goes through the same text and inventory boundary.
                key = name if name == GAP_SOURCE else public_token(name, inventory)
                if key is None:
                    withheld += 1
                    continue
                health_details[key] = public_text(safe_message(RuntimeError(
                    verdict[1]), self.engine.config.ntfy_token, self.engine.config.github_token, self.engine.config.deadman_url, self.engine.config.webhook_url, self.engine.config.webhook_secret),
                    inventory)
            deadman = self._deadman_status(self.clock())
            self.output(json.dumps({'time': now.isoformat(), 'sources': statuses,
                                    **gap,
                                    **freshness,
                                    'deadman': deadman,
                                    'health_details': health_details,
                                    'health_details_withheld': withheld,
                                    'ingested': counts, 'events': len(report.events),
                                    'report': report_summary, 'github': github,
                                    'sent': report.sent, 'pending': db.execute(
                                        'SELECT count(*) FROM outbox WHERE sent_at IS NULL').fetchone()[0]},
                                   sort_keys=True))
        finally:
            closed = set()
            close_error = None
            for ingest in ingests:
                if id(ingest.records) in closed:
                    continue
                closed.add(id(ingest.records))
                try:
                    close = getattr(ingest.records, 'close', None)
                    if close is not None:
                        close()
                except Exception as error:
                    if close_error is None:
                        close_error = error

        if failed_poll_source is None:
            if close_error is not None:
                raise close_error
            self._deadman(deadman)
        self._attempted_notices.clear()
        return report

    def _flush(self):
        if self._attempted_notices:
            self.engine._flush(exclude_ids=self._attempted_notices)
        else:
            self.engine._flush()

    def _log_inventory(self):
        watches = self.engine.watches
        if self.versions is not None:
            watches = (*self.declared_watches, *watches)
        return prepare_inventory(watches)

    def _failed_cycle(self, error, *, poll_failure=False):
        inventory = self._log_inventory()
        config = self.engine.config
        tokens = (config.ntfy_token, config.github_token, config.deadman_url,
                  config.webhook_url, config.webhook_secret)
        error_name = public_token(redact_tokens(type(error).__name__, *tokens), inventory) or 'Exception'
        component = 'engine' if self.component == 'watchlist' else self.component
        if self._watch_apply_failed:
            message = detail = f'watch list apply failed ({error_name})'
            self._watch_apply_failed = False
        else:
            message = public_text(safe_message(error, *tokens), inventory)
            detail = f'{error_name}: {message}'[:300]
        entry = {'time': self.clock().isoformat(), 'component': component,
                 'error': error_name, 'message': message}
        recorded = False
        try:
            # Defensively discard open work before recording cycle health.
            # Health and its outbox entry must commit independently of that work.
            self.engine.store.connection.rollback()
            with self.engine.store.transaction():
                self.engine._health(component, 'unhealthy', CycleFailure(error_name, detail))
            recorded = True
            if poll_failure:
                delivery_error = None
                for row_id in self.engine._due_health_notices(component):
                    self._attempted_notices.add(row_id)
                    try:
                        self.engine._flush_health_notice(row_id)
                    except Exception as notice_error:
                        if delivery_error is None:
                            delivery_error = notice_error
                if delivery_error is not None:
                    raise delivery_error
            else:
                self._flush()
        except Exception as health_error:
            # A database/delivery outage must not defeat the cycle boundary.
            # Report the secondary failure on the same JSON line.
            entry['health_error'] = public_token(redact_tokens(type(health_error).__name__, self.engine.config.ntfy_token, self.engine.config.github_token, self.engine.config.deadman_url, self.engine.config.webhook_url, self.engine.config.webhook_secret), inventory) or 'Exception'
            entry['health_message'] = public_text(safe_message(health_error, self.engine.config.ntfy_token, self.engine.config.github_token, self.engine.config.deadman_url, self.engine.config.webhook_url, self.engine.config.webhook_secret),
                                                  inventory)
        if not poll_failure:
            self._attempted_notices.clear()
        self.output(json.dumps(entry, sort_keys=True))
        return recorded

    def _settle_debian(self):
        from pathlib import Path
        from cornicen.adapters import REGISTRY
        from cornicen.adapterstore import AdapterStore, stamp

        entry = REGISTRY['debian']
        if entry.effective(self.engine.config.adapters.get('debian', False)):
            persistence = AdapterStore(self.engine.store, Path(self.engine.config.db_path).parent)
            # Debian settles again in its own turn. Nothing is sent before the first reload.
            persistence.try_settle_debian(stamp(self.clock()), export=entry.export, on_health=self.engine._health)

    def run(self):
        previous = signal.signal(signal.SIGTERM, lambda *_: self.stop.set())
        startup = True
        try:
            while not self.stop.is_set():
                started = self.monotonic()
                try:
                    if startup:
                        startup = False
                        self._settle_debian()
                    self.tick()
                except Exception as error:
                    self._failed_cycle(error)
                elapsed = self.monotonic() - started
                self.stop.wait(max(0, 60 - elapsed))
        finally:
            signal.signal(signal.SIGTERM, previous)
        return 0
