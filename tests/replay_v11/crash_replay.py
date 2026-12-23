# script-purpose: Interrupt replay transaction boundaries and reopen durable stores.
# script-class: harness
# script-trigger: tests/test_f4.py through the foundation harness.
# script-tests: tests/test_f4.py, tests/replay_v11/test-crash-replay.py, tests/replay_v11/test-msrc-crash-classification.py, tests/test_task1_a.py, tests/test_task1_b2.py, tests/test_task2_b2.py, tests/test_task3_b2.py, tests/test_task4_b2.py, tests/test_task6_b2.py
"""Read foundation timelines; write temporary SQLite stores and staging files.

Library helper for unittest (exit 0 success, 1 failure). No production hooks.
Injection before/after savepoints rolls back open work; acknowledgements inject
only after commit, excluding the external send-before-ack at-least-once window.
"""
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import dataclass
from datetime import timedelta
from functools import cache
from hashlib import sha256
from pathlib import Path
import ast
import inspect
import json
import sys
from textwrap import dedent
from unittest.mock import patch

from cornicen.store import Store
from cornicen.adapterstore import AdapterStore, instant, stamp
from tests.replay_v11.fixture_adapter import ValidationBackend


def unique_entries(name, entries):
    result = {}
    for key, value in entries:
        if key in result:
            raise AssertionError(f'{name}: duplicate entry {key}')
        result[key] = value
    return result


SKIPPED_SITES = unique_entries('SKIPPED_SITES', (
    (('src/cornicen/adapterstore.py', '_accept_batch', 1),
     (('foundation', 'github'), 'batch acceptance and cursor commit; not yet crashed')),
    (('src/cornicen/adapterstore.py', '_audit_observation', 1),
     (('cisco', 'foundation', 'github', 'msrc'), 'resource audit clock; not yet crashed')),
    (('src/cornicen/adapterstore.py', '_clear_reappeared', 1),
     (('msrc',), 'clear absence acknowledgements; not yet crashed')),
    (('src/cornicen/adapterstore.py', '_defaults', 1),
     (('cisco', 'foundation', 'github', 'msrc'), 'default health dimensions; not yet crashed')),
    (('src/cornicen/adapterstore.py', '_process_resources', 1),
     (('cisco', 'foundation', 'github', 'msrc'), 'record audit clock; not yet crashed')),
    (('src/cornicen/adapterstore.py', '_process_resources', 2),
     (('foundation', 'github'), 'validated resource cache; not yet crashed')),
    (('src/cornicen/adapterstore.py', 'dimension', 1),
     (('cisco', 'foundation', 'github', 'msrc'), 'health dimension write; not yet crashed')),
    (('src/cornicen/adapterstore.py', 'dispatch', 2),
     (('cisco', 'github', 'msrc'), 'clear dispatch retry after independent poll; not yet crashed')),
    (('src/cornicen/adapterstore.py', 'dispatch', 3),
     (('cisco', 'github', 'msrc'), 'clear dispatch retry after resource processing; not yet crashed')),
    (('src/cornicen/adapterstore.py', 'ensure', 1),
     (('cisco', 'foundation', 'github', 'msrc'), 'initialize adapter cutoff; not yet crashed')),
    (('src/cornicen/adapterstore.py', 'finish_cycle', 1),
     (('cisco', 'github', 'msrc'), 'complete independent baseline; not yet crashed')),
    (('src/cornicen/adapterstore.py', 'finish_cycle', 2),
     (('cisco', 'foundation', 'github', 'msrc'), 'publish cycle health; not yet crashed')),
    (('src/cornicen/adapterstore.py', 'gap', 1),
     (('cisco', 'foundation', 'msrc'), 'gap ledger write; not yet crashed')),
    (('src/cornicen/adapterstore.py', 'pin_baseline_member', 1),
     (('msrc',), 'late baseline member pin; not yet crashed')),
    (('src/cornicen/adapterstore.py', 'process', 1),
     (('cisco', 'github', 'msrc'), 'complete independent baseline after processing; not yet crashed')),
    (('src/cornicen/adapterstore.py', 'quarantine', 1),
     (('cisco', 'foundation', 'msrc'), 'quarantine upsert; not yet crashed')),
    (('src/cornicen/adapterstore.py', 'reconcile_required', 1),
     (('cisco', 'github', 'msrc'), 'required resource reconciliation; not yet crashed')),
    (('src/cornicen/adapterstore.py', 'release_baseline_hold', 1),
     (('msrc',), 'release baseline summary hold; not yet crashed')),
    (('src/cornicen/adapterstore.py', 'resume', 1),
     (('cisco', 'msrc'), 'mark an invalid staged container as failed; not yet crashed')),
    (('src/cornicen/adapterstore.py', 'restore_health', 1),
     (('cisco', 'foundation', 'github', 'msrc'), 'restore persisted health; not yet crashed')),
    (('src/cornicen/adapterstore.py', 'retry', 1),
     (('cisco', 'foundation', 'github', 'msrc'), 'retry deadline and attempt count; not yet crashed')),
    (('src/cornicen/adapterstore.py', 'set_baseline_hold', 1),
     (('msrc',), 'place baseline summary hold; not yet crashed')),
    (('src/cornicen/adapterstore.py', 'stage_members', 1),
     (('foundation', 'github'), 'staged container registration; not yet crashed')),
    (('src/cornicen/engine.py', '_evaluate', 1),
     (('cisco', 'debian', 'foundation', 'github', 'msrc'), 'outer advisory evaluation savepoint; not yet crashed')),
    (('src/cornicen/engine.py', '_flush', 1),
     (('cisco', 'debian', 'foundation', 'github', 'msrc'), 'refresh pending outbox rows; not yet crashed')),
    (('tests/replay_v11/fixture_adapter.py', 'action', 1),
     (('foundation',), 'outer fixture ingest commit; not yet crashed')),
    (('src/cornicen/sources/github_advisories.py', 'set_hold', 1),
     (('github',), 'persist rate-limit hold; not yet crashed')),
    (('tests/replay_v11/osv_backend.py', 'action', 1),
     (('debian',), 'outer fixture ingest commit; not yet crashed')),
))

SITE_COUNTS = unique_entries('SITE_COUNTS', (
    (('src/cornicen/adapterstore.py', '_accept_batch'), 1),
    (('src/cornicen/adapterstore.py', '_audit_observation'), 1),
    (('src/cornicen/adapterstore.py', '_clear_reappeared'), 1),
    (('src/cornicen/adapterstore.py', '_defaults'), 1),
    (('src/cornicen/adapterstore.py', '_process_resources'), 2),
    (('src/cornicen/adapterstore.py', 'commit_staged'), 3),
    (('src/cornicen/adapterstore.py', 'dimension'), 1),
    (('src/cornicen/adapterstore.py', 'dispatch'), 2),
    (('src/cornicen/adapterstore.py', 'ensure'), 1),
    (('src/cornicen/adapterstore.py', 'finish_cycle'), 2),
    (('src/cornicen/adapterstore.py', 'gap'), 1),
    (('src/cornicen/adapterstore.py', 'pin_baseline_member'), 1),
    (('src/cornicen/adapterstore.py', 'process'), 1),
    (('src/cornicen/adapterstore.py', 'quarantine'), 1),
    (('src/cornicen/adapterstore.py', 'rebaseline'), 1),
    (('src/cornicen/adapterstore.py', 'reconcile_required'), 1),
    (('src/cornicen/adapterstore.py', 'release_baseline_hold'), 1),
    (('src/cornicen/adapterstore.py', 'resume'), 1),
    (('src/cornicen/adapterstore.py', 'restore_health'), 1),
    (('src/cornicen/adapterstore.py', 'retry'), 1),
    (('src/cornicen/adapterstore.py', 'set_baseline_hold'), 1),
    (('src/cornicen/adapterstore.py', 'settle_debian'), 1),
    (('src/cornicen/adapterstore.py', 'stage_members'), 1),
    (('src/cornicen/advisoryidentity.py', 'link'), 1),
    (('src/cornicen/engine.py', '_evaluate'), 1),
    (('src/cornicen/engine.py', '_flush'), 1),
    (('src/cornicen/engine.py', '_isolated'), 1),
    (('src/cornicen/engine.py', 'commit_advisory'), 1),
    (('src/cornicen/engine.py', 'observe_unknown_advisory'), 1),
    (('src/cornicen/outbox.py', 'deliver'), 1),
    (('src/cornicen/sources/csaf_directory.py', '_container'), 1),
    (('src/cornicen/sources/csaf_directory.py', 'charge'), 1),
    (('src/cornicen/sources/csaf_directory.py', 'commit_generation'), 1),
    (('src/cornicen/sources/csaf_directory.py', 'observe_listing'), 1),
    (('src/cornicen/sources/csaf_directory.py', 'record_failure'), 1),
    (('src/cornicen/sources/csaf_directory.py', 'record_success'), 1),
    (('src/cornicen/sources/csaf_directory.py', 'set_hold'), 1),
    (('src/cornicen/sources/csaf_directory.py', 'set_metadata'), 1),
    (('src/cornicen/sources/github_advisories.py', 'charge'), 1),
    (('src/cornicen/sources/github_advisories.py', 'check_detail'), 1),
    (('src/cornicen/sources/github_advisories.py', 'set_hold'), 1),
    (('src/cornicen/sources/github_advisories.py', 'set_pages'), 1),
    (('src/cornicen/sources/github_advisories.py', 'set_repo_id'), 1),
    (('src/cornicen/sources/osv_debian.py', '_pass'), 1),
    (('src/cornicen/sources/osv_debian.py', 'attempt'), 1),
    (('src/cornicen/sources/osv_debian.py', 'poll'), 1),
    (('src/cornicen/sources/synology_rss.py', 'observe_build'), 1),
    (('tests/replay_v11/fixture_adapter.py', 'action'), 1),
    (('tests/replay_v11/osv_backend.py', 'action'), 1),
))


class Crash(BaseException):
    """Process loss must escape ordinary record/transport exception handling."""


@cache
def source_file(filename):
    path = Path(filename).absolute()
    root = Path(__file__).resolve().parents[2]
    return str(path.relative_to(root) if path.is_relative_to(root) else path)


@cache
def transaction_ordinals(code):
    lines, start = inspect.getsourcelines(code)
    source = dedent(''.join(lines))
    calls = sorted((node.lineno, node.col_offset)
                   for node in ast.walk(ast.parse(source))
                   if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                   and node.func.attr == 'transaction')
    indents = [len(original) - len(trimmed)
               for original, trimmed in zip(lines, source.splitlines(keepends=True))]
    ordinals = {(start + line - 1, column + indents[line - 1]): ordinal
                for ordinal, (line, column) in enumerate(calls, 1)}
    # co_positions provides one position per two-byte instruction, including
    # inline caches where the caller's instruction pointer may be suspended.
    return {2 * index: ordinals.get((line, column))
            for index, (line, _, column, _) in enumerate(code.co_positions())}


class CommitInventory:
    def __init__(self):
        self.sites = {}
        self.skips = set()
        for (file, function, ordinal), (_, reason) in SKIPPED_SITES.items():
            if not reason.strip():
                raise AssertionError(f'{file}/{function} #{ordinal}: empty skip reason')

    def observe(self, name, family, frame, kind):
        code = frame.f_code
        file, function = source_file(code.co_filename), code.co_name
        key = file, function
        label = f'{name}: {file}/{function}/{frame.f_lineno}'
        expected = SITE_COUNTS.get(key)
        if expected is None:
            return f'{label}: unrecognised transaction site'
        sites = self.sites.setdefault(key, set())
        sites.add((code, frame.f_lasti))
        if len(sites) > expected:
            return f'{label}: expected {expected} transaction sites, observed {len(sites)}'
        if kind is None:
            ordinal = transaction_ordinals(code).get(frame.f_lasti)
            skip = file, function, ordinal
            families, _ = SKIPPED_SITES.get(skip, ((), ''))
            if family not in families:
                return f'{label}: unrecognised skip in {family}'
            self.skips.add((skip, family))

    def check_complete(self):
        errors = []
        for key, expected in SITE_COUNTS.items():
            observed = len(self.sites.get(key, ()))
            label = '/'.join(key)
            if not observed:
                errors.append(f'unreached site-count entry {label}')
            elif observed != expected:
                errors.append(f'{label}: expected {expected} transaction sites, observed {observed}')
        for key, (families, _) in SKIPPED_SITES.items():
            file, function, ordinal = key
            if not families:
                errors.append(f'unreached skip entry {file}/{function} #{ordinal} (no families)')
            for family in families:
                if (key, family) not in self.skips:
                    errors.append(f'unreached skip entry {file}/{function} #{ordinal} ({family})')
        if errors:
            raise AssertionError('\n'.join(errors))


def crash_kind(file, function, family):
    adapter = file == 'src/cornicen/adapterstore.py'
    engine = file == 'src/cornicen/engine.py'
    if file == 'src/cornicen/outbox.py' and function == 'deliver':
        return 'ack'
    if file == 'src/cornicen/advisoryidentity.py' and function == 'link':
        return 'alias'
    if family == 'debian' and (adapter or file == 'src/cornicen/sources/osv_debian.py'):
        return 'debian_' + function
    if family == 'synology' and (
            adapter or (engine and function in ('_evaluate', '_flush'))
            or (file == 'src/cornicen/sources/synology_rss.py' and function == 'observe_build')):
        return 'synology_' + function
    if (adapter and function == 'commit_staged'
            or engine and function in ('commit_advisory', '_isolated', 'observe_unknown_advisory')):
        return 'record'
    if family in ('cisco', 'msrc') and (
            file in ('src/cornicen/sources/msrc_csaf.py', 'src/cornicen/sources/cisco_csaf.py',
                     'src/cornicen/sources/csaf_directory.py')
            or (adapter and function in ('stage_members', '_accept_batch', '_finish_index',
                                         'rebaseline', '_acknowledge_rebaseline'))):
        return family + '_' + function
    if (family == 'github' and file == 'src/cornicen/sources/github_advisories.py'
            and function != 'set_hold'):
        return 'github_' + function
    return None


def run_all():
    from tests.replay_v11.harness import SCENARIOS, load_timeline

    inventory = CommitInventory()
    names = sorted(path.name.removesuffix('.input.jsonl') for path in SCENARIOS.glob('*.input.jsonl'))
    runs = {name: run(name, inventory=inventory) for name in names}
    # Interrupt the second stage so the next poll exercises Debian settlement.
    staged = [index for index, point in enumerate(runs['debian_exports'].points)
              if point.startswith('debian_stage_members:') and point.endswith(':after')]
    run('debian_exports', staged[1], inventory=inventory)
    # The retried CSAF polls exercise the recovery write for invalid staged containers.
    for name, family in (('csaf', 'msrc'), ('cisco_platform', 'cisco')):
        staged = next(index for index, point in enumerate(runs[name].points)
                      if point.startswith(f'{family}_stage_members:') and point.endswith(':after'))
        run(name, staged, inventory=inventory)
    # Repeating an already committed rebaseline uses the accepted enumeration.
    for name, family in (('debian_exports', 'debian'), ('synology_t3t4', 'synology')):
        command_tick = next(row['t'] for row in load_timeline(name)
                            if row.get('command') == ['adapter', 'rebaseline', family])
        replay = runs[name]
        accepted = next(index for index, (point, tick) in enumerate(zip(replay.points, replay.point_ticks))
                        if tick == command_tick and point.startswith(f'{family}__accept_batch:')
                        and point.endswith(':after'))
        run(name, accepted, inventory=inventory)
    inventory.check_complete()
    return runs


@dataclass
class CrashRun:
    result: object
    durable: dict
    points: list
    crashed: bool
    accounting: dict = None
    interrupted_accounting: list = None
    deliveries: list = None
    survived_stages: int = 0
    point_ticks: list = None


def run(name, crash_index=None, *, inventory=None):
    from tests.replay_v11 import harness as h
    from tests.replay_v11.github_backend import GitHubBackend, is_github
    from cornicen.sources.github_advisories import GitHubState
    from tests.replay_v11.msrc_backend import backend_for, is_msrc, is_cisco
    from tests.replay_v11.osv_backend import DebianBackend
    from tests.replay_v11.rss_backend import SynologyBackend, is_synology
    synology = is_synology(name)
    debian = name.startswith('debian_')
    reference = run(name) if debian and crash_index is not None else None
    cisco = is_cisco(name)
    CsafBackend = backend_for(name)
    msrc = is_msrc(name)
    github = is_github(name)
    family = next((family for family, matches in (
        ('synology', synology), ('debian', debian), ('cisco', cisco),
        ('msrc', msrc), ('github', github)) if matches), 'foundation')
    if inventory is None:
        inventory = CommitInventory()
    recognition_errors = set()
    points, durable = [], {}
    accounting, journal, accounting_writes, interrupted_accounting = {}, [], [], []
    deliveries = []
    survived_stages = 0
    active = False
    recognising = False
    active_tick = None
    point_ticks = []
    crashed = False
    transaction, queue = Store.transaction, Store.queue
    retry = AdapterStore.retry
    failures = {}
    witnessed = {}

    def record_retry(adapter, source, resource, tick, error, **kwargs):
        # Use the production backoff (including its actual jitter and headers),
        # recording the failure clock before any final-dump mutation can occur.
        old = adapter.db.execute(
            'SELECT attempts FROM adapter_retries WHERE source=? AND resource=?',
            (source, resource)).fetchone()
        attempts = (old[0] if old else 0) + 1
        wait = retry(adapter, source, resource, tick, error, **kwargs)
        key = source, resource
        if not (debian or synology):
            witnessed[key] = witnessed.get(key, 0) + 1
            failures[adapter.directory, source, resource] = (
                attempts, stamp(instant(tick) + timedelta(seconds=wait)), tick)
        return wait

    def hit(kind, site, side):
        nonlocal crashed
        if not active or kind is None:
            return
        point = f'{kind}:{site}:{side}'
        index = len(points)
        points.append(point)
        point_ticks.append(active_tick)
        if index == crash_index and not crashed:
            crashed = True
            raise Crash(point)

    @contextmanager
    def boundary(store):
        frame = sys._getframe(2)  # contextlib.__enter__ -> transaction caller
        file, function = source_file(frame.f_code.co_filename), frame.f_code.co_name
        site = f'{Path(file).name}/{function}/{frame.f_lineno}'
        kind = crash_kind(file, function, family)
        if recognising:
            error = inventory.observe(name, family, frame, kind)
            if error:
                # Let existing corruption controls exercise the replay invariants.
                recognition_errors.add(error)
                kind = None
        if kind != 'ack':
            hit(kind, site, 'before')
        with transaction(store) as db:
            yield db
        if (debian or synology) and file == 'src/cornicen/adapterstore.py' and function == 'retry':
            values = frame.f_locals
            adapter, source, resource = values['self'], values['source'], values['resource']
            row = adapter.db.execute('SELECT attempts,next_attempt_at FROM adapter_retries WHERE source=? AND resource=?', (source, resource)).fetchone()
            key = source, resource
            witnessed[key] = witnessed.get(key, 0) + 1
            failures[adapter.directory, source, resource] = (row['attempts'], row['next_attempt_at'], values['tick'])
        if github and file == 'src/cornicen/sources/github_advisories.py':
            values = frame.f_locals
            if function == 'charge':
                tick = values['tick']
                journal[:] = [t for t in journal if (instant(tick)-instant(t)).total_seconds() < 3600]
                journal.append(tick)
                if values['first']:
                    accounting_writes.append((values['repository'], 'first', tick))
            elif function == 'check_detail':
                accounting_writes.append((values['repository'], 'detail', (values['identity'], values['tick'])))
            elif function == 'set_pages':
                accounting_writes.append((values['repository'], 'pages', values['expected_pages']))
        hit(kind, site, 'after')

    def enqueue(store, *args, **kwargs):
        frame = sys._getframe(1)
        site = f'{Path(frame.f_code.co_filename).name}/{frame.f_code.co_name}/{frame.f_lineno}'
        hit('enqueue', site, 'before')
        result = queue(store, *args, **kwargs)
        hit('enqueue', site, 'after')
        return result

    class Backend(SynologyBackend if synology else DebianBackend if debian else CsafBackend if (msrc or cisco) else GitHubBackend if github else ValidationBackend):
        def __init__(self, registry):
            super().__init__(registry)
            if github:
                journal.clear()
            self.interrupted_retries = {}
            self.inert_crossings = set()
            self.closed = False

        def start_engine(self):
            super().start_engine()
            self.remember_inert_crossings()

        def remember_inert_crossings(self):
            # Remember the pair episode at initialization: identity linking can
            # subsequently retire that pair while leaving its inert row behind.
            for row in self.store.connection.execute(
                    'SELECT * FROM epss_crossings WHERE fired IS NULL AND crossing=0'):
                pair = self.store.connection.execute(
                    'SELECT episode FROM pairs WHERE watch_id=? AND record_id=?',
                    (row['watch_id'], row['record_id'])).fetchone()
                score = self.store.connection.execute(
                    'SELECT score FROM epss_crossing_scores WHERE cve=?',
                    (row['record_id'],)).fetchone()
                if (pair is not None and row['episode'] == pair['episode']
                        and (score is None or score['score'] is None)
                        and row['threshold'] == self.engine.config.epss_threshold
                        and row['rearm_ratio'] == self.engine.config.epss_rearm_ratio):
                    self.inert_crossings.add(tuple(row))

        def retry_counts(self):
            return {(r['source'], r['resource']): r['attempts'] for r in
                    self.store.connection.execute('SELECT * FROM adapter_retries')}

        def action(self, row):
            nonlocal active, active_tick, recognising, survived_stages
            active_tick = row['t']
            recognising = active = 'cycle' in row or 'command' in row
            pending, ingests = deepcopy(self.pending), list(self.ingests)
            before = self.retry_counts()
            accounting_before = len(accounting_writes)
            witnessed.clear()
            try:
                super().action(row)
            except Crash:
                recognising = False
                active = False
                interrupted_accounting.extend(accounting_writes[accounting_before:])
                # Only retry increments that survived the interrupted action's
                # rollback can explain a higher count after replaying that action.
                for key, count in self.retry_counts().items():
                    extra = count - before.get(key, 0)
                    assert 0 <= extra <= witnessed.get(key, 0), 'unwitnessed retry increment'
                    self.interrupted_retries[key] = self.interrupted_retries.get(key, 0) + extra
                if synology:
                    for stage in self.store.connection.execute(
                            'SELECT path,digest FROM staged_containers'):
                        path = Path(stage['path'])
                        assert path.is_file(), f'missing staged file after process loss: {path}'
                        assert sha256(path.read_bytes()).hexdigest() == stage['digest']
                        survived_stages += 1
                # Exception unwinding rolls back every open savepoint. Reopen the
                # same file, recreate the engine, then retry interrupted inputs.
                self.store.connection.close()
                self.store = Store(self.path)
                self.store.migrate()
                self.start_engine()
                self.pending, self.ingests = pending, ingests
                recognising = True
                super().action(row)
            finally:
                recognising = active = False
                if self.engine is not None:
                    self.remember_inert_crossings()

        def close(self):
            if self.closed:
                return
            self.closed = True
            try:
                self.remember_inert_crossings()
                self.compare_dump(h.dump_database(self.store.connection)['tables'])
            finally:
                super().close()

        def compare_dump(self, dump):
            # Compare all durable tables, including future adapter additions.
            for row in dump['staged_containers']['rows']:
                columns = dump['staged_containers']['columns']
                path = Path(row[columns.index('path')])
                assert path.is_file(), f'missing staged file: {path}'
                # The digest stays in the projection, so equality checks the
                # actual bytes against the uninterrupted corresponding resource.
                checksum = sha256(path.read_bytes()).hexdigest()
                assert checksum == row[columns.index('digest')], 'staged content digest'
                row[columns.index('path')] = checksum
            if github:
                state = GitHubState(self.store)
                assert state.meta('requests', []) == journal, 'unwitnessed GitHub charge'
                schedule = state.meta('schedule', {})
                for repository, checks in state.meta('detail_checks', {}).items():
                    schedule[repository]['detail_checks'] = checks
                accounting[len(accounting)] = schedule
                meta = dump['meta']
                column = meta['columns'].index('k')
                meta['rows'] = [r for r in meta['rows'] if r[column] not in ('github:requests', 'github:schedule', 'github:detail_checks')]
            retries = dump['adapter_retries']
            for row in retries['rows']:
                values = dict(zip(retries['columns'], row))
                key = values['source'], values['resource']
                assert values['attempts'] > 0, 'retry attempts must be positive'
                attempts, deadline, tick = failures[self.persistence.directory, *key]
                assert type(values['attempts']) is int and values['attempts'] == attempts
                assert values['next_attempt_at'] == deadline, 'retry backoff deadline'
                assert instant(tick) <= self.clock(), 'failure beyond harness clock'
                count = attempts - self.interrupted_retries.get(key, 0)
                if synology and count == 0:
                    count = attempts  # Same-tick restart honours a durable retry.
                if debian and reference is not None:
                    expected = reference.durable[len(durable)]['adapter_retries']
                    expected_counts = {(r[expected['columns'].index('source')],
                                        r[expected['columns'].index('resource')]):
                                       r[expected['columns'].index('attempts')] for r in expected['rows']}
                    # Same-tick resume can retain only the committed failure; require its exact uninterrupted count.
                    if count == 0:
                        count = attempts
                    assert count == expected_counts[key], 'retry count differs from uninterrupted run'
                assert count > 0, 'retry count must be positive'
                row[retries['columns'].index('attempts')] = count
                row[retries['columns'].index('next_attempt_at')] = tick
            # Only the complete unevaluated initialization shape is inert.
            crossings = dump['epss_crossings']
            crossings['rows'] = [row for row in crossings['rows']
                                 if tuple(row) not in self.inert_crossings]
            durable[len(durable)] = dump

    from tests.replay.harness import RecordingNotifier
    send = RecordingNotifier.send
    def record_send(notifier, notification):
        accepted = send(notifier, notification)
        if accepted and notification.watch_id:
            deliveries.append((notification.watch_id, notification.record_id,
                               tuple(notification.reasons), notification.body.get('episode', 1)))
        return accepted

    # A killed process does not execute Python cleanup handlers. In particular,
    # stage_members must not unlink an already durable stage while the injected
    # BaseException unwinds; resume needs precisely those committed bytes.
    unlink = Path.unlink
    def process_unlink(path, *args, **kwargs):
        if (debian or synology) and active and isinstance(sys.exc_info()[1], Crash):
            return None
        return unlink(path, *args, **kwargs)

    previous = h.register_backend(Backend)
    try:
        with patch.object(Path, 'unlink', process_unlink), patch.object(Store, 'transaction', boundary), patch.object(Store, 'queue', enqueue), \
                patch.object(AdapterStore, 'retry', record_retry), \
                patch.object(RecordingNotifier, 'send', record_send):
            result = h.run_scenario(name)
    except BaseException as error:
        if recognition_errors:
            if isinstance(error, Exception):
                raise AssertionError('\n'.join([*sorted(recognition_errors), str(error)])) from error
            diagnostic = AssertionError('\n'.join(sorted(recognition_errors)))
            diagnostic.__cause__ = error.__cause__ or error.__context__
            error.__cause__ = diagnostic
        raise
    finally:
        h.register_backend(previous)
    if recognition_errors:
        raise AssertionError('\n'.join(sorted(recognition_errors)))
    return CrashRun(result, durable, points, crashed, accounting, interrupted_accounting, deliveries, survived_stages, point_ticks)
