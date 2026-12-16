# script-purpose: Verify separate Debian watches, durable poll health and startup reload.
# script-class: harness
# script-trigger: unittest discovery and make gate.
# script-tests: tests/test_debian_start.py
"""Exercise an invented Debian feed and temporary daemon stores offline.

Unittest exits 0 on success or 1 on failure.
"""
from contextlib import contextmanager, redirect_stdout
from dataclasses import replace
from datetime import timedelta
import io
from pathlib import Path
from random import Random
import sqlite3
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from cornicen import advisory, advisory_verdict, cli, feedvalidate, osv
from cornicen.adapterfactories import production_factories
from cornicen.adapters import REGISTRY
from cornicen.adapterstore import AdapterStore, date_fields, instant, stamp
from cornicen.config import Config
from cornicen.engine import Engine
from cornicen.identity import AliasMap
from cornicen.model import FetchStatus, IngestResult, Notification, Origin
from cornicen.scheduler import Scheduler
from cornicen.sources.osv_debian import DebianState, RESOURCE
from cornicen.store import Store
from cornicen.watchlist import document_stamp, load_document_text
from tests.replay_v11.osv_backend import ScriptedOsv
from tests import test_effective_versions as startup


TICK = '2099-04-01T01:00:00Z'
CVE = 'CVE-2099-920001'
OTHER = 'CVE-2099-920002'
PRODUCT = 'reed-buzzer'
WATCH = f"""[[watch]]
id = "reed"
name = "Reed buzzer"
match = ["tin-meadow:{PRODUCT}"]
version = "7.3"
scheme = "dotted"
"""
DEBIAN = f"""[[watch]]
id = "reed-debian"
name = "Reed buzzer Debian package"
match = ["debian:{PRODUCT}"]
version = "7.3-1"
scheme = "debian"
osv = [{{ecosystem = "Debian:13", package = "{PRODUCT}"}}]
"""
MARKER = 'debian:unconfirmed'


def member(fixed=None, *, identity=None, cves=(CVE,), product=PRODUCT, withdrawn=False):
    events = [dict(introduced='0')]
    if fixed:
        events.append(dict(fixed=fixed))
    raw = dict(id=identity or 'DSA-920001-1', modified=TICK, upstream=list(cves),
               summary='Invented Debian notice',
               affected=[dict(package=dict(ecosystem='Debian:13', name=product),
                              ranges=[dict(type='ECOSYSTEM', events=events)])])
    if withdrawn:
        raw['withdrawn'] = TICK
    return raw


class Offline:
    def __init__(self, root, *, use_feed=True, watchlist=WATCH + DEBIAN):
        self.root = root
        self.config = Config(root / 'state.db', root / 'watch.toml', None,
                             'https://reed.invalid', 'reed', None)
        self.config.adapters['debian'] = use_feed
        self.registry = {'debian': replace(REGISTRY['debian'], gate='met', last_modified_validated=True)}
        self.watches = load_document_text(watchlist)[0]
        self.now = instant(TICK)
        self.sends = []
        self.server = ScriptedOsv(root)
        self.script_action = 0
        self.offset = timedelta()
        self.open()

    def open(self):
        self.store = Store(self.config.db_path)
        self.store.migrate()
        self.db = self.store.connection
        self.engine = Engine(self.store, self.watches, AliasMap(), self.config,
                             lambda: self.now + self.offset,
                             SimpleNamespace(send=self.send))
        self.engine._digest = lambda: self.now.isoformat()
        self.persistence = AdapterStore(self.store, self.root, rng=Random(23),
                                        on_record=self.engine.commit_advisory)
        self.state = DebianState(self.store)

    def send(self, notice):
        items = notice.body.get('items')
        if items is None:
            self.sends.append(notice)
        else:
            self.sends.extend(Notification(**item) for item in items)
        return True

    def reopen(self):
        self.db.close()
        self.store._finalizer.detach()
        self.open()

    def script(self, members=(), *, discovery='Debian\n', status=200):
        self.script_action += 1
        self.server.reset(self.script_action)
        self.server.add(self.script_action, 'discovery', body=discovery, status=status)
        if status == 200:
            for export in discovery.splitlines():
                self.server.add(self.script_action, 'archive:' + export, members=members, headers={
                    'last-modified': self.now.strftime('%a, %d %b %Y %H:%M:%S GMT')})

    def factories(self):
        return production_factories(self.engine, http_factory=self.server.http)

    def dispatch(self, *, factories=None):
        return self.persistence.dispatch(self.registry, self.config.adapters,
                                         self.factories() if factories is None else factories,
                                         stamp(self.now), on_health=self.engine._health)

    def startup(self):
        scheduler = Scheduler(self.engine, {}, clock=lambda: self.now, output=Mock())
        with patch('cornicen.adapters.REGISTRY', self.registry), patch.object(
                scheduler, 'tick', side_effect=scheduler.stop.set) as tick:
            scheduler.run()
        tick.assert_called_once()

    def rows(self, sql, *args):
        return [tuple(row) for row in self.db.execute(sql, args)]

    def health(self):
        return self.rows("SELECT state,detail FROM health WHERE source='debian'")

    def notices(self):
        return self.rows("SELECT type FROM events WHERE record_id='debian' ORDER BY episode")

    def flush(self):
        self.engine._flush()

    def pair(self, watch):
        return self.rows("SELECT state,notified FROM pairs WHERE watch_id=? AND record_id=?", watch, CVE)

    def upstream(self, status):
        affected = dict(vendor='tin-meadow', product=PRODUCT,
                        versions=[dict(version='7.3', status=status)])
        record = dict(cveMetadata=dict(cveId=CVE, state='PUBLISHED'),
                      containers=dict(cna=dict(affected=[affected], title='Invented upstream notice')))
        with self.store.transaction():
            self.store.put_record(CVE, record, stamp(self.now))
            self.engine._apply_record(record, False)

    def kev(self):
        entry = dict(cveID=CVE, vendorProject='tin-meadow', product=PRODUCT)
        with self.store.transaction():
            self.store.set_meta('baseline_complete', '1')
            self.store.set_meta('kev_initialized', '1')
            self.engine._health_verdicts = {}
            self.engine._ingest(IngestResult('kev', FetchStatus.COMPLETE, Origin.CATALOG,
                                             self.now.date().isoformat(), self.now, kev={CVE: entry}))

    def evidence(self, raw):
        data = feedvalidate.validate_advisory(osv.normalise(raw), source='debian', observed_at=TICK,
                                             input_path=RESOURCE, date_fields=date_fields('debian')).data
        self.engine.commit_advisory(data, baseline=True)

    def data(self):
        return {table: self.rows(f'SELECT * FROM {table} ORDER BY rowid')
                for table in ('pairs', 'advisory_evidence', 'adapter_state', 'adapter_retries')}


class SimulatedCrash(BaseException):
    pass


class DebianStartTests(unittest.TestCase):
    def rig(self, **options):
        with TemporaryDirectory(dir=Path.cwd()) as root:
            rig = Offline(Path(root), **options)
            try:
                yield rig
            finally:
                rig.store._finalizer()  # Closes the connection and leaves nothing to collect.

    rig = contextmanager(rig)

    def test_t1_upstream_pairs_events_and_alerts_are_independent(self):
        timelines = {}
        for mode in ('off', 'healthy', 'unhealthy'):
            with self.rig(use_feed=mode != 'off') as r:
                timeline = []
                for step, raw in enumerate((member(), member('7.3-1'), member(), member(withdrawn=True), member())):
                    r.now = instant(TICK) + timedelta(days=step)
                    if step in (0, 1, 2):
                        r.upstream('unaffected' if step == 1 else 'affected')
                    if step == 2:
                        r.kev()
                    if step == 4:
                        r.watches = load_document_text(WATCH.replace('7.3', '7.4') + DEBIAN)[0]
                        r.engine.reload_watches(r.watches)
                    failed = mode == 'unhealthy' and step > 0
                    r.script([raw], status=503 if failed else 200)
                    outcomes = r.dispatch()
                    self.assertEqual(outcomes, {} if mode == 'off' else {
                        'debian': 'FAILED' if failed else 'COMPLETE'})
                    r.flush()
                    timeline.append((
                        r.rows("SELECT * FROM pairs WHERE watch_id='reed' ORDER BY record_id"),
                        r.rows("SELECT * FROM events WHERE watch_id='reed' ORDER BY key"),
                        [(notice.reasons, notice.body) for notice in r.sends if notice.watch_id == 'reed']))
                timelines[mode] = timeline
                self.assertTrue(timeline[0][2])
                self.assertTrue(any('correction' in reasons for reasons, _ in timeline[1][2]))
                self.assertTrue(any('KEV added' in reasons for reasons, _ in timeline[2][2]))
                self.assertEqual(r.engine.route(CVE, r.engine.watches[0]), 'v1')
        self.assertEqual(timelines['healthy'], timelines['off'])
        self.assertEqual(timelines['unhealthy'], timelines['off'])

    def test_t2_debian_fix_and_withdrawal(self):
        for withdrawal in (False, True):
            with self.subTest(withdrawal=withdrawal), self.rig(watchlist=DEBIAN) as r:
                r.script()
                self.assertEqual(r.dispatch(), {'debian': 'COMPLETE'})
                r.now += timedelta(days=1)
                r.script([member()])
                r.dispatch()
                r.flush()
                self.assertEqual(r.pair('reed-debian'), [('affected', 1)])
                self.assertEqual(len([n for n in r.sends if n.watch_id == 'reed-debian']), 1)
                r.now += timedelta(days=1)
                r.script([member('7.3-1', withdrawn=withdrawal)])
                r.dispatch()
                r.flush()
                self.assertEqual(r.pair('reed-debian')[0][0], 'not_affected')
                self.assertEqual(len([n for n in r.sends if n.watch_id == 'reed-debian'
                                      and 'correction' in n.reasons]), 1)

    def test_t3_placeholder_votes_only_without_same_selector_answer(self):
        for fixed, expected in ((None, 'affected'), ('7.3-1', 'not_affected'), ('absent', 'unknown')):
            with self.subTest(fixed=fixed), self.rig(watchlist=DEBIAN) as r:
                raw = member(identity='DSA-920002-1', cves=(CVE, OTHER))
                raw['affected'] += member(product='brass-gong')['affected']
                r.evidence(raw)
                if fixed != 'absent':
                    r.evidence(member(fixed))
                other = load_document_text(DEBIAN.replace(PRODUCT, 'brass-gong'))[0][0]

                def verdict(identity, watch):
                    return r.engine.advisory_result(watch, identity)

                self.assertEqual(verdict(CVE, r.watches[0]).state.value, expected)
                if fixed is not None:
                    self.assertEqual(verdict(CVE, r.watches[0]).evidence, f'debian: {expected}')
                self.assertEqual(verdict(CVE, other).evidence, 'debian: unknown')
                self.assertEqual(verdict(OTHER, r.watches[0]).evidence, 'debian: unknown')
                self.assertEqual(verdict('advisory:debian:DSA-920002-1:main', r.watches[0]).state.value, 'affected')
                if fixed == '7.3-1':
                    both = replace(r.watches[0], osv=r.watches[0].osv + other.osv)
                    self.assertEqual(verdict(CVE, both).state.value, 'unknown')
                output = io.StringIO()
                with redirect_stdout(output):
                    self.assertEqual(cli.explain(r.store, r.watches, r.engine.aliases, CVE, 'reed-debian'), 0)
                self.assertIn(f'Current decision: applicability={expected}', output.getvalue())

    def test_indexed_lookup_equals_the_scan_and_reads_no_table_twice(self):
        random = Random(20991)
        with self.rig() as r:
            cves = [f'CVE-2099-{920100 + n}' for n in range(12)]
            for n in range(60):
                chosen = random.sample(cves, random.choice((1, 1, 2, 4)))
                product = random.choice((PRODUCT, PRODUCT, 'brass-gong'))
                r.evidence(member(random.choice((None, '7.2-1', '7.4-1')), cves=chosen, product=product,
                                  identity=f'DSA-{920100 + n}-1', withdrawn=random.random() < .1))
            for identity in cves[:4]:
                advisory.remember(r.db, identity, r.watches[0], [('debian', 'DSA-920100-1')])
            both = replace(r.watches[1], id='both', osv=r.watches[1].osv + (
                replace(r.watches[1].osv[0], package='brass-gong'),))
            # A source other than Debian, named by product.
            r.db.execute('''INSERT INTO advisory_evidence SELECT 'synology',source_id,facet,identity,release,
                'tin-meadow:reed-buzzer',platform,'dotted',NULL,'known_affected',fix,provenance
                FROM advisory_evidence WHERE rowid%7=0''')
            # The same prefix from another source is a vendor name, not a selector.
            r.db.execute('''INSERT INTO advisory_evidence SELECT 'cisco',source_id,facet,identity,release,
                'osv-selector:brass-gong',platform,'dotted',NULL,'known_affected',fix,provenance
                FROM advisory_evidence WHERE source='debian' AND rowid%5=0''')
            vendor = load_document_text(WATCH.replace('"reed"', '"vendor"').replace(
                f'tin-meadow:{PRODUCT}', 'osv-selector:brass-gong'))[0][0]
            self.assertTrue(any(advisory_verdict.matching_owners(r.db, identity, vendor, r.engine.aliases)
                                for identity in cves))
            # A sibling alone can match in another source's advisory.
            r.db.execute('''INSERT INTO advisory_evidence VALUES
                ('cisco','sa-tin','main','CVE-2099-929997',NULL,'tin-meadow:tin-drum',NULL,'dotted',NULL,'known_affected',NULL,'{}'),
                ('cisco','sa-tin','main','CVE-2099-929996',NULL,'osv-selector:brass-gong',NULL,'dotted',NULL,'known_affected',NULL,'{}')''')
            self.assertEqual(advisory_verdict.matching_owners(r.db, 'CVE-2099-929997', vendor, r.engine.aliases),
                             {('cisco', 'sa-tin'): False})
            # An identity whose own row cannot match, beside siblings that do.
            r.db.execute('''INSERT INTO advisory_evidence SELECT source,source_id,facet,'CVE-2099-929998',release,
                'osv-selector:Debian:13#tin-drum',platform,scheme,"range",status,fix,provenance
                FROM advisory_evidence WHERE source='debian' AND rowid%3=0''')
            routes, seen = set(), set()
            for identity in (*cves, 'CVE-2099-929999', 'CVE-2099-929998', 'advisory:debian:DSA-920100-1:main'):
                for watch in (*r.watches, both, vendor):
                    with self.subTest(identity=identity, watch=watch.id):
                        args = r.db, identity, watch, r.engine.aliases
                        owners = {}
                        for row in advisory.matching_rows(*args):
                            owner = row['source'], row['source_id']
                            owners[owner] = owners.get(owner, False) or row['identity'] == identity
                        self.assertEqual(advisory_verdict.matching_owners(*args), owners)
                        seen.update(owners.values())
                        expected = advisory.route(*args)
                        self.assertEqual(advisory_verdict.route(*args), expected)
                        self.assertEqual(advisory_verdict.metadata(*args), advisory.metadata(*args))
                        self.assertEqual(r.engine.route(identity, watch), expected)
                        routes.add(expected)
            self.assertEqual(routes, {'advisory', 'v1'})
            self.assertEqual(seen, {True, False})

    def test_a_notice_listing_many_cves_is_not_reread_for_other_packages(self):
        work = {}
        for size in (20, 80):
            with self.rig(watchlist=WATCH + DEBIAN) as r:
                cves = [f'CVE-2099-{920100 + n}' for n in range(size)]
                r.evidence(member(cves=cves, product='brass-gong', identity='DSA-920100-1'))
                steps = []
                r.db.set_progress_handler(lambda: steps.append(1) and 0, 10)
                for identity in cves:
                    for watch in r.watches:
                        self.assertEqual(r.engine.route(identity, watch), 'v1')
                r.db.set_progress_handler(None, 10)
                work[size] = len(steps) / size
        # Work per CVE stays level; rereading the notice would quadruple it.
        self.assertLess(work[80], work[20] * 1.5)

    def test_a_watched_notice_is_read_once_however_many_cves_it_lists(self):
        evaluated = {}
        for size in (20, 80):
            with self.rig() as r:
                cves = [f'CVE-2099-{920100 + n}' for n in range(size)]
                original, loads = advisory.evaluate_row, advisory_verdict.json.loads
                counts = dict(rows=0, notices=0)
                metadata, titles = advisory_verdict.metadata, []

                def evaluate(*args):
                    counts['rows'] += 1
                    return original(*args)

                def load(text, *args, **kwargs):
                    value = loads(text, *args, **kwargs)
                    counts['notices'] += isinstance(value, dict) and value.get('source_id') == 'DSA-920100-1'
                    return value

                def titled(*args, **kwargs):
                    with patch.object(advisory_verdict.json, 'loads', load):
                        value = metadata(*args, **kwargs)
                    titles.append(value['title'])
                    return value

                for fixed, title in ((None, 'First notice'), ('7.4-1', 'Revised notice')):
                    titles.clear()
                    counts['notices'] = 0
                    with patch.object(advisory, 'evaluate_row', evaluate), \
                            patch.object(advisory_verdict, 'metadata', titled):
                        r.evidence(dict(member(fixed, cves=cves, identity='DSA-920100-1'), summary=title))
                    self.assertEqual(set(titles), {title})
                    self.assertEqual(counts['notices'], 1)
                    self.assertEqual(len(r.rows("SELECT 1 FROM pairs WHERE watch_id='reed-debian'")), size + 1)
                evaluated[size] = counts['rows'] / size
        self.assertLess(evaluated[80], evaluated[20] * 1.2)

    def test_a_first_load_scans_no_growing_table_per_record(self):
        growing = ('advisories', 'advisory_evidence', 'sibling', 'member', 'identity_redirects',
                   'affected_latches', 'advisory_support', 'advisory_shells', 'meta')
        scans = {}
        for size in (8, 24):
            with self.rig() as r:
                r.script([member(None if n % 2 else '7.2-1', cves=(f'CVE-2099-{920100 + n}',),
                                 identity=f'DSA-{920100 + n}-1') for n in range(size)])
                statements = []
                r.db.set_trace_callback(statements.append)
                self.assertEqual(r.dispatch(), {'debian': 'COMPLETE'})
                r.db.set_trace_callback(None)
                self.assertEqual(len(r.rows("SELECT 1 FROM pairs WHERE watch_id='reed-debian'")), size)
                found = 0
                for statement in statements:
                    if not statement.lstrip().upper().startswith(('SELECT', 'UPDATE', 'DELETE')):
                        continue
                    try:
                        plan = [row[3] for row in r.db.execute('EXPLAIN QUERY PLAN ' + statement)]
                    except sqlite3.Error:
                        continue  # a scratch index that was attached only during the load
                    found += any(step.split()[:1] == ['SCAN'] and step.split()[1] in growing for step in plan)
                scans[size] = found
        # A fixed number per load is fine; one per record is what made it quadratic.
        self.assertEqual(scans[8], scans[24])

    def test_a_repository_entry_is_ignored_only_in_a_withdrawn_record(self):
        bounds = dict(type='GIT', repo='https://git.example.invalid/reed', events=[dict(introduced='0')])
        git = dict(ranges=[bounds], versions=['v7.3'])
        shapes = (git, dict(git, versions={}), dict(ranges=[dict(bounds, events=[])]),
                  dict(ranges=[dict(bounds, repo=' ')]), dict(ranges=[dict(type='GIT')]))
        active, gone = member('7.3-1'), member('7.3-1', withdrawn=True)
        for shape in shapes:
            with self.subTest(shape=shape):
                self.assertEqual(osv.normalise(dict(gone, affected=[shape] + gone['affected'])), osv.normalise(gone))
                self.assertEqual(osv.normalise(dict(active, affected=active['affected'] + [shape]))['mapping_error'],
                                 'invalid OSV package')
        # A withdrawal is still refused for anything that is not plainly a repository entry.
        for affected in ([git], [dict(git, package=None)] + gone['affected'],
                         [dict(git, package=dict(ecosystem='Debian:13'))] + gone['affected'],
                         [dict(git, ranges=[])] + gone['affected'], [dict(versions=['v7.3'])] + gone['affected'],
                         [dict(git, ranges=[bounds, dict(type='ECOSYSTEM', events=[dict(introduced='0')])])] + gone['affected']):
            with self.subTest(affected=affected):
                self.assertEqual(osv.normalise(dict(gone, affected=affected))['mapping_error'], 'invalid OSV package')

    def test_a_package_damaged_into_a_repository_entry_keeps_the_match(self):
        for withdrawn in (False, True):
            with self.subTest(withdrawn=withdrawn), self.rig(watchlist=DEBIAN) as r:
                raw = member()
                raw['affected'] += member(product='brass-gong')['affected']
                r.script([raw])
                self.assertEqual(r.dispatch(), {'debian': 'COMPLETE'})
                self.assertEqual(r.pair('reed-debian')[0][0], 'affected')
                damaged = member(withdrawn=withdrawn)
                damaged['modified'] = '2099-04-02T01:00:00Z'
                damaged['affected'] = [dict(ranges=[dict(type='GIT', events=[dict(introduced='0')])])] + raw['affected'][1:]
                r.now += timedelta(days=1)
                r.script([damaged])
                self.assertEqual(r.dispatch(), {'debian': 'COMPLETE' if withdrawn else 'PARTIAL'})
                self.assertEqual(r.health()[0][0], 'healthy' if withdrawn else 'unhealthy')
                self.assertEqual(r.rows('SELECT count(*) FROM quarantine'), [(0 if withdrawn else 1,)])
                self.assertEqual(r.pair('reed-debian')[0][0], 'not_affected' if withdrawn else 'affected')

    def test_t4_moving_poll_clock_and_23_hour_cadence(self):
        with self.rig() as r:
            r.offset = timedelta(seconds=1)
            for elapsed, count in ((0, 1), (1, 1), (60, 1), (1320, 1), (1380, 2),
                                   (1440, 2), (2700, 2), (2760, 3), (2820, 3),
                                   (4140, 4), (4320, 4)):
                with self.subTest(elapsed=elapsed):
                    r.now = instant(TICK) + timedelta(minutes=elapsed)
                    r.script([member()])
                    r.dispatch()
                    self.assertEqual(sum(q['operation'] == 'archive:Debian' for q in r.server.requests), count)
                    self.assertEqual(r.health()[0][0], 'healthy')
            self.assertEqual(r.notices(), [])

    def test_t8_production_export_limit_preserves_evidence_and_recovers(self):
        for discovery in ('Debian\nDebian:13\n', 'Debian:13\n', ''):
            with self.subTest(discovery=discovery), self.rig() as r:
                r.script([member()])
                self.assertEqual(r.dispatch(), {'debian': 'COMPLETE'})
                before = r.data()['advisory_evidence']
                r.now += timedelta(days=1)
                r.script(discovery=discovery)
                self.assertEqual(r.dispatch(), {'debian': 'FAILED'})
                self.assertEqual(r.server.counters, {'discovery': 1})
                self.assertEqual(r.health()[0][0], 'unhealthy')
                self.assertEqual(r.data()['advisory_evidence'], before)
                deadline, = r.rows("SELECT next_attempt_at FROM adapter_retries WHERE source='debian'")[0]
                r.now = instant(deadline)
                r.script([member()])
                self.assertEqual(r.dispatch(), {'debian': 'COMPLETE'})
                self.assertEqual(r.health()[0][0], 'healthy')

    def test_t8_production_factory_sets_limit(self):
        with self.rig() as r:
            self.assertEqual(getattr(r.factories()['debian'](), 'exports', None), ('Debian',))

    def test_t9_startup_save_and_explicit_missing_stamp(self):
        for versions in (False, True):
            for change in ('valid', 'invalid', 'missing first stamp', 'none'):
                with self.subTest(versions=versions, change=change):
                    setup = startup.EffectiveVersionsTests()
                    try:
                        setup.setUp()
                        setup.overlay.write_text(startup.installed('93.4.3'))
                        original = cli.Engine

                        def make_engine(*args, **kwargs):
                            engine = original(*args, **kwargs)
                            if change in ('valid', 'missing first stamp'):
                                setup.rewrite(startup.watch().replace('Example package', 'Invented replacement'))
                            elif change == 'invalid':
                                setup.rewrite('invalid document')
                            return engine

                        def run(scheduler):
                            with patch('cornicen.scheduler.load_document', wraps=cli.load_document) as load:
                                scheduler.tick()
                            watch = scheduler.engine.watches[0]
                            rejected = scheduler.engine.store.get_meta('watchlist_rejected')
                            health = scheduler.engine.db.execute(
                                "SELECT state FROM health WHERE source='watchlist'").fetchone()
                            return watch.name, watch.version, rejected, health, load.call_count

                        read_stamp = cli.document_stamp
                        first_missing = [True] if change == 'missing first stamp' else []

                        def startup_stamp(path):
                            return None if first_missing and first_missing.pop() else read_stamp(path)

                        with patch.object(cli, 'Engine', make_engine), patch.object(cli, 'document_stamp', startup_stamp):
                            name, version, rejected, health, calls = setup.start(run, enabled=versions)
                    finally:
                        setup.doCleanups()
                    valid = change in ('valid', 'missing first stamp')
                    self.assertEqual(name, 'Invented replacement' if valid else 'Example package')
                    self.assertEqual(version, '93.4.3' if versions else '93.4.2')
                    self.assertEqual(rejected is not None, change == 'invalid')
                    if change == 'invalid':
                        self.assertEqual(health[0], 'unhealthy')
                    self.assertEqual(calls, int(change != 'none'))

    def test_settlement_failure_neither_skips_the_first_cycle_nor_sends_first(self):
        with self.rig() as r:
            r.state.attempt(stamp(r.now))
            calls, output = [], Mock()
            scheduler = Scheduler(r.engine, {}, clock=lambda: r.now, output=output)

            def tick():
                calls.append('tick')
                scheduler.stop.set()

            def wait(_):
                calls.append('wait')
                scheduler.stop.set()

            with patch('cornicen.adapters.REGISTRY', r.registry), \
                    patch.object(r.engine, '_health', side_effect=RuntimeError('invented failure')), \
                    patch.object(r.engine, '_flush', side_effect=lambda *a, **k: calls.append('flush')), \
                    patch.object(scheduler.stop, 'wait', side_effect=wait), \
                    patch.object(scheduler, 'tick', side_effect=tick), \
                    self.assertLogs('cornicen.adapterstore', 'WARNING'):
                scheduler.run()
            self.assertEqual(calls, ['tick', 'wait'])
            output.assert_not_called()
            self.assertIsNotNone(r.store.get_meta(MARKER))

    def test_failure_before_the_attempt_survives_a_failed_health_commit(self):
        with self.rig() as r:
            r.script([member()])
            self.assertEqual(r.dispatch(), {'debian': 'COMPLETE'})
            self.assertEqual(r.health()[0][0], 'healthy')
            r.now += timedelta(days=1)
            r.script([member()])
            with patch.object(DebianState, 'attempt', side_effect=RuntimeError('invented failure')), \
                    patch.object(r.engine, '_health', side_effect=RuntimeError('invented failure')), \
                    self.assertLogs('cornicen.adapterstore', 'WARNING'):
                self.assertEqual(r.dispatch(), {'debian': 'FAILED'})
            self.assertIsNotNone(r.store.get_meta(MARKER))
            r.now += timedelta(minutes=2)
            r.script([member()])
            self.assertEqual(r.dispatch(), {'debian': 'COMPLETE'})
            self.assertEqual(r.notices(), [('unhealthy',), ('healthy',)])
            self.assertIsNone(r.store.get_meta(MARKER))

    def test_marker_read_failure_leaves_later_sources_their_turn(self):
        with self.rig() as r:
            r.registry['cisco'] = replace(REGISTRY['cisco'], gate='met')
            r.config.adapters['cisco'] = True
            later = Mock()
            later.required_resources.return_value = ()
            later.poll.return_value = []
            read = r.store.get_meta

            def broken(key):
                if key == MARKER:
                    raise RuntimeError('invented failure')
                return read(key)

            with patch.object(r.persistence.store, 'get_meta', side_effect=broken), \
                    self.assertLogs('cornicen.adapterstore', 'WARNING'):
                outcomes = r.dispatch(factories=dict(r.factories(), cisco=lambda: later))
            self.assertEqual(outcomes['debian'], 'FAILED')
            later.poll.assert_called_once()

    def test_t9_scheduler_without_a_stamp_reads_the_file(self):
        with self.rig() as r:
            r.config.watchlist_path.write_text(WATCH + DEBIAN)
            scheduler = Scheduler(r.engine, {}, clock=lambda: r.now)
            self.assertEqual(scheduler.watch_stamp, document_stamp(r.config.watchlist_path))
            with patch('cornicen.scheduler.load_document') as load:
                scheduler._reload()
            load.assert_not_called()

    def test_t5_crash_after_each_durable_poll_commit(self):
        for direction in ('failure', 'exception', 'recovery'):
            with self.rig() as control:
                boundaries = self._crash_poll(control, direction)
                expected, verdict, notices = control.data(), control.health(), control.notices()
            self.assertIn('attempt', boundaries)
            self.assertIn('finish_cycle', boundaries)
            if direction == 'exception':
                self.assertIn('retry', boundaries)
            if direction == 'recovery':
                self.assertIn('_pass', boundaries)
                self.assertIn('poll', boundaries)

            for cut in range(boundaries.index('attempt'), len(boundaries)):
                with self.subTest(direction=direction, cut=cut, commit=boundaries[cut]), self.rig() as r:
                    with self.assertRaises(SimulatedCrash):
                        self._crash_poll(r, direction, cut)
                    r.reopen()
                    count = len(r.server.requests)
                    r.startup()
                    if cut == len(boundaries) - 1:
                        self.assertIsNone(r.store.get_meta(MARKER))
                        self.assertEqual(r.health(), verdict)
                        r.dispatch()
                        self.assertEqual(len(r.server.requests), count)
                        self.assertEqual(r.data(), expected)
                        self.assertEqual(r.notices(), notices)
                        continue

                    self.assertIsNotNone(r.store.get_meta(MARKER))
                    self.assertEqual(r.health(), [('unhealthy', 'result not confirmed')])
                    self.assertIsNone(r.state.meta('last_attempt'))
                    retries = r.rows("SELECT next_attempt_at FROM adapter_retries WHERE source='debian'")
                    self.assertEqual(r.state.due(r.now), all(instant(row[0]) <= r.now for row in retries))
                    if not r.state.due(r.now):
                        r.dispatch()
                        self.assertEqual(len(r.server.requests), count)
                        self.assertEqual(r.health(), [('unhealthy', 'result not confirmed')])
                        r.now = max(instant(row[0]) for row in retries)
                    if direction != 'recovery':
                        r.now = instant(TICK) + timedelta(days=1, hours=1)
                    r.script([member('7.3-1')])
                    self.assertEqual(r.dispatch(), {'debian': 'COMPLETE'})
                    self.assertIsNone(r.store.get_meta(MARKER))
                    self.assertEqual(r.health()[0][0], 'healthy')
                    self.assertEqual(r.notices(), [('unhealthy',), ('healthy',)])
                    with self.rig() as uninterrupted:
                        self._crash_poll(uninterrupted, direction)
                        uninterrupted.now = r.now
                        uninterrupted.script([member('7.3-1')])
                        # Replay the same successful observation at the same clock.
                        # In the recovery control that observation already landed.
                        if direction != 'recovery' or r.now != instant(TICK) + timedelta(days=1):
                            uninterrupted.dispatch()
                        self.assertEqual(r.data(), uninterrupted.data())

    def _crash_poll(self, r, direction, cut=None):
        r.script([member()], status=503 if direction == 'recovery' else 200)
        r.dispatch()
        r.now += timedelta(days=1)
        r.script([member('7.3-1')], status=503 if direction == 'failure' else 200)
        transaction = Store.transaction
        boundaries = []

        @contextmanager
        def traced(store):
            site = sys._getframe(2).f_code.co_name
            outer = not store.connection.in_transaction
            with transaction(store) as db:
                yield db
            if outer:
                boundaries.append(site)
                if len(boundaries) - 1 == cut:
                    raise SimulatedCrash(site)

        get = r.server.open
        unlink = Path.unlink

        def fetch(request, timeout):
            if direction == 'exception':
                raise RuntimeError('Invented poll exception')
            return get(request, timeout)

        def process_unlink(path, *args, **kwargs):
            # The process would leave durable staging files behind.
            if not isinstance(sys.exc_info()[1], SimulatedCrash):
                unlink(path, *args, **kwargs)

        with (patch.object(r.server, 'open', fetch), patch.object(Store, 'transaction', traced),
              patch.object(Path, 'unlink', process_unlink)):
            r.dispatch()
        return boundaries

    def test_t6_pre_attempt_retry_settles_on_startup(self):
        with self.rig() as r:
            retry = r.persistence.retry

            def crash_after_retry(*args, **kwargs):
                retry(*args, **kwargs)
                raise SimulatedCrash

            with patch.object(r.persistence, 'retry', crash_after_retry):
                with self.assertRaises(SimulatedCrash):
                    r.dispatch(factories={'debian': Mock(side_effect=RuntimeError('Invented factory error'))})
            self.assertIsNone(r.state.meta('last_attempt'))
            self.assertIsNotNone(r.store.get_meta(MARKER))
            self.assertEqual(r.health(), [])
            r.reopen()
            r.startup()
            self.assertEqual([state for state, _ in r.health()], ['unhealthy'])
            self.assertEqual(r.notices(), [('unhealthy',)])

    def test_t6_settlement_rolls_back_with_its_health_write(self):
        with self.rig() as r:
            r.script([member()])
            r.dispatch()
            r.now += timedelta(days=1)
            tick = stamp(r.now)
            r.state.attempt(tick)
            before = list(r.db.iterdump())

            def fail(source, state, detail):
                r.engine._health(source, state, detail)
                raise RuntimeError('Invented settlement commit failure')

            with self.assertRaisesRegex(RuntimeError, 'Invented settlement commit failure'):
                r.persistence.settle_debian(tick, export=True, on_health=fail)
            self.assertEqual(list(r.db.iterdump()), before)
            r.reopen()
            r.startup()
            self.assertEqual(r.health(), [('unhealthy', 'result not confirmed')])
            self.assertEqual(r.notices(), [('unhealthy',)])

    def test_t6_clean_start_and_stop_write_nothing(self):
        for setup in ('never ran', 'setup only', 'clean stop', 'ineffective'):
            with self.subTest(setup=setup), self.rig(use_feed=setup != 'ineffective') as r:
                if setup == 'setup only':
                    r.persistence.ensure('debian', TICK)
                    r.persistence.reconcile_required('debian', (RESOURCE,), TICK)
                elif setup == 'clean stop':
                    r.script([member()])
                    r.dispatch()
                elif setup == 'ineffective':
                    r.state.attempt(TICK)
                r.reopen()
                before = list(r.db.iterdump())
                r.startup()
                self.assertEqual(list(r.db.iterdump()), before)
                self.assertEqual(r.notices(), [])

    def test_t7_skip_empty_resume_and_rebaseline_keep_marker(self):
        with self.rig() as r:
            r.script([member()])
            r.dispatch()
            r.now += timedelta(days=1)
            tick = stamp(r.now)
            r.state.attempt(tick)
            r.reopen()
            r.startup()
            self.assertEqual(r.health(), [('unhealthy', 'result not confirmed')])
            r.persistence.stage_members('debian', RESOURCE, [osv.normalise(member('7.3-1'))], tick,
                                        flags={})
            r.persistence.resume(tick, source='debian')
            self.assertEqual(r.rows("SELECT resource FROM staged_containers WHERE source='debian'"), [])
            self.assertIsNotNone(r.store.get_meta(MARKER))
            r.persistence.rebaseline('debian', tick)
            self.assertIsNotNone(r.store.get_meta(MARKER))
            empty = SimpleNamespace(required_resources=lambda: (RESOURCE,), poll=lambda **_: [],
                                    audit=lambda _: [], retry=lambda _: [], skipped=False)
            r.dispatch(factories={'debian': lambda: empty})
            self.assertIsNotNone(r.store.get_meta(MARKER))
            r.persistence.retry('debian', RESOURCE, tick, OSError('Invented offline error'))
            count = len(r.server.requests)
            r.dispatch()
            self.assertIsNotNone(r.store.get_meta(MARKER))
            self.assertEqual(r.health(), [('unhealthy', 'result not confirmed')])
            self.assertEqual(len(r.server.requests), count)

    def test_t7_in_progress_health_and_later_failure(self):
        with self.rig() as r:
            r.script([member()])
            r.dispatch()
            r.now += timedelta(days=1)
            r.script([member('7.3-1')])
            r.registry['cisco'] = replace(REGISTRY['cisco'], gate='met')
            r.config.adapters['cisco'] = True
            factories = r.factories()
            get = r.server.open
            observed = []

            def fetch(request, timeout):
                observed.append((r.health()[0][0], r.store.get_meta(MARKER)))
                return get(request, timeout)

            restore = r.persistence.restore_health

            def fail_later(source, tick):
                if source == 'cisco':
                    raise RuntimeError('Invented later failure')
                restore(source, tick)

            with patch.object(r.server, 'open', fetch), patch.object(r.persistence, 'restore_health', fail_later):
                with self.assertRaisesRegex(RuntimeError, 'Invented later failure'):
                    r.dispatch(factories=factories)
            self.assertEqual(len(observed), 2)
            for health, marker in observed:
                self.assertEqual(health, 'healthy')
                self.assertIsNotNone(marker)
            self.assertIsNone(r.store.get_meta(MARKER))
            self.assertEqual(r.health()[0][0], 'healthy')

    def test_t7_confirmation_without_external_health_writer(self):
        with self.rig() as r:
            for _ in range(2):
                r.script([member()])
                self.assertEqual(r.persistence.dispatch(r.registry, r.config.adapters, r.factories(), stamp(r.now)),
                                 {'debian': 'COMPLETE'})
                self.assertIsNone(r.store.get_meta(MARKER))
                self.assertEqual(r.health()[0][0], 'healthy')
                r.now += timedelta(days=1)
            self.assertEqual(r.notices(), [])

    def test_t7_failed_health_commit_settles_next_turn_and_runs_later_source(self):
        with self.rig() as r:
            r.script([member()])
            r.dispatch()
            r.now += timedelta(days=1)
            r.script([member('7.3-1')])
            r.registry['cisco'] = replace(REGISTRY['cisco'], gate='met')
            r.config.adapters['cisco'] = True
            later = Mock()
            later.required_resources.return_value = ()
            later.poll.return_value = []
            factories = dict(r.factories(), cisco=lambda: later)
            callback = r.engine._health

            def fail(source, state, detail):
                callback(source, state, detail)
                if source == 'debian':
                    raise RuntimeError('Invented health commit failure')

            with patch.object(r.engine, '_health', fail), self.assertLogs('cornicen.adapterstore', 'WARNING'):
                result = r.dispatch(factories=factories)
            self.assertEqual(result['debian'], 'FAILED')
            self.assertIsNotNone(r.store.get_meta(MARKER))
            later.poll.assert_called_once()
            r.now += timedelta(minutes=5)
            r.script([member('7.3-1')])
            observed = []
            get = r.server.open

            def fetch(request, timeout):
                observed.append(r.health())
                return get(request, timeout)

            with patch.object(r.server, 'open', fetch):
                self.assertEqual(r.dispatch(factories=factories)['debian'], 'COMPLETE')
            self.assertEqual(observed, [[('unhealthy', 'result not confirmed')]] * 2)
            self.assertEqual(r.notices(), [('unhealthy',), ('healthy',)])
            self.assertIsNone(r.store.get_meta(MARKER))
            self.assertEqual(later.poll.call_count, 2)
