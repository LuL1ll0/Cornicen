"""Verify installed-version operator views, heartbeat privacy and feature-off parity.

Uses invented inventory and local temporary stores. Unittest exits 0 on
success or 1 on failure.
"""

import ast
from contextlib import closing, redirect_stderr, redirect_stdout
from datetime import UTC, datetime, timedelta
import io
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import Mock, patch

from cornicen import cli, scheduler, versionsfile
from cornicen.model import FetchStatus, IngestResult, Origin
from cornicen.store import Store
from tests.replay.harness import FakeClock, RecordingNotifier
from tests.test_effective_versions import CVE, pin, watch
from tools.capture_versions_parity import FIXTURES, dump_store, scenarios


NOW = datetime(2099, 1, 16, 3, 4, 6, tzinfo=UTC)
CONFIRMED = '2099-01-02T03:04:05+00:00'
FIELD = 'versions_unconfirmed'
LABEL = 'version unconfirmed:'


def installed(watch_id='examplepkg', version='93.4.2', confirmed=CONFIRMED):
    return (f'[[installed]]\nwatch="{watch_id}"\nversion="{version}"\n'
            f'confirmed={confirmed}\n')


class VersionsOperatorTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(dir='.')
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.config = self.root / 'config.toml'
        self.watch = self.root / 'watch.toml'
        self.overlay = self.root / 'versions.toml'
        self.db = self.root / 'state.db'
        self.clock = FakeClock(NOW)
        self.watch.write_text(watch('93.4.1'))
        self.overlay.write_text(installed())
        self.configure()

        clock = self.clock

        class FixedTime(datetime):
            @classmethod
            def now(cls, tz=None):
                return clock().astimezone(tz)

        self.enterContext(patch.dict(os.environ, {}, clear=True))
        self.enterContext(patch.object(cli, 'datetime', FixedTime))
        self.enterContext(patch.object(cli, '_notifier', return_value=RecordingNotifier(self.clock)))

    def configure(self, enabled=True):
        self.config.write_text(f'db_path="{self.db}"\nwatchlist_path="{self.watch}"\n'
                               + (f'versions_path="{self.overlay}"\n' if enabled else ''))

    def invoke(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(['--config', str(self.config), *args])
        return code, out.getvalue(), err.getvalue()

    def replace_watches(self, content):
        replacement = self.root / 'replacement.toml'
        replacement.write_text(content)
        replacement.replace(self.watch)

    def drop_cursors(self):
        store = Store(self.db)
        with closing(store.connection) as db:
            db.execute('DROP TABLE cursors')

    def create_store(self):
        store = Store(self.db)
        with closing(store.connection):
            store.migrate()

    def run_daemon(self, action):
        errors = []

        def run(instance):
            instance.clock = self.clock
            instance.monotonic = lambda: 0
            instance.gap_audit = None
            instance.engine.release_checker = None
            instance.sources = {key: Mock() for key in instance.intervals}
            for source in instance.sources.values():
                source.poll.return_value = []
            try:
                action(instance)
            except Exception as error:
                errors.append(error)
            return 0

        with patch.object(scheduler.Scheduler, 'run', run):
            code, out, err = self.invoke('run')
        if errors:
            raise errors[0]
        self.assertEqual(code, 0, (out, err))
        return out, err

    def tick(self, instance):
        lines = []
        instance.output = lines.append
        instance.tick()
        line, = lines
        return json.loads(line)

    def seed(self, instance):
        engine = instance.engine
        now = self.clock()
        engine.run_cycle([
            IngestResult('cvelist', FetchStatus.COMPLETE, Origin.SNAPSHOT, 'example-base', now),
            IngestResult('kev', FetchStatus.COMPLETE, Origin.CATALOG, 'example-base', now, kev={}),
            IngestResult('epss', FetchStatus.COMPLETE, Origin.SCORES, 'example-base', now,
                         epss={CVE: (.01, .1)}, epss_date=now.date())])
        affected = {'vendor': 'examplecorp', 'product': 'examplepkg', 'defaultStatus': 'unaffected',
                    'versions': [{'version': '93.4.2', 'status': 'affected'}]}
        record = {'cveMetadata': {'cveId': CVE, 'state': 'PUBLISHED'},
                  'containers': {'cna': {'affected': [affected]}}}
        engine.run_cycle([IngestResult('cvelist', FetchStatus.COMPLETE, Origin.DELTA,
                                       'example-next', now, (record,))])

    def test_unconfirmed_boundary(self):
        self.create_store()
        self.watch.write_text(watch(watch_id='examplez') + watch(watch_id='examplea')
                              + watch(watch_id='exampleedge'))
        self.overlay.write_text(installed('EXAMPLEZ') + installed('examplea')
                                + installed('exampleedge', confirmed='2099-01-02T03:04:06Z')
                                + installed('exampleunknown'))
        code, out, err = self.invoke('status', '--json')
        self.assertEqual((code, err), (0, ''))
        self.assertEqual(json.loads(out)[FIELD], [
            {'watch': 'examplea', 'confirmed': CONFIRMED},
            {'watch': 'examplez', 'confirmed': CONFIRMED},
        ])

    def test_label_is_passive(self):
        self.clock.now -= timedelta(seconds=1)
        self.watch.write_text(watch('93.4.1') + pin('93.4.2'))

        def exercise(instance):
            self.seed(instance)
            self.assertEqual(self.tick(instance)[FIELD], 0)
            before = dump_store(instance.engine.db)
            self.assertTrue(before['rows']['pairs'])
            self.assertTrue(before['rows']['outbox'])
            self.clock.now += timedelta(seconds=1)
            self.assertEqual(self.tick(instance)[FIELD], 1)
            self.assertEqual(dump_store(instance.engine.db), before)

        self.run_daemon(exercise)
        self.assertEqual(json.loads(self.invoke('status', '--json')[1])['accepted'][0]['state'], 'active')

    def test_status_and_heartbeat(self):
        self.watch.write_text(watch('93.4.1') + pin('93.4.2'))

        def exercise(instance):
            self.seed(instance)
            self.assertEqual(self.tick(instance)[FIELD], 1)
            # Operator views read the changed file, the running daemon does not.
            self.overlay.write_text(installed(version='93.4.3'))
            self.assertEqual(self.tick(instance)[FIELD], 1)
            self.assertEqual(instance.engine.watches[0].version, '93.4.2')

        self.run_daemon(exercise)
        with patch.object(versionsfile, 'read_versions', wraps=versionsfile.read_versions) as read:
            code, out, err = self.invoke('status')
            self.assertEqual((code, err), (0, ''))
            self.assertIn(f'{LABEL} examplepkg (since 2099-01-02)\n', out)
            read.assert_called_once_with(self.overlay)
        code, out, err = self.invoke('status', '--json')
        self.assertEqual((code, err), (0, ''))
        self.assertEqual(json.loads(out)[FIELD], [{'watch': 'examplepkg', 'confirmed': CONFIRMED}])
        self.assertEqual(json.loads(out)['accepted'][0]['state'], 'lapsed-version')
        code, out, err = self.invoke('report', '--format', 'jsonl')
        self.assertEqual((code, err), (0, ''))
        row, meta = map(json.loads, out.splitlines())
        self.assertEqual(row['accepted']['state'], 'lapsed-version')
        self.assertEqual(meta[FIELD], [{'watch': 'examplepkg', 'confirmed': CONFIRMED}])
        self.assertIn(f'{LABEL} examplepkg (since 2099-01-02)\n', self.invoke('report')[1])

        self.overlay.write_text('[exampleprivateinvalid')
        code, out, err = self.invoke('status', '--json')
        self.assertEqual((code, err), (0, ''))
        self.assertNotIn('accepted', json.loads(out))
        self.assertNotIn(FIELD, json.loads(out))
        self.assertIn('watch list unreadable', self.invoke('report', '--format', 'jsonl')[2])

        self.configure(enabled=False)
        self.assertNotIn(FIELD, self.invoke('status', '--json')[1])
        self.assertNotIn(FIELD, self.invoke('report', '--format', 'jsonl')[1])
        self.assertNotIn(LABEL, self.invoke('status')[1])

        def off(instance):
            self.assertNotIn(FIELD, self.tick(instance))

        self.run_daemon(off)

    def test_freshness_only_on_success(self):
        for database in ('absent', 'broken cursors'):
            if database == 'broken cursors':
                self.create_store()
                self.drop_cursors()
            for args in (('status',), ('status', '--json'), ('report', '--format', 'jsonl')):
                with self.subTest(database=database, args=args):
                    code, out, err = self.invoke(*args)
                    self.assertEqual(code, 1, (out, err))
                    self.assertNotIn(FIELD, out + err)
                    self.assertNotIn(LABEL, out + err)
                    self.assertNotIn(CONFIRMED, out + err)
                    self.assertNotIn('2099-01-02', out + err)

    def test_failed_json_status_uses_declared_accepts(self):
        self.watch.write_text(watch('93.4.2') + pin('93.4.2'))
        for database in ('absent', 'broken cursors'):
            if database == 'broken cursors':
                self.create_store()
                self.drop_cursors()
            with self.subTest(database=database):
                self.configure(enabled=False)
                declared = self.invoke('status', '--json')
                self.assertEqual(declared[0], 1)
                self.assertEqual(json.loads(declared[1])['accepted'][0]['state'], 'active')
                self.configure()
                self.overlay.write_text(installed(version='93.4.2'))
                self.assertEqual(self.invoke('status', '--json'), declared)
                self.overlay.write_text(installed(version='93.4.3'))
                self.assertEqual(self.invoke('status', '--json'), declared)

    def test_late_jsonl_report_failure_uses_declared_accepts(self):
        self.watch.write_text(watch('93.4.2') + pin('93.4.2'))

        def seed_and_break(instance):
            self.seed(instance)
            instance.engine.db.execute('DROP TABLE dead_letters')

        self.run_daemon(seed_and_break)
        args = ('report', '--format', 'jsonl')
        self.configure(enabled=False)
        declared = self.invoke(*args)
        self.assertEqual(declared[0], 1)
        row, failure = declared[1].splitlines()
        self.assertEqual(json.loads(row)['accepted']['state'], 'active')
        self.assertIn('dead_letters', failure)
        self.configure()
        self.assertEqual(self.invoke(*args), declared)
        self.overlay.write_text(installed(version='93.4.3'))
        self.assertEqual(self.invoke(*args), declared)

    def test_failed_cycle_redacts_declared_and_effective_versions(self):
        self.watch.write_text(watch('expired', scheme='opaque'))
        self.overlay.write_text(installed(version='validation'))

        def exercise(instance):
            db = instance.engine.db
            db.execute('DROP TABLE cursors')
            db.execute('CREATE VIEW cursors AS SELECT expired AS value')
            instance.output = print
            with self.assertRaisesRegex(sqlite3.OperationalError, 'no such column: expired') as caught:
                instance.tick()
            with patch.object(instance.engine, '_flush', side_effect=RuntimeError('expired validation')):
                instance._failed_cycle(caught.exception)

        self.configure(enabled=False)
        out, err = self.run_daemon(exercise)
        self.assertEqual(err, '')
        self.assertEqual(json.loads(out), {
            'time': NOW.isoformat(), 'component': 'engine', 'error': 'OperationalError',
            'message': 'no [redacted] column: [redacted]', 'health_error': 'RuntimeError',
            'health_message': '[redacted] validation',
        })
        self.db.unlink()
        self.configure()
        out, err = self.run_daemon(exercise)
        self.assertEqual(err, '')
        self.assertNotIn('expired', out)
        self.assertNotIn('validation', out)

    def test_report_text_format_is_checked_once(self):
        module = ast.parse(Path(cli.__file__).read_text())
        render = next(node for node in module.body
                      if isinstance(node, ast.FunctionDef) and node.name == 'report')
        self.assertEqual(sum(isinstance(node, ast.Constant) and node.value == 'text'
                             for node in ast.walk(render)), 1)

    def test_report_watch_filter_does_not_narrow_freshness(self):
        self.create_store()
        self.watch.write_text(watch() + watch(watch_id='exampleother'))
        self.overlay.write_text(installed() + installed('exampleother'))
        code, out, err = self.invoke('report', '--format', 'jsonl', '--watch', 'examplepkg')
        self.assertEqual((code, err), (0, ''))
        self.assertEqual([row['watch'] for row in json.loads(out)[FIELD]],
                         ['exampleother', 'examplepkg'])
        self.assertIn('Report freshness covers every matched watch, even with `--watch`. ',
                      ' '.join(Path('docs/cli.md').read_text().split()))

    def test_no_private_output(self):
        # The version markers are in the public vocabulary. They are safe only
        # when the redaction inventory includes both declared and effective watches.
        declared_id, overlay_id = 'exampleprivatewatch', 'ExamplePrivateWatch'
        declared_version, effective_version = 'expired', 'validation'
        private_name = 'example-private-inventory.toml'
        self.overlay = self.root / private_name
        self.configure()
        self.watch.write_text(watch(declared_version, scheme='opaque', watch_id=declared_id))
        self.overlay.write_text(installed(overlay_id, effective_version))
        markers = (declared_id, overlay_id, declared_version, effective_version, private_name,
                   CONFIRMED, '2099-01-02T03:04:05Z')

        def private(value):
            for marker in markers:
                self.assertNotIn(marker, value)

        def exercise(instance):
            def assess(name, store, now, config):
                if name == 'watchlist':
                    return 'healthy', f'{declared_id} {declared_version} {effective_version}'
                return original(name, store, now, config)

            original = scheduler.assess
            instance.output = print
            with patch.object(scheduler, 'assess', side_effect=assess):
                instance.tick()
            self.replace_watches(watch('93.4.1', watch_id=declared_id))
            instance.tick()
            health = instance.engine.db.execute(
                "SELECT detail FROM health WHERE source='watchlist'").fetchone()
            self.assertEqual(health[0], 'Watchlist reload rejected')
            private(health[0])

        out, err = self.run_daemon(exercise)
        first, second = out.splitlines()
        for raw in (first, second):
            beat = json.loads(raw)
            self.assertEqual(beat[FIELD], 1)
            private(beat['health_details']['watchlist'])
            private(raw)
        private(err)

        code, out, err = self.invoke('run')
        self.assertEqual(code, 1)
        self.assertIn('Invalid versions file entry 1', out)
        private(out + err)

        self.replace_watches(watch(declared_version, scheme='opaque', watch_id=declared_id))
        self.drop_cursors()
        code, out, err = self.invoke('status', '--json')
        self.assertEqual(code, 1)
        self.assertNotIn(FIELD, json.loads(out))
        private(out + err)

    def test_heartbeat_rebinds_unknown_watch(self):
        anchor = watch(watch_id='examplebase', selectors=('examplecorp:examplebase',))
        added = watch('93.4.1', watch_id='ExamplePkg')
        self.watch.write_text(anchor)
        counts = []

        def exercise(instance):
            self.seed(instance)
            self.overlay.unlink()
            for present in (False, True, False, True):
                self.replace_watches(anchor + (added if present else ''))
                counts.append(self.tick(instance).get(FIELD))
                watches = {item.id: item.version for item in instance.engine.watches}
                state = instance.engine.db.execute("SELECT state FROM pairs WHERE watch_id='ExamplePkg'").fetchone()
                if present:
                    self.assertEqual(watches['ExamplePkg'], '93.4.2')
                    self.assertEqual(state[0], 'affected')
                else:
                    self.assertNotIn('ExamplePkg', watches)
                    self.assertIsNone(state)

        with patch.object(versionsfile, 'read_versions', wraps=versionsfile.read_versions) as read:
            self.run_daemon(exercise)
            self.assertEqual(counts, [0, 1, 0, 1])
            read.assert_called_once_with(self.overlay)

    def test_feature_off_parity(self):
        expected = json.loads((FIXTURES / 'capture.json').read_text())
        actual = scenarios()
        self.assertEqual(expected['release']['version'], '0.12.0')
        version = actual['release']['version']
        expected['release']['version'] = version
        expected['release']['user_agent'] = expected['release']['user_agent'].replace(
            'Cornicen/0.12.0 ', f'Cornicen/{version} ', 1)
        self.assertEqual(actual.keys(), expected.keys())
        for name in expected:
            with self.subTest(scenario=name):
                self.assertEqual(actual[name], expected[name])
