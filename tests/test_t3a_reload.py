from dataclasses import replace
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from itertools import chain, repeat
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from cornicen import applicability
from cornicen.config import Config
from cornicen.engine import Engine
from cornicen.identity import AliasMap
from cornicen.model import FetchStatus, IngestResult, Notification, Origin
from cornicen.notify.file import FileNotifier
from cornicen.render import health_body, render
from cornicen.scheduler import Scheduler
from cornicen.store import Store, TransactionAborted
from cornicen.versionsfile import bind_versions, parse_versions
from cornicen.watchlist import load_document
from tests.replay.harness import FakeClock


CVE = 'CVE-2099-81990'
B = 'CVE-2099-81993'
WATCH = 'fictional-media'
WATCH_VERSION = '8.2.90'
REJECTED = 'Watchlist reload rejected'
RETRIES = 'Watchlist work still pending'
BOTH = 'Watchlist reload rejected and watchlist work still pending'
WATCH_TEXT = f'''[[watch]]
id = "fictional-media"
name = "Fictional Media"
match = ["invented-vendor:fictional-media"]
version = "{WATCH_VERSION}"
scheme = "semver"
'''


def example_record(version='8.2.91', status='affected'):
    return {'cveMetadata': {'cveId': CVE, 'state': 'PUBLISHED'},
            'containers': {'cna': {'affected': [
                {'vendor': 'invented-vendor', 'product': WATCH, 'defaultStatus': 'unaffected',
                 'versions': [{'version': version, 'status': status}]}]}}}


class ReloadTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory(dir='.')
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.good = self.root / 'good.toml'
        self.bad = self.root / 'bad.toml'
        self.edit = self.root / 'edit.toml'
        self.active = self.root / 'watch.toml'
        self.good.write_text(WATCH_TEXT)
        self.bad.write_text('[invented invalid')
        self.edit.write_text(WATCH_TEXT.replace('8.2.90', '8.2.91'))
        self.point(self.good)
        self.clock = FakeClock(datetime(2099, 1, 6, 7, tzinfo=timezone.utc))
        self.notifier = Mock()
        self.notifier.send.return_value = True
        self.store = Store(str(self.root / 'invented.sqlite'))
        self.addCleanup(self.store.connection.close)
        self.store.migrate()
        self.db = self.store.connection
        self.config = Config(str(self.root / 'invented.sqlite'), self.active, None, '', 'invented', None)
        self.engine = self.start_engine()
        self.store.set_meta('baseline_complete', '1')
        self.engine.run_cycle([
            IngestResult('cvelist', FetchStatus.COMPLETE, Origin.DELTA, None, self.clock(),
                         records=(example_record(),))])
        self.logs = []
        self.feeds = {name: Mock() for name in Scheduler.intervals}
        for feed in self.feeds.values():
            feed.poll.return_value = []
        self.scheduler = Scheduler(self.engine, self.feeds, self.clock, self.logs.append)

    def point(self, target):
        self.active.unlink(missing_ok=True)
        self.active.symlink_to(target.name)

    def start_engine(self):
        return Engine(self.store, load_document(self.active)[0], AliasMap(),
                      self.config, self.clock, self.notifier)

    def row(self, sql, params=()):
        return self.db.execute(sql, params).fetchone()

    def state(self, component='watchlist'):
        row = self.row('SELECT state FROM health WHERE source=?', (component,))
        return row[0] if row else 'unrecorded'

    def watch_notices(self):
        return [call.args[0] for call in self.notifier.send.call_args_list
                if call.args[0].record_id == 'watchlist']

    def retry(self):
        with self.store.transaction():
            self.engine._retry('watchlist', CVE, 'Invented rematch failure')

    def outstanding(self):
        return tuple(self.row("SELECT (SELECT count(*) FROM retry_queue WHERE source='watchlist'), "
                              "(SELECT count(*) FROM dead_letters WHERE source='watchlist')"))

    def rematch_fixture(self, failures):
        first, = self.engine.watches
        second = replace(first, id='second')
        self.engine.reload_watches((first, second))
        self.engine.run_cycle([IngestResult('epss', FetchStatus.COMPLETE, Origin.SCORES,
            None, self.clock(), epss={CVE: (.8, .99)}, epss_date=self.clock().date())])
        first = replace(first, version='8.2.91')
        resolve = applicability.resolve

        def fail_first(record, kev, watch, *args):
            if watch.id == first.id:
                raise sqlite3.OperationalError('invented busy watch')
            return resolve(record, kev, watch, *args)

        with patch.object(applicability, 'resolve', side_effect=fail_first):
            self.engine.reload_watches((first, second))
            for _ in range(failures - 1):
                self.engine.run_cycle([])
        return first, replace(second, version=first.version), fail_first

    def test_partial_edit_preserves_dead_letter_and_delivers_independently(self):
        first, second, fail_first = self.rematch_fixture(failures=5)
        self.assertEqual(self.outstanding(), (0, 1))
        before = self.row('SELECT next_attempt_at FROM dead_letters')[0]
        self.assertGreater(before, self.clock().isoformat())
        with patch.object(applicability, 'resolve', side_effect=fail_first):
            self.engine.reload_watches((first, second))
            row = self.row('SELECT next_attempt_at FROM dead_letters')
            self.assertIsNotNone(row, 'partial edit erased the dead letter')
            self.assertEqual(row[0], self.clock().isoformat())
            self.engine.run_cycle([])
        self.assertEqual(self.row('SELECT attempts FROM dead_letters')[0], 6)
        self.assertEqual(self.state(), 'unhealthy')
        self.assertEqual(self.rematch_alerts(), ['second'])
        self.assertEqual(self.row('SELECT state FROM pairs WHERE watch_id=?', (first.id,))[0],
                         'not_affected')
        self.engine.reload_watches((first, replace(second, name='Edited second watch')))
        self.engine.run_cycle([])
        self.engine.run_cycle([])
        self.assertEqual(self.outstanding(), (0, 0))
        self.assertEqual(self.state(), 'healthy')
        self.assertEqual(self.rematch_alerts(), ['second', first.id])

    def rematch_alerts(self):
        return [call.args[0].watch_id for call in self.notifier.send.call_args_list
                if call.args[0].record_id == CVE and call.args[0].reasons == ('new match',)]

    def test_partial_edit_preserves_retry_and_delivers_independently(self):
        first, second, fail_first = self.rematch_fixture(failures=2)
        self.assertEqual(self.outstanding(), (1, 0))
        pending = tuple(self.row('SELECT * FROM retry_queue'))
        with patch.object(applicability, 'resolve', side_effect=fail_first):
            self.engine.reload_watches((first, second))
            row = self.row('SELECT * FROM retry_queue')
            self.assertIsNotNone(row, 'partial edit erased the retry')
            self.assertEqual(tuple(row), pending)
            self.engine.run_cycle([])
        self.assertEqual(self.row('SELECT attempts FROM retry_queue')[0], 3)
        self.assertEqual(self.state(), 'unhealthy')
        self.assertEqual(self.rematch_alerts(), ['second'])
        self.engine.run_cycle([])
        self.assertEqual(self.outstanding(), (0, 0))
        self.assertEqual(self.rematch_alerts(), ['second', first.id])

    def test_aborted_partial_edit_leaves_queue_for_full_retry(self):
        first, second, _ = self.rematch_fixture(failures=2)
        pending = tuple(self.row('SELECT * FROM retry_queue'))
        rematch = self.engine._rematch_record

        def abort(*args, **kwargs):
            rematch(*args, **kwargs)
            self.assertIsNotNone(self.row("SELECT 1 FROM events WHERE watch_id='second'"))
            self.db.rollback()
            raise TransactionAborted('invented lost transaction')

        with patch.object(self.engine, '_rematch_record', side_effect=abort):
            with self.assertRaises(TransactionAborted):
                self.engine.reload_watches((first, second))
        self.assertEqual(tuple(self.row('SELECT * FROM retry_queue')), pending)
        self.assertNotEqual(self.engine.watches[1].version, second.version)
        self.assertIsNone(self.row("SELECT 1 FROM events WHERE watch_id='second'"))
        self.engine.run_cycle([])
        self.assertEqual(self.outstanding(), (0, 0))
        self.assertEqual(self.rematch_alerts(), [first.id])

    def failed_tick(self, message='Invented apply failure', *, observe=None):
        save = self.engine._save_watches

        def fail_last():
            save()
            if observe is not None:
                observe()
            raise ValueError(message)

        with patch.object(self.engine, '_save_watches', side_effect=fail_last):
            with self.assertRaisesRegex(ValueError, message) as caught:
                self.scheduler.tick()
        self.scheduler._failed_cycle(caught.exception)

    def test_T_A1a(self):
        self.notifier.send.reset_mock()
        self.point(self.bad)
        self.scheduler.tick()
        self.point(self.edit)
        match_sql = "SELECT count(*) FROM events WHERE record_id=? AND type='new match'"
        observer = Store(self.config.db_path, read_only=True)
        self.addCleanup(observer.connection.close)

        def inspect_apply():
            self.assertEqual(self.row(match_sql, (CVE,))[0], 1)
            self.assertEqual(self.state(), 'healthy')
            self.assertEqual(observer.connection.execute(match_sql, (CVE,)).fetchone()[0], 0)
            self.assertEqual(observer.connection.execute(
                "SELECT state FROM health WHERE source='watchlist'").fetchone()[0], 'unhealthy')

        self.failed_tick(observe=inspect_apply)
        self.assertEqual(self.row(match_sql, (CVE,))[0], 0)
        report = self.scheduler.tick()
        self.assertEqual(self.row(match_sql, (CVE,))[0], 1)
        self.assertEqual(
            (report.events.count(f'{WATCH}|{CVE}|new match|1'),
             report.health_changes.count(('watchlist', 'healthy'))), (1, 1))
        self.assertEqual(json.loads(self.logs[-1])['events'], len(set(report.events)))
        self.assertEqual(report.events, [f'{WATCH}|{CVE}|new match|1',
                                         '|watchlist|healthy|2', '|engine|healthy|2'])
        self.assertEqual(json.loads(self.logs[-1])['report']['open'], 1)

    def test_T_A1b(self):
        self.point(self.edit)
        observer = Store(self.config.db_path, read_only=True)
        self.addCleanup(observer.connection.close)
        reload_watches = Engine.reload_watches
        query = "SELECT count(*) FROM events WHERE type='new match'"
        self.db.execute('PRAGMA foreign_keys=ON')
        self.db.execute('CREATE TABLE invented_parent(id PRIMARY KEY)')
        self.db.execute('CREATE TABLE invented_child(id REFERENCES invented_parent '
                        'DEFERRABLE INITIALLY DEFERRED)')

        for deferred in (False, True):
            with self.subTest(deferred=deferred):
                candidate = Engine.__new__(Engine)

                def rollback_after_reload(engine, *args, **kwargs):
                    reload_watches(engine, *args, **kwargs)
                    self.assertEqual(self.row(query)[0], 1)
                    self.assertEqual(observer.connection.execute(query).fetchone()[0], 0)
                    if deferred:
                        self.db.execute('INSERT INTO invented_child VALUES (81990)')
                    else:
                        raise RuntimeError('Invented outer rollback')

                with patch.object(Engine, 'reload_watches', rollback_after_reload):
                    with self.assertRaises(sqlite3.IntegrityError if deferred else RuntimeError):
                        candidate.__init__(self.store, load_document(self.active)[0], AliasMap(),
                                           self.config, self.clock, self.notifier)
                self.assertEqual(self.row(query)[0], 0)
                self.assertEqual((candidate._pending_report.events, candidate._pending_report.health_changes),
                                 ([], []))
                self.assertEqual((candidate.report.events, candidate.report.health_changes), ([], []))

    def test_reload_reports_publish_only_at_owner_commit(self):
        self.test_T_A1b()
        self.test_T_A1a()

    def test_failed_reload_preserves_original_error_without_rebuilding_cache(self):
        old_watches = self.engine.watches
        old_cache = self.engine._watch_identities
        old_version = self.engine._identity_version
        build = self.engine._cache_watch_identities
        fault = ValueError('Invented late apply failure')

        def fail_rebuild():
            if cache.call_count > 1:
                raise RuntimeError('Invented rollback cache failure')
            build()

        with (patch.object(self.engine, '_cache_watch_identities', side_effect=fail_rebuild) as cache,
              patch.object(self.engine, '_save_watches', side_effect=fault)):
            with self.assertRaises(ValueError) as caught:
                self.engine.reload_watches(load_document(self.edit)[0])
        self.assertIs(caught.exception, fault)
        self.assertIs(self.engine.watches, old_watches)
        self.assertIs(self.engine._watch_identities, old_cache)
        self.assertIs(self.engine._identity_version, old_version)
        cache.assert_called_once_with()

    def test_failed_nested_startup_reload_restores_absent_cache(self):
        self.point(self.edit)
        candidate = Engine.__new__(Engine)
        reload_watches = Engine.reload_watches
        fault = ValueError('Invented nested apply failure')

        def observe_reload(engine, *args, **kwargs):
            old_watches.append(engine.watches)
            self.assertFalse(hasattr(engine, '_watch_identities'))
            self.assertIsNone(engine._identity_version)
            return reload_watches(engine, *args, **kwargs)

        old_watches = []
        with (patch.object(Engine, 'reload_watches', observe_reload),
              patch.object(Engine, '_save_watches', side_effect=fault)):
            with self.assertRaises(ValueError) as caught:
                candidate.__init__(self.store, load_document(self.active)[0], AliasMap(),
                                   self.config, self.clock, self.notifier)
        self.assertIs(caught.exception, fault)
        self.assertIs(candidate.watches, old_watches[0])
        self.assertFalse(hasattr(candidate, '_watch_identities'))
        self.assertIsNone(candidate._identity_version)

    def test_T_A2a(self):
        self.point(self.bad)
        self.scheduler.tick()
        self.assertEqual(self.state(), 'unhealthy')
        self.point(self.good)
        self.assertEqual(self.scheduler._stamp(), self.scheduler.watch_stamp)
        self.scheduler.tick()
        state = self.state()
        for _ in range(3):
            self.scheduler.tick()
        self.assertEqual((state, [n.reasons for n in self.watch_notices()]),
                         ('healthy', [('unhealthy',), ('healthy',)]))

    def watch_persistence(self):
        return [list(map(tuple, self.db.execute(query))) for query in (
            "SELECT * FROM health WHERE source='watchlist'",
            "SELECT * FROM meta WHERE k IN ('watchlist_rejected', 'health_episode:watchlist')",
            "SELECT * FROM events WHERE record_id='watchlist'",
            "SELECT * FROM outbox WHERE pair_key LIKE '|watchlist|health|%'",
        )]

    def test_T_A2b(self):
        from cornicen.health import assess

        self.point(self.edit)
        before = self.watch_persistence()
        self.assertEqual(before, [[], [], [], []])
        self.failed_tick()
        self.assertEqual(self.watch_persistence(), before)
        self.assertIsNone(self.store.get_meta('watchlist_rejected'))
        self.assertEqual(self.outstanding(), (0, 0))
        self.assertEqual(self.state('engine'), 'unhealthy')
        self.assertEqual(assess('watchlist', self.store, self.clock(), self.config)[0], 'healthy')

    def test_T_A2c(self):
        self.point(self.bad)
        self.scheduler.tick()
        self.retry()
        self.scheduler.tick()
        self.assert_status_detail(REJECTED + '; last error: Invented rematch failure')
        self.assertEqual(self.outstanding(), (0, 0))
        self.assertEqual((bool(self.store.get_meta('watchlist_rejected')), self.state(),
                          [n.reasons for n in self.watch_notices() if 'healthy' in n.reasons]),
                         (True, 'unhealthy', []))

    def assert_status_detail(self, expected):
        from contextlib import redirect_stdout
        from io import StringIO
        from cornicen import cli

        self.assertEqual(self.row("SELECT detail FROM health WHERE source='watchlist'")[0], expected)
        for json_status in (False, True):
            output = StringIO()
            with patch.object(cli, 'load_config', return_value=self.config), redirect_stdout(output):
                cli.main(['status', *(['--json'] if json_status else [])])
            if json_status:
                self.assertEqual(json.loads(output.getvalue())['sources']['watchlist']['detail'], expected)
            else:
                self.assertIn(f'watchlist: unhealthy; {expected}', output.getvalue())

    def test_T_A2d(self):
        self.point(self.edit)
        with patch.object(self.engine, '_rematch_record', side_effect=ValueError('Invented rematch failure')):
            self.scheduler.tick()
            pending = self.outstanding()
            for _ in range(4):
                self.scheduler.tick()
        dead_state, dead = self.state(), self.outstanding()
        self.assert_status_detail(f'Dead-letter records: {CVE}; failed after 5 attempts; '
                                  'last error: ValueError: Invented rematch failure')
        rendered = [render(n)[1] for n in self.watch_notices()]
        self.clock.now += timedelta(days=1, minutes=1)
        self.scheduler.tick()
        self.assertEqual((pending, dead, dead_state, self.outstanding(), self.state()),
                         ((1, 0), (0, 1), 'unhealthy', (0, 0), 'healthy'))
        self.assertEqual(len(rendered), 1)
        self.assertIn(RETRIES, rendered[0])
        self.assertNotIn('rejected', rendered[0])

    def test_T_A2e(self):
        self.legacy_startup('Invented legacy failure')

    def test_T_A2e_control(self):
        self.legacy_startup(REJECTED)

    def legacy_startup(self, detail):
        self.db.execute('INSERT OR REPLACE INTO health VALUES (?,?,?,?)',
                        ('watchlist', 'unhealthy', self.clock().isoformat(), detail))
        self.assertIsNone(self.store.get_meta('watchlist_rejected'))
        self.assertEqual(self.outstanding(), (0, 0))
        self.start_engine()
        self.assertEqual(self.state(), 'healthy')

    def test_T_A2f(self):
        self.notifier.send.return_value = False
        self.point(self.bad)
        self.scheduler.tick()
        query = "SELECT * FROM outbox WHERE pair_key LIKE '|watchlist|health|%'"
        before = self.row(query)
        self.assertGreater(before['attempts'], 0)
        self.retry()
        self.db.execute("UPDATE retry_queue SET next_attempt_at=? WHERE source='watchlist'",
                        ((self.clock() + timedelta(days=1)).isoformat(),))
        self.point(self.good)
        self.scheduler.tick()
        after = self.row(query)
        self.assertEqual(tuple(after[k] for k in ('id', 'attempts', 'next_attempt_at')),
                         tuple(before[k] for k in ('id', 'attempts', 'next_attempt_at')))
        self.assertEqual(self.row("SELECT count(*) FROM events WHERE record_id='watchlist'")[0], 1)
        body = json.loads(after['body_json'])
        self.assertEqual(body['reason'], 'retries')
        self.assertIn(RETRIES, render(Notification('', '', 'watchlist', ('unhealthy',),
                                                   'health', body))[1])

    def test_T_A2g(self):
        self.point(self.bad)
        self.scheduler.tick()
        before = self.watch_persistence()
        self.point(self.edit)
        self.failed_tick()
        self.assertEqual(self.outstanding(), (0, 0))
        self.assertEqual(self.engine.watches[0].version, '8.2.90')
        self.assertEqual(self.watch_persistence(), before)
        self.assertEqual(self.state('engine'), 'unhealthy')
        self.scheduler.tick()
        self.assertIsNone(self.store.get_meta('watchlist_rejected'))
        self.assertEqual(self.engine.watches[0].version, '8.2.91')
        self.assertEqual(self.state(), 'healthy')

    def fail_only_B(self):
        record = example_record()
        record['cveMetadata']['cveId'] = B
        self.store.put_record(B, record, self.clock().isoformat())
        rematch = self.engine._rematch_record

        def failing_b(record, record_id, **kwargs):
            if record_id == B:
                raise ValueError('Invented queued rematch')
            return rematch(record, record_id, **kwargs)

        return patch.object(self.engine, '_rematch_record', side_effect=failing_b)

    def test_valid_apply_failure_and_reason_change(self):
        self.point(self.bad)
        self.scheduler.tick()
        before = self.watch_persistence()
        self.point(self.edit)
        with self.fail_only_B():
            self.failed_tick(observe=lambda: self.assertEqual(self.outstanding(), (1, 0)))
            self.assertEqual(self.watch_persistence(), before)
            self.assertEqual(self.engine.watches[0].version, '8.2.90')
            self.assertEqual(self.outstanding(), (0, 0))
            self.assertEqual((self.state('engine'), self.state()), ('unhealthy', 'unhealthy'))
            failure = json.loads(self.logs[-1])
            self.assertEqual((failure['component'], failure['message']),
                             ('engine', 'watch list apply failed (ValueError)'))
            self.clock.now += timedelta(minutes=1)
            self.scheduler.tick()
        self.assertEqual(self.outstanding(), (1, 0))
        self.assertEqual(self.row('SELECT record_id FROM retry_queue')[0], B)
        self.assertIsNone(self.store.get_meta('watchlist_rejected'))
        self.assertEqual(self.watch_persistence()[0][0][2], before[0][0][2])
        self.assertEqual(self.watch_persistence()[3][0], before[3][0])
        self.assertEqual(tuple(self.row('SELECT id,attempts FROM outbox WHERE pair_key=?',
                                        (f'{WATCH}|{CVE}',))), (5, 0))
        notices = [call.args[0] for call in self.notifier.send.call_args_list
                   if call.args[0].record_id in ('watchlist', 'engine')]
        self.assertEqual([(n.key, n.record_id, n.reasons, n.body['reason']) for n in notices],
                         [('3', 'watchlist', ('unhealthy',), 'rejected'),
                          ('4', 'engine', ('unhealthy',), 'failed'),
                          ('6', 'watchlist', ('unhealthy',), 'retries'),
                          ('7', 'engine', ('healthy',), 'recovered')])

    def test_valid_apply_failure_and_reason_change_unsent(self):
        self.notifier.send.return_value = False
        self.point(self.bad)
        self.scheduler.tick()
        before = self.watch_persistence()
        self.point(self.edit)
        with self.fail_only_B():
            self.failed_tick(observe=lambda: self.assertEqual(self.outstanding(), (1, 0)))
            self.assertEqual(self.watch_persistence(), before)
            self.assertEqual(self.outstanding(), (0, 0))
            self.scheduler.tick()
        self.assertEqual(self.outstanding(), (1, 0))
        self.assertEqual(self.row('SELECT record_id FROM retry_queue')[0], B)
        after = self.watch_persistence()
        self.assertEqual(after[2], before[2])
        self.assertEqual(after[0][0][2], before[0][0][2])
        row = self.row("SELECT * FROM outbox WHERE pair_key='|watchlist|health|1'")
        self.assertEqual(json.loads(row['body_json'])['reason'], 'retries')
        columns = row.keys()
        self.assertEqual({k: row[k] for k in columns if k not in ('body_json', 'dirty')},
                         {k: before[3][0][i] for i, k in enumerate(columns)
                          if k not in ('body_json', 'dirty')})

    def test_T_A2h(self):
        path = self.root / 'notices.jsonl'
        notifier = FileNotifier(path)
        for reason, sentence in [('rejected', REJECTED), ('retries', RETRIES), ('rejected+retries', BOTH)]:
            with self.subTest(reason=reason):
                body = health_body('watchlist', 'unhealthy', reason=reason)
                notice = Notification('', '', 'watchlist', ('unhealthy',), 'health', body)
                self.assertTrue(notifier.send(notice))
                self.assertEqual(
                    (render(notice)[1], json.loads(path.read_text().splitlines()[-1])['body']['detail']),
                    (sentence, sentence))

    def test_T_A2i(self):
        self.point(self.bad)
        stored_at = self.clock.now.replace(second=59, microsecond=900_000)
        self.clock.now += timedelta(minutes=1)
        # The rejection stores health just before the minute rolls over.
        with patch.object(self.engine, '_now', side_effect=chain((stored_at,), repeat(self.clock.now))):
            self.scheduler.tick()
        self.assertEqual([n.reasons for n in self.watch_notices()], [('unhealthy',)])
        original_since = self.row("SELECT since FROM health WHERE source='watchlist'")[0]
        notice_since = self.watch_notices()[0].body['since']
        self.assertEqual(original_since, stored_at.isoformat())
        self.assertEqual(notice_since, '2099-01-06T07:01Z')
        self.clock.now += timedelta(minutes=1)
        self.notifier.send.reset_mock()
        self.point(self.edit)
        with patch.object(self.engine, '_rematch_record', side_effect=ValueError('Invented rematch failure')):
            self.scheduler.tick()
        self.assertEqual(self.engine.watches[0].version, '8.2.91')
        self.assertEqual(self.outstanding(), (1, 0))
        self.assertEqual([(n.reasons, n.body['reason']) for n in self.watch_notices()],
                         [(('unhealthy',), 'retries')])
        self.assertEqual(self.row("SELECT since FROM health WHERE source='watchlist'")[0], original_since)
        self.assertEqual(self.watch_notices()[0].body['since'],
                         datetime.fromisoformat(original_since).strftime('%Y-%m-%dT%H:%MZ'))

    def test_overlay_misfit_sets_rejection_and_good_load_clears_it(self):
        parsed = parse_versions(b'[[installed]]\nwatch="fictional-media"\n'
                                b'version="81990-example"\nconfirmed=2099-01-06T07:00:00Z\n')
        self.good.write_text(WATCH_TEXT.replace('semver', 'opaque'))
        self.edit.write_text(WATCH_TEXT)
        declared = load_document(self.good)[0]
        self.engine = Engine(self.store, bind_versions(parsed, declared).effective, AliasMap(),
                             self.config, self.clock, self.notifier)
        self.scheduler = Scheduler(self.engine, self.feeds, self.clock, self.logs.append, versions=parsed)
        self.scheduler.declared_watches = declared
        self.point(self.edit)
        self.scheduler.tick()
        self.assertTrue(self.store.get_meta('watchlist_rejected'))
        self.point(self.good)
        self.assert_same_stamp_fault()
        self.scheduler.tick()
        self.assertIsNone(self.store.get_meta('watchlist_rejected'))
        self.assertEqual(self.state(), 'healthy')

    def test_T_A4b(self):
        self.good.write_text(WATCH_TEXT.replace('8.2.90', '81990').replace('semver', 'opaque'))
        self.edit.write_text(self.good.read_text().replace('81990', '81991'))
        self.engine = self.start_engine()
        self.scheduler = Scheduler(self.engine, self.feeds, self.clock, self.logs.append)
        self.point(self.edit)
        self.failed_tick('81991')
        detail = self.row("SELECT detail FROM health WHERE source='engine' AND state='unhealthy'")
        failure = json.loads(self.logs[-1])
        self.scheduler.component = 'engine'
        self.scheduler._failed_cycle(ValueError('81990'))
        self.assertEqual((failure['message'], detail[0] if detail else None,
                          json.loads(self.logs[-1])['message'],
                          self.row("SELECT detail FROM health WHERE source='engine'")[0]),
                         ('watch list apply failed (ValueError)', 'watch list apply failed (ValueError)',
                          '[redacted]', 'ValueError: [redacted]'))

    def test_review2_retention_failure_does_not_undo_retry_delivery(self):
        self.db.execute('INSERT INTO kev VALUES (?,?)',
                        (CVE, json.dumps({'cveID': CVE, 'dateAdded': '2099-01-06'})))
        self.db.execute('INSERT INTO records VALUES (?,?,?)',
                        ('CVE-2097-81992', '{}', '2097-01-06T07:00:00+00:00'))
        self.db.execute("""CREATE TRIGGER invented_retention_failure BEFORE DELETE ON records
                        WHEN OLD.id='CVE-2097-81992'
                        BEGIN SELECT RAISE(ABORT, 'Invented retention failure'); END""")
        self.engine.watches = load_document(self.edit)[0]
        self.engine._cache_watch_identities()
        self.retry()
        with self.assertRaisesRegex(sqlite3.IntegrityError, 'Invented retention failure') as caught:
            self.scheduler.tick()
        self.scheduler._failed_cycle(caught.exception)
        ledger = self.row("SELECT count(*) FROM events WHERE record_id=? AND type='new match'", (CVE,))[0]
        delivered = [n.record_id for call in self.notifier.send.call_args_list
                     if 'new match' in (n := call.args[0]).reasons]
        self.assertEqual((self.outstanding(), ledger, delivered), ((0, 0), 1, [CVE]))

    def test_review3_reject_reload_in_unowned_transaction(self):
        self.point(self.bad)
        self.scheduler.tick()
        self.point(self.edit)
        before = (self.engine.watches, self.scheduler.watch_stamp, self.store.get_meta('watchlist_rejected'))
        for owner in ('scheduler', 'startup', 'direct'):
            with self.subTest(owner=owner):
                with self.store.transaction():
                    with self.assertRaisesRegex(RuntimeError, 'transaction'):
                        if owner == 'scheduler':
                            self.scheduler._reload()
                        elif owner == 'startup':
                            self.start_engine()
                        else:
                            self.engine.reload_watches(load_document(self.edit)[0])
                    self.assertEqual((self.engine.watches, self.scheduler.watch_stamp,
                                      self.store.get_meta('watchlist_rejected')), before)
                    self.assertEqual(self.state(), 'unhealthy')
                    self.assertEqual(self.row("SELECT count(*) FROM events WHERE type='new match'")[0], 0)
                    self.assertEqual((self.engine._pending_report.events,
                                      self.engine._pending_report.health_changes), ([], []))

    def assert_same_stamp_fault(self):
        self.assertEqual(self.scheduler._stamp(), self.scheduler.watch_stamp)
        before = self.watch_persistence()
        self.assertIsNotNone(self.store.get_meta('watchlist_rejected'))
        self.db.execute("""CREATE TRIGGER invented_verdict_failure BEFORE INSERT ON health
                        WHEN NEW.source='watchlist' AND NEW.state='healthy'
                        BEGIN SELECT RAISE(ABORT, 'Invented verdict failure'); END""")
        with self.assertRaisesRegex(sqlite3.IntegrityError, 'Invented verdict failure') as caught:
            self.scheduler.tick()
        self.scheduler._failed_cycle(caught.exception)
        self.assertEqual(self.watch_persistence(), before)
        self.assertEqual(self.state(), 'unhealthy')
        self.db.execute('DROP TRIGGER invented_verdict_failure')

    def test_review4_same_stamp_retries_failed_verdict_write(self):
        self.point(self.bad)
        self.scheduler.tick()
        self.point(self.good)
        self.assert_same_stamp_fault()
        self.scheduler.tick()
        self.assertIsNone(self.store.get_meta('watchlist_rejected'))
        with patch('cornicen.scheduler.load_document', wraps=load_document) as read:
            for _ in range(3):
                self.scheduler.tick()
            read.assert_not_called()
        self.assertEqual((self.state(), [n.reasons for n in self.watch_notices()]),
                         ('healthy', [('unhealthy',), ('healthy',)]))

    def test_same_stamp_clear_and_verdict_roll_back_together(self):
        self.test_review4_same_stamp_retries_failed_verdict_write()
        self.test_overlay_misfit_sets_rejection_and_good_load_clears_it()

    def test_r4_retry_health_retains_exception_suffix(self):
        error = ValueError('Invented /fictional/record/exception-sentinel 8.2.90')
        with patch.object(self.engine, '_apply_record', side_effect=error) as apply:
            self.engine.run_cycle([IngestResult('cvelist', FetchStatus.COMPLETE, Origin.DELTA, None,
                                                self.clock(), records=(example_record(),))])
        apply.assert_called_once()
        detail = self.row("SELECT detail FROM health WHERE source='cvelist'")[0]
        self.assertEqual(self.store.get_meta('last_error:cvelist'), f'ValueError: {error}')
        self.assertEqual(detail, f'Incomplete ingest; retry pending; last error: ValueError: {error}')


class RetryTransactionTests(unittest.TestCase):
    maxDiff = None

    def test_r4_legacy_retry_details_survive_health_write(self):
        now = datetime(2099, 1, 6, 7, tzinfo=timezone.utc)
        sentinel = 'ValueError: Invented /fictional/legacy/exception-sentinel 8.2.90'
        for source in ('cvelist', 'kev'):
            for table in ('retry_queue', 'dead_letters'):
                with self.subTest(source=source, table=table):
                    store = Store(':memory:')
                    self.addCleanup(store.connection.close)
                    store.migrate()
                    db = store.connection
                    with TemporaryDirectory(dir='.') as folder:
                        watch = Path(folder) / 'fictional-watch.toml'
                        watch.write_text(WATCH_TEXT)
                        config = Config(':memory:', watch, None, '', 'invented', None)
                        engine = Engine(store, load_document(watch)[0], AliasMap(), config, lambda: now, Mock())
                    # v0.14.0 duplicated the last local error into this meta key.
                    row = (source, CVE, 5 if table == 'dead_letters' else 1,
                           (now + timedelta(days=1)).isoformat(), sentinel)
                    if table == 'dead_letters':
                        db.execute('INSERT INTO dead_letters VALUES (?,?,?,?,?,?)', (*row, '0.14.0'))
                    else:
                        db.execute('INSERT INTO retry_queue VALUES (?,?,?,?,?)', row)
                    store.set_meta('last_error:' + source, sentinel)
                    ingests = ([IngestResult(source, FetchStatus.COMPLETE, Origin.DELTA,
                                             None, now, unchanged=True)] if table == 'retry_queue' else [])
                    with patch.object(engine, '_isolated', wraps=engine._isolated) as retry:
                        engine.run_cycle(ingests)
                    retry.assert_not_called()
                    self.assertEqual(db.execute(f'SELECT last_error FROM {table}').fetchone()[0], sentinel)
                    detail = db.execute('SELECT detail FROM health WHERE source=?', (source,)).fetchone()[0]
                    prefix = ('Incomplete ingest; retry pending' if table == 'retry_queue' else
                              f'Dead-letter records: {CVE}; failed after 5 attempts')
                    self.assertEqual(detail, prefix + '; last error: ' + sentinel)
