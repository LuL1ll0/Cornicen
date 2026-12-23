from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from cornicen.config import Config, SecretToken
from cornicen.engine import Engine
from cornicen.identity import AliasMap
from cornicen.model import FetchStatus, IngestResult, Origin
from cornicen.scheduler import Scheduler
from cornicen.sources.cvelist_gap import GapAudit, SOURCE as GAP_SOURCE
from cornicen.store import Store
from cornicen.watchlist import load_document, load_document_text
from tests.replay.harness import FakeClock
from tests.test_unknown_digest import WATCH_TEXT as WATCH


CVE = 'CVE-2099-8090'
RECORD = {
    'cveMetadata': {'cveId': CVE, 'state': 'PUBLISHED'},
    'containers': {'cna': {'affected': [{
        'vendor': 'fictional', 'product': 'fictional player', 'defaultStatus': 'unaffected',
        'versions': [{'version': '8.0.0', 'lessThan': '8.2.99',
                      'versionType': 'semver', 'status': 'affected'}],
    }]}},
}


class TickFixture(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.path = self.root / 'watch.toml'
        self.path.write_text(WATCH)
        self.start = datetime(2099, 5, 1, tzinfo=timezone.utc)
        self.clock = FakeClock(self.start)
        self.store = Store(':memory:')
        self.store.migrate()
        self.db = self.store.connection
        self.addCleanup(self.db.close)
        self.store.set_meta('baseline_complete', '1')
        config = Config(':memory:', self.path, None, 'https://notify.invalid', 'fictional', None)
        self.notifier = Mock()
        self.notifier.send.return_value = True
        watches, accepts = load_document(self.path)
        self.engine = Engine(self.store, watches, AliasMap.load(False), config,
                             self.clock, self.notifier, accepts=accepts)
        self.sources = {name: Mock() for name in Scheduler.intervals}
        self.sources['cvelist'].poll.return_value = [IngestResult(
            'cvelist', FetchStatus.COMPLETE, Origin.DELTA, 'fictional-cursor', self.start)]
        self.sources['kev'].poll.return_value = [IngestResult(
            'kev', FetchStatus.COMPLETE, Origin.CATALOG, 'fictional-kev', self.start)]
        self.sources['epss'].poll.return_value = [IngestResult(
            'epss', FetchStatus.COMPLETE, Origin.SCORES, self.start.date().isoformat(),
            self.start, epss_date=self.start.date())]
        self.lines = []
        self.scheduler = self.new_scheduler()

    def new_scheduler(self, **options):
        return Scheduler(self.engine, self.sources, self.clock,
                         lambda line: self.lines.append(json.loads(line)),
                         monotonic=lambda: (self.clock() - self.start).total_seconds(),
                         **options)

    def run_minutes(self, count=1):
        elapsed = []

        def wait(seconds):
            elapsed.append(seconds)
            if len(elapsed) == count:
                self.scheduler.stop.set()
            else:
                self.clock.now += timedelta(seconds=seconds)

        with patch.object(self.scheduler.stop, 'wait', side_effect=wait), \
                patch('cornicen.scheduler.signal.signal'):
            self.assertEqual(self.scheduler.run(), 0)
        return elapsed

    def enable_deadman(self):
        self.engine.config = replace(
            self.engine.config, deadman_url=SecretToken('https://monitor.invalid/fictional'))

    def health(self, source):
        row = self.db.execute('SELECT state FROM health WHERE source=?', (source,)).fetchone()
        return row[0] if row else None

    def notices(self, source=None):
        return [(n.record_id, n.reasons) for (n,), _ in self.notifier.send.call_args_list
                if n.urgency == 'health' and (source is None or n.record_id == source)]

    def errors(self):
        return [line for line in self.lines if 'error' in line]

    def statuses(self):
        return [line for line in self.lines if 'sources' in line]

    def reject_poll_ack(self):
        self.db.execute("""CREATE TRIGGER fictional_ack BEFORE UPDATE OF sent_at ON outbox
            WHEN json_extract(NEW.body_json, '$.record_id') = 'cvelist'
            BEGIN SELECT RAISE(ABORT, 'fictional acknowledgment failure'); END""")


class PollTickTests(TickFixture):
    def test_first_poll_rolls_back_logs_and_delivers_before_slow_peer(self):
        start = self.clock()
        observed = []

        def raise_poll(now):
            self.db.execute('BEGIN')
            self.store.set_meta('fictional_open_write', '1')
            raise TimeoutError('first')

        def slow_peer(now):
            observed.append((now, self.db.in_transaction,
                             self.store.get_meta('fictional_open_write'),
                             list(self.errors()), self.notices()))
            self.clock.now += timedelta(seconds=70)
            return [replace(self.sources['kev'].poll.return_value[0], status=FetchStatus.FAILED)]

        self.sources['cvelist'].poll.side_effect = raise_poll
        self.sources['kev'].poll.side_effect = slow_peer

        def send(notice):
            if notice.record_id == 'cvelist':
                self.clock.now += timedelta(seconds=20)
            return True

        self.notifier.send.side_effect = send
        self.assertEqual(self.run_minutes(), [0])
        self.assertEqual(observed, [(start, False, None, [{
            'time': start.isoformat(), 'component': 'cvelist',
            'error': 'TimeoutError', 'message': 'first',
        }], [('cvelist', ('unhealthy',))])])
        self.assertEqual(self.scheduler.next_poll['kev'], 20 + 70 + 120)
        self.assertEqual(self.health('kev'), 'unhealthy')
        self.assertEqual(self.health('epss'), 'healthy')
        self.assertNotIn('cvelist', self.scheduler.next_poll)
        self.assertEqual(len(self.statuses()), 1)

    def test_two_raisers_retry_next_minute_and_only_first_has_poll_notice(self):
        self.db.execute('INSERT INTO cursors VALUES (?,?,?)',
                        ('kev', 'fictional-previous', self.start.isoformat()))

        def second(now):
            self.store.set_meta('fictional_committed', '1')
            self.db.execute('BEGIN')
            self.store.set_meta('fictional_uncommitted', '1')
            raise ValueError('second')

        cvelist, kev = (self.sources[name].poll for name in ('cvelist', 'kev'))
        cvelist.side_effect = [TimeoutError('first'), cvelist.return_value]

        def poll_kev(now):
            if now == self.start:
                return second(now)
            return kev.return_value

        kev.side_effect = poll_kev
        self.assertEqual(self.run_minutes(2), [60, 60])
        next_minute = self.start + timedelta(minutes=1)
        self.assertEqual([args[0] for args, _ in cvelist.call_args_list], [self.start, next_minute])
        self.assertEqual([args[0] for args, _ in kev.call_args_list], [self.start, next_minute])
        self.sources['epss'].poll.assert_called_once_with(self.start)
        self.assertEqual(self.store.get_meta('fictional_committed'), '1')
        self.assertIsNone(self.store.get_meta('fictional_uncommitted'))
        self.assertEqual(self.health('kev'), 'healthy')
        self.assertEqual([(e['component'], e['error']) for e in self.errors()],
                         [('cvelist', 'TimeoutError')])
        self.assertEqual(self.notices(), [('cvelist', ('unhealthy',)), ('cvelist', ('healthy',))])

    def test_repeated_raises_log_each_minute_and_notify_once(self):
        self.sources['cvelist'].poll.side_effect = TimeoutError('first')
        self.assertEqual(self.run_minutes(3), [60, 60, 60])
        self.assertEqual([e['time'] for e in self.errors()],
                         [(self.start + timedelta(minutes=i)).isoformat() for i in range(3)])
        self.assertEqual(self.notices('cvelist'), [('cvelist', ('unhealthy',))])
        self.assertEqual(self.store.get_meta('health_episode:cvelist'), '1')

    def test_no_recovery_or_ping_until_tick_without_raises(self):
        self.enable_deadman()
        for component in ('engine', 'scheduler'):
            self.engine._health(component, 'unhealthy', 'first')
        self.engine._flush()
        self.notifier.send.reset_mock()
        cvelist = self.sources['cvelist'].poll
        cvelist.side_effect = TimeoutError('first')
        with patch('cornicen.scheduler.ping') as ping:
            self.run_minutes()
            self.assertEqual([self.health(name) for name in ('engine', 'scheduler')],
                             ['unhealthy', 'unhealthy'])
            ping.assert_not_called()
            self.clock.now += timedelta(minutes=1)
            cvelist.side_effect = None
            self.scheduler.tick()
            self.scheduler.deadman_worker.join()
        ping.assert_called_once_with('https://monitor.invalid/fictional')
        self.assertEqual([self.health(name) for name in ('engine', 'scheduler')],
                         ['healthy', 'healthy'])

    def test_nonraising_fetch_failure_still_runs_recovery_and_pings(self):
        self.enable_deadman()
        self.engine._health('engine', 'unhealthy', 'first')
        self.engine._flush()
        poll = self.sources['kev'].poll
        poll.return_value = [replace(poll.return_value[0], status=FetchStatus.FAILED)]
        with patch('cornicen.scheduler.ping') as ping:
            self.run_minutes()
            self.scheduler.deadman_worker.join()
        ping.assert_called_once_with('https://monitor.invalid/fictional')
        self.assertEqual(self.health('kev'), 'unhealthy')
        self.assertEqual(self.health('engine'), 'healthy')
        self.assertEqual(self.scheduler.next_poll['kev'], 120)
        self.assertEqual(self.errors(), [])
        self.assertEqual([(s['events'], s['sent'], s['pending']) for s in self.statuses()],
                         [(2, 2, 0)])

    def test_health_commit_error_ends_tick_and_stays_on_poll_log(self):
        self.sources['cvelist'].poll.side_effect = TimeoutError('first')
        self.db.execute("""CREATE TRIGGER fictional_health BEFORE INSERT ON health
            WHEN NEW.source='cvelist'
            BEGIN SELECT RAISE(ABORT, 'fictional health write failure'); END""")
        self.run_minutes()
        self.assertEqual([(e['component'], e['error'], e['health_error']) for e in self.errors()],
                         [('cvelist', 'TimeoutError', 'IntegrityError')])
        self.assertEqual(self.statuses(), [])
        self.assertIsNone(self.health('cvelist'))
        self.assertEqual(self.notices(), [])
        self.sources['kev'].poll.assert_not_called()
        self.sources['epss'].poll.assert_not_called()

    def test_poll_notice_ack_error_keeps_peers_running(self):
        self.sources['cvelist'].poll.side_effect = TimeoutError('first')
        self.reject_poll_ack()
        self.run_minutes()
        self.assertEqual([(e['component'], e['health_error']) for e in self.errors()],
                         [('cvelist', 'IntegrityError')])
        self.assertEqual(self.health('cvelist'), 'unhealthy')
        self.assertEqual(self.notices('cvelist'), [('cvelist', ('unhealthy',))])
        self.assertEqual(self.health('kev'), 'healthy')
        self.assertEqual(self.health('epss'), 'healthy')
        self.assertEqual(len(self.statuses()), 1)

    def test_notice_delivery_backoff_does_not_stop_peers(self):
        self.sources['cvelist'].poll.side_effect = TimeoutError('first')
        self.notifier.send.side_effect = OSError('fictional notifier failure')
        self.run_minutes()
        retry = self.db.execute("SELECT attempts,next_attempt_at FROM outbox").fetchone()
        self.assertEqual(tuple(retry), (1, (self.start + timedelta(minutes=1)).isoformat()))
        self.assertEqual(self.health('kev'), 'healthy')
        self.assertEqual(self.health('epss'), 'healthy')
        self.assertEqual(self.notices('cvelist'), [('cvelist', ('unhealthy',))])
        self.assertEqual(len(self.errors()), 1)

    def test_existing_poll_notice_retries_before_a_slow_peer(self):
        poll = self.sources['cvelist'].poll
        poll.side_effect = TimeoutError('first')
        self.scheduler.intervals = dict(self.scheduler.intervals, kev=timedelta(minutes=1))
        kev = self.sources['kev'].poll

        def slow_peer(now):
            if now > self.start:
                self.clock.now += timedelta(seconds=50)
            return kev.return_value

        kev.side_effect = slow_peer
        attempt_times = []

        def send(_):
            attempt_times.append(self.clock())
            return len(attempt_times) > 1

        self.notifier.send.side_effect = send
        self.run_minutes(2)
        self.assertEqual(attempt_times, [self.start, self.start + timedelta(minutes=1)])

    def test_later_engine_failure_does_not_resend_unacknowledged_poll_notice(self):
        self.sources['cvelist'].poll.side_effect = TimeoutError('first')
        self.reject_poll_ack()
        with patch.object(self.engine, '_acceptance_lapses', side_effect=ValueError('second')):
            self.run_minutes()
        self.assertEqual((self.notices(), [(e['component'], e['error']) for e in self.errors()]),
                         ([('cvelist', ('unhealthy',)), ('engine', ('unhealthy',))],
                          [('cvelist', 'TimeoutError'), ('engine', 'ValueError')]))

    def test_inline_notice_is_not_counted_in_minute_status(self):
        self.sources['cvelist'].poll.side_effect = TimeoutError('first')
        self.run_minutes()
        self.assertEqual(self.notices(), [('cvelist', ('unhealthy',))])
        self.assertEqual([(s['events'], s['sent'], s['pending']) for s in self.statuses()],
                         [(0, 0, 0)])

    def test_lazy_record_iteration_is_an_engine_failure(self):
        self.enable_deadman()

        class LazyRecords(list):
            def __iter__(self):
                raise ValueError('second')

        poll = self.sources['cvelist'].poll
        poll.return_value = [replace(poll.return_value[0], records=LazyRecords())]
        with patch('cornicen.scheduler.ping') as ping:
            self.run_minutes()
        ping.assert_not_called()
        self.assertEqual([(e['component'], e['error']) for e in self.errors()],
                         [('engine', 'ValueError')])
        self.assertEqual(self.health('engine'), 'unhealthy')
        self.assertIsNone(self.health('cvelist'))
        self.assertEqual(self.scheduler.next_poll, {})

    def test_peer_cleanup_failure_is_not_reported_after_poll_failure(self):
        class Spool(list):
            def close(self):
                raise OSError('second')

        self.sources['kev'].poll.return_value = [replace(
            self.sources['kev'].poll.return_value[0], records=Spool())]
        self.scheduler.intervals = {name: self.scheduler.intervals[name]
                                    for name in ('kev', 'cvelist', 'epss')}
        self.sources['cvelist'].poll.side_effect = TimeoutError('first')
        self.run_minutes()
        self.assertEqual([(e['component'], e['error']) for e in self.errors()],
                         [('cvelist', 'TimeoutError')])

    def test_cleanup_failure_without_poll_raise_still_reports_scheduler_failure(self):
        class Spool(list):
            def close(self):
                raise OSError('second')

        self.sources['kev'].poll.return_value = [replace(
            self.sources['kev'].poll.return_value[0], records=Spool())]
        self.enable_deadman()
        with patch('cornicen.scheduler.ping') as ping:
            self.run_minutes()
        ping.assert_not_called()
        self.assertEqual([(e['component'], e['error']) for e in self.errors()],
                         [('scheduler', 'OSError')])

    def test_full_cycle_runs_retries_lapses_releases_and_gap_audit(self):
        self.sources['cvelist'].poll.side_effect = TimeoutError('first')
        self.store.put_record(CVE, RECORD, self.start.isoformat())
        self.engine._retry('cvelist', CVE, 'fictional record retry')
        _, self.engine.accepts = load_document_text(WATCH + f'''
[[accept]]
cve = "{CVE}"
watch = "fictional-media"
reason = "Fictional module disabled"
until = 2099-04-30
''')
        self.engine.release_checker = Mock()
        self.engine.release_checker.prepare.return_value = None
        audit = Mock(spec=GapAudit)
        audit.tick.return_value = {'fictional': 1}
        self.scheduler.gap_audit = audit
        self.run_minutes()
        self.assertEqual(self.db.execute('SELECT count(*) FROM retry_queue').fetchone()[0], 0)
        self.assertEqual(self.health('cvelist'), 'unhealthy')
        self.assertEqual(self.db.execute(
            "SELECT count(*) FROM events WHERE record_id=? AND type='acceptance lapsed'", (CVE,)
        ).fetchone()[0], 1)
        audit.tick.assert_called_once()
        self.engine.release_checker.prepare.assert_called_once_with(self.engine)
        self.engine.release_checker.check.assert_not_called()
        self.assertEqual(len(self.statuses()), 1)
        self.assertEqual(self.statuses()[0][GAP_SOURCE], {'fictional': 1})
