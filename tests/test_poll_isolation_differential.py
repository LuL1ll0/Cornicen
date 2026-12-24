"""Compare peer observations with CVE List raising and with its deadline in the future."""
from dataclasses import replace
from datetime import timedelta
import json
import unittest
from unittest.mock import Mock, patch

from cornicen.config import SecretToken
from cornicen.model import FetchStatus
from cornicen.sources.cvelist import CveListSource
from cornicen.store import Store
from tests import test_accept as fixtures

CVE = 'CVE-2026-0001'


class Run:
    def __init__(self, case, raises):
        self.raises = raises
        self.fixture = f = fixtures.AcceptTests()
        f.setUp()
        case.addCleanup(f.doCleanups)
        f.start(fixtures.WATCH)
        self.start = f.clock()
        self.scheduler = f.scheduler()
        self.poll = self.scheduler.sources['cvelist'].poll
        self.history = []
        if raises:
            self.poll.side_effect = TimeoutError('first')
        else:
            self.scheduler.next_poll['cvelist'] = float('inf')

    def advance(self, **delta):
        self.fixture.clock.now += timedelta(**delta)

    def recover(self, records=()):
        self.poll.side_effect = None
        self.poll.return_value = [self.fixture.ingest(records)]
        self.scheduler.next_poll.pop('cvelist', None)

    def catalog(self):
        f = self.fixture
        self.scheduler.sources['kev'].poll.return_value = [
            replace(f.fresh_sources()[1], kev={CVE: {'dateAdded': '2026-11-04'}})]

    def score(self, value):
        f = self.fixture
        self.scheduler.sources['epss'].poll.return_value = [
            replace(f.fresh_sources()[2], epss={CVE: (value, .9)},
                    cursor=f.clock().date().isoformat())]

    def tick(self):
        try:
            self.scheduler.tick()
        except Exception as error:
            self.scheduler._failed_cycle(error)
        self.snapshot()

    def snapshot(self):
        f = self.fixture
        bodies = [n.body for n in f.notifier.sent if n.record_id != 'cvelist']
        # The additional health notice allocates its own SQLite row ID.
        rows = []
        for row in f.engine.db.execute('SELECT * FROM outbox ORDER BY id'):
            if json.loads(row['body_json'])['record_id'] != 'cvelist':
                rows.append({k: row[k] for k in row.keys() if k != 'id'})
        schedules = [{k: v for k, v in state.items() if k != 'cvelist'}
                     for state in (self.scheduler.next_poll, self.scheduler._unfinished_polls,
                                   self.scheduler._fetch_failures)]
        self.history.append((bodies, rows, schedules))

    def health(self, name):
        return [n.body['state'] for n in self.fixture.notifier.sent if n.record_id == name]

    def logs(self):
        return list(map(json.loads, self.fixture.lines))


class DifferentialTests(unittest.TestCase):
    def compare(self, scenario):
        traces = []
        for raises in (False, True):
            run = Run(self, raises)
            scenario(run)
            self.assertEqual(sum(n.body.get('error') == 'TimeoutError'
                                 for n in run.fixture.notifier.sent if n.record_id == 'cvelist'),
                             int(raises))
            traces.append(run.history)
        self.assertEqual(*traces)

    def midnight_crossing(self, r, *, accepted, revision=False):
        f = r.fixture
        r.score(.01)
        f.engine.run_cycle([f.ingest([f.record()]), *r.scheduler.sources['epss'].poll.return_value])
        f.digest()
        self.assertEqual(f.engine.db.execute('SELECT notified FROM pairs').fetchone()[0], 1)
        if accepted:
            f.build()
            r.scheduler.engine = f.engine
        f.notifier.sent.clear()
        f.clock.now = f.clock().replace(hour=23, minute=59)
        # Keep the CVE cursor fresh at the start of the outage.
        f.engine.run_cycle([f.ingest([])])
        r.score(.2)
        r.tick()
        self.assertEqual(f.engine.db.execute('SELECT fired FROM epss_crossings').fetchone()[0], 1)
        r.advance(minutes=1)
        records = []
        if revision:
            record = f.record()
            record['containers']['cna']['affected'][0]['versions'][0]['status'] = 'unaffected'
            records.append(record)
        r.recover(records)
        r.score(.2)
        r.tick()
        return [row[0] for row in f.engine.db.execute(
            'SELECT type FROM events WHERE record_id=? ORDER BY rowid', (CVE,))]

    def test_midnight_crossing_differential(self):
        def scenario(r):
            events = self.midnight_crossing(r, accepted=True)
            self.assertIn('acceptance lapsed', events)
        self.compare(scenario)

    @unittest.expectedFailure  # The normal engine latches a high score while acceptance is active.
    def test_control_crossing_is_delivered_at_expiry(self):
        r = Run(self, False)
        self.midnight_crossing(r, accepted=True)
        r.advance(hours=8)
        r.tick()
        r.advance(hours=16)
        r.score(.2)
        r.tick()
        self.assertTrue(any('epss_crossed' in n.reasons for n in r.fixture.items()))

    def test_lapse_digest_on_next_high_score_day(self):
        deliveries = []
        for raises in (False, True):
            r = Run(self, raises)
            self.midnight_crossing(r, accepted=True)
            r.advance(hours=8)
            r.tick()
            r.advance(hours=16)
            r.score(.2)
            r.tick()
            f = r.fixture
            item, = f.items()
            self.assertEqual(item.reasons, ('acceptance lapsed',))
            # Each digest member carries the local ID of the row it delivered.
            row = f.engine.db.execute('SELECT * FROM outbox WHERE id=?', (item.key,)).fetchone()
            self.assertEqual(json.loads(row['body_json']), item.body)
            digest, = [n.body for n in f.notifier.sent if 'items' in n.body]
            member, = digest['items']
            deliveries.append(dict(digest, items=[dict(member, key=row['pair_key'])]))
        self.assertEqual(*deliveries)

    def test_crossing_before_unaffected_revision(self):
        def scenario(r):
            events = self.midnight_crossing(r, accepted=False, revision=True)
            self.assertEqual(events[-2:], ['epss_crossed', 'correction'])
        self.compare(scenario)

    def test_kev_fifth_record_failure(self):
        def scenario(r):
            f = r.fixture
            f.engine.run_cycle([f.ingest([f.record()])])
            for _ in range(4):
                f.engine._retry('kev', CVE, 'retry')
            r.catalog()
            with patch.object(f.engine, '_evaluate_kev', side_effect=ValueError('transient')) as evaluate:
                r.tick()
            evaluate.assert_called_once()
            self.assertEqual(f.engine.db.execute('SELECT attempts FROM dead_letters').fetchone()[0], 5)
            self.assertTrue(f.store.get_meta('pending_ingest:kev'))
            r.advance(minutes=1)
            r.recover()
            r.tick()
            r.advance(minutes=359)
            r.tick()
            self.assertTrue(any('KEV added' in n.reasons for n in f.notifier.sent))
        self.compare(scenario)

    def test_content_acknowledgment_failure(self):
        def scenario(r):
            f = r.fixture
            f.engine.run_cycle([f.ingest([f.record()])])
            r.catalog()
            f.engine.db.execute("""CREATE TRIGGER reject_ack BEFORE UPDATE OF sent_at ON outbox
                WHEN NEW.urgency='urgent' BEGIN SELECT RAISE(ABORT,'ack failed'); END""")
            r.tick()
            errors = [v for v in r.logs() if 'error' in v]
            self.assertEqual(errors[-1]['component'], 'engine')
            if r.raises:
                self.assertNotIn('health_error', errors[0])
                self.assertEqual(f.notifier.sent[0].record_id, 'cvelist')
            f.engine.db.execute('DROP TRIGGER reject_ack')
            r.advance(minutes=1)
            r.recover()
            r.tick()
            self.assertTrue(any('KEV added' in n.reasons for n in f.notifier.sent))
        self.compare(scenario)

    def test_delivery_backoff_after_slow_poll(self):
        def scenario(r):
            f = r.fixture
            f.engine.config = replace(f.config, deadman_url=SecretToken('https://monitor.invalid'))
            f.engine.run_cycle([f.ingest([f.record()])])
            r.catalog()
            catalog = r.scheduler.sources['kev'].poll

            def slow(now):
                r.advance(seconds=50)
                return catalog.return_value

            def deliver(n):
                if n.urgency == 'urgent' and f.clock() < r.start + timedelta(minutes=1):
                    return False
                f.notifier.sent.append(n)
                return True

            def wait(seconds):
                r.snapshot()
                if len(r.history) == 1:
                    self.assertEqual(seconds, 10)
                    r.recover()
                if len(r.history) == 3:
                    r.scheduler.stop.set()
                r.advance(seconds=seconds)

            catalog.side_effect = slow
            with patch.object(f.notifier, 'send', side_effect=deliver), patch.object(
                    r.scheduler.stop, 'wait', side_effect=wait), patch('cornicen.scheduler.ping') as ping:
                r.scheduler.run()
                r.scheduler.deadman_worker.join()
                ping.assert_called_once()
            statuses = [v for v in r.logs() if 'sources' in v]
            self.assertEqual([v['deadman'] for v in statuses], ['skipped', 'skipped', 'ok'])
            self.assertTrue(any('KEV added' in n.reasons for n in f.notifier.sent))
        self.compare(scenario)

    def test_caught_kev_fetch_failure_then_recovery(self):
        def scenario(r):
            f = r.fixture
            good = f.fresh_sources()[1]
            r.scheduler.sources['kev'].poll.side_effect = [[replace(good, status=FetchStatus.FAILED)], [good]]
            r.tick()
            self.assertEqual(r.health('kev'), ['unhealthy'])
            self.assertEqual(r.scheduler._fetch_attempts('kev'), 1)
            r.advance(minutes=1)
            r.recover()
            r.tick()
            r.advance(minutes=1)
            r.tick()
            self.assertEqual(r.health('kev'), ['unhealthy', 'healthy'])
            self.assertEqual(r.scheduler._fetch_attempts('kev'), 0)
        self.compare(scenario)

    def test_unhealthy_kev_recovers_then_fails_during_outage(self):
        def scenario(r):
            f = r.fixture
            good = f.fresh_sources()[1]
            f.engine.db.execute("UPDATE health SET state='unhealthy' WHERE source='kev'")
            r.scheduler.sources['kev'].poll.side_effect = [[good], [replace(good, status=FetchStatus.FAILED)]]
            r.tick()
            self.assertEqual(r.health('kev'), ['healthy'])
            r.advance(hours=6)
            r.tick()
            self.assertEqual(r.health('kev'), ['healthy', 'unhealthy'])
        self.compare(scenario)

    def test_restart_mid_outage_after_epss_recovery(self):
        def scenario(r):
            f = r.fixture
            f.engine.db.execute("UPDATE health SET state='unhealthy' WHERE source='epss'")
            r.score(.2)
            r.tick()
            self.assertEqual(r.health('epss'), ['healthy'])
            f.store.connection.close()
            r.advance(minutes=1)
            f.store = Store(str(f.db_path))
            self.addCleanup(f.store.connection.close)
            f.build(fixtures.WATCH)
            r.scheduler = f.scheduler()
            r.poll = r.scheduler.sources['cvelist'].poll
            if r.raises:
                r.poll.side_effect = TimeoutError('first')
            else:
                r.scheduler.next_poll['cvelist'] = float('inf')
            r.tick()
            r.scheduler.sources['epss'].poll.assert_not_called()
            self.assertEqual(f.engine.db.execute("SELECT state FROM health WHERE source='epss'").fetchone()[0],
                             'healthy')
        self.compare(scenario)

    def test_slow_peer_observes_delivered_failure(self):
        def scenario(r):
            def slow(now):
                self.assertEqual(r.health('cvelist'), ['unhealthy'] if r.raises else [])
                r.advance(minutes=3)
                return []
            r.scheduler.sources['kev'].poll.side_effect = slow
            r.tick()
            self.assertEqual(r.poll.call_count, int(r.raises))
            r.recover()
            r.tick()
            self.assertEqual(r.poll.call_args.args[0], r.start + timedelta(minutes=3))
        self.compare(scenario)

    def test_lapse_and_kev_listing_share_one_alert(self):
        def scenario(r):
            f = r.fixture
            r.advance(hours=16, minutes=59)
            f.build()
            r.scheduler.engine = f.engine
            f.engine.run_cycle([f.ingest([f.record()])])
            self.assertTrue(json.loads(f.pending()['body_json'])['accepted']['held'])
            r.advance(minutes=1)
            r.catalog()
            r.tick()
            self.assertEqual([set(n.reasons) for n in f.items()],
                             [{'new match', 'KEV added', 'acceptance lapsed'}])
        self.compare(scenario)

    def test_overdue_digest_combines_peer_alert(self):
        def scenario(r):
            f = r.fixture
            f.build()
            r.scheduler.engine = f.engine
            f.engine.run_cycle([f.ingest([f.record()])])
            r.advance(hours=17)
            # Keep coverage fresh so the control has no separate CVE List notice.
            f.engine.db.execute("UPDATE cursors SET content_time=? WHERE source='cvelist'",
                                (f.clock().isoformat(),))
            r.catalog()
            f.engine.db.execute("""CREATE TRIGGER reject_normal BEFORE UPDATE OF sent_at ON outbox
                WHEN NEW.urgency='normal' BEGIN SELECT RAISE(ABORT,'premature digest'); END""")
            if reject_health_ack:
                f.engine.db.execute("""CREATE TRIGGER reject_notice BEFORE UPDATE OF sent_at ON outbox
                    WHEN NEW.pair_key LIKE '|cvelist|health|%'
                    BEGIN SELECT RAISE(ABORT,'health ack failed'); END""")
            r.tick()
            errors = [v for v in r.logs() if 'error' in v]
            self.assertEqual([v['component'] for v in errors], ['cvelist'] if r.raises else [])
            if reject_health_ack and r.raises:
                self.assertEqual(errors[0]['health_error'], 'IntegrityError')
            self.assertEqual([set(n.reasons) for n in f.items()],
                             [{'new match', 'KEV added', 'acceptance lapsed'}])
            status, = [v for v in r.logs() if 'sources' in v]
            self.assertEqual(status['pending'], int(reject_health_ack and r.raises))
            r.history.append(status['sent'])
        for reject_health_ack in (False, True):
            with self.subTest(reject_health_ack=reject_health_ack):
                self.compare(scenario)

    def test_full_tick_runs_audit_releases_acceptance_and_status(self):
        def scenario(r):
            scheduler = r.scheduler
            scheduler.gap_audit = Mock()
            scheduler.gap_audit.tick.return_value = {'overdue': 0}
            with (patch.object(scheduler, '_collect_releases', wraps=scheduler._collect_releases) as collect,
                  patch.object(scheduler, '_releases', wraps=scheduler._releases) as releases,
                  patch.object(scheduler, '_acceptance', wraps=scheduler._acceptance) as acceptance):
                r.tick()
            scheduler.gap_audit.tick.assert_called_once()
            collect.assert_called_once()
            releases.assert_called_once()
            acceptance.assert_called_once_with(r.start)
            status, = [v for v in r.logs() if 'sources' in v]
            self.assertEqual(status['ingested'], dict(cvelist=0, kev=0, epss=0))
            self.assertIn({'overdue': 0}, status.values())
        self.compare(scenario)

    def test_missing_record_in_future_outbox_row(self):
        def scenario(r):
            f = r.fixture
            f.store.queue('proxy|' + CVE, 'normal', ['new match'], dict(record_id=CVE, watch_id='proxy'),
                          (f.clock() + timedelta(hours=1)).isoformat(), f.clock().isoformat())
            f.engine.db.execute('UPDATE outbox SET dirty=0')
            r.score(.2)
            r.tick()
            self.assertEqual(r.health('records'), ['unhealthy'])
        self.compare(scenario)

    def test_engine_failure_after_raise(self):
        def scenario(r):
            with patch.object(r.fixture.engine, 'run_cycle', side_effect=RuntimeError('later')):
                r.tick()
            self.assertEqual([v['component'] for v in r.logs()],
                             ['cvelist', 'engine'] if r.raises else ['engine'])
            self.assertEqual(r.health('engine'), ['unhealthy'])
        self.compare(scenario)

    def test_already_unhealthy_engine_and_scheduler(self):
        for raises in (False, True):
            r = Run(self, raises)
            for name in ('engine', 'scheduler'):
                r.fixture.engine._health(name, 'unhealthy', 'previous')
            r.fixture.engine._flush()
            r.tick()
            for name in ('engine', 'scheduler'):
                self.assertEqual(r.health(name), ['unhealthy'] if raises else ['unhealthy', 'healthy'])
            r.advance(minutes=1)
            r.recover()
            r.tick()
            for name in ('engine', 'scheduler'):
                self.assertEqual(r.health(name), ['unhealthy', 'healthy'])

    def test_second_raiser_retries_without_a_notice(self):
        r = Run(self, True)
        kev = r.scheduler.sources['kev'].poll
        kev.side_effect = TimeoutError('second')
        r.scheduler._unfinished_polls['kev'] = 2
        r.tick()
        self.assertNotIn('kev', r.scheduler.next_poll)
        self.assertEqual(r.scheduler._unfinished_polls['kev'], 2)
        self.assertEqual(r.health('kev'), [])
        self.assertEqual(r.health('cvelist'), ['unhealthy'])
        r.advance(minutes=1)
        kev.side_effect = None
        r.tick()
        self.assertEqual(kev.call_count, 2)
        self.assertEqual(r.health('kev'), [])

    def test_spool_close_continues_after_error(self):
        r = Run(self, True)
        f = r.fixture
        closed = []
        class Spool(list):
            def __init__(self, name):
                super().__init__()
                self.name = name

            def close(self):
                closed.append(self.name)
                raise OSError('close')
        for ingest in f.fresh_sources()[1:]:
            r.scheduler.sources[ingest.source].poll.return_value = [
                replace(ingest, records=Spool(ingest.source))]
        r.tick()
        self.assertEqual(closed, ['kev', 'epss'])
        self.assertEqual([v['error'] for v in r.logs() if 'error' in v], ['TimeoutError'])

    def test_secondary_failure_reported_on_original_log_entry(self):
        r = Run(self, True)
        f = r.fixture
        f.engine.db.execute("""CREATE TRIGGER reject_health BEFORE INSERT ON health
            WHEN NEW.source='cvelist' BEGIN SELECT RAISE(ABORT,'health failed'); END""")
        r.tick()
        errors = [v for v in r.logs() if 'error' in v]
        self.assertEqual([(e['component'], e['error'], e['health_error']) for e in errors],
                         [('cvelist', 'TimeoutError', 'IntegrityError')])
        r.scheduler.sources['kev'].poll.assert_not_called()
        self.assertEqual(len(r.logs()), 1)

    def test_successful_record_retry_preserves_poll_failure_health(self):
        r = Run(self, True)
        f = r.fixture
        f.engine.run_cycle([f.ingest([f.record()])])
        f.engine._retry('cvelist', CVE, 'retry')
        r.tick()
        self.assertIsNone(f.engine.db.execute('SELECT * FROM retry_queue').fetchone())
        self.assertEqual(r.health('cvelist'), ['unhealthy'])
        self.assertEqual(f.engine.db.execute("SELECT detail FROM health WHERE source='cvelist'").fetchone()[0],
                         'TimeoutError: first')

    def test_deferral_after_finalizer_failure(self):
        r = Run(self, True)
        f = r.fixture
        f.engine.db.execute("DELETE FROM cursors WHERE source='cvelist'")
        source = CveListSource(Mock(github_token=None, data_dir=f.root), f.store)
        r.scheduler.sources['cvelist'] = source
        with patch.object(source, '_listing', side_effect=OSError('offline')) as listing:
            with patch.object(f.engine, '_acceptance_lapses', side_effect=RuntimeError('finalizer')):
                r.tick()
            self.assertEqual(r.scheduler._fetch_attempts('cvelist'), 1)
            self.assertEqual(r.logs()[-1]['component'], 'engine')
            f.store.set_meta('github_retry_at', (r.start + timedelta(minutes=40)).isoformat())
            r.advance(minutes=1)
            r.tick()
            self.assertEqual(r.scheduler.next_poll['cvelist'], r.start.timestamp() + 3600)
            r.advance(minutes=59)
            r.tick()
            self.assertEqual([c.args[1] for c in listing.call_args_list], [r.start, f.clock()])
            self.assertEqual(r.scheduler.next_poll['cvelist'], r.start.timestamp() + 65 * 60)

    def test_record_retry_recovers_on_deferred_tick(self):
        for later_failure in (False, True):
            with self.subTest(later_failure=later_failure):
                r = Run(self, True)
                f = r.fixture
                f.engine.run_cycle([f.ingest([f.record()])])
                f.engine._retry('cvelist', CVE, 'retry')
                r.tick()
                self.assertEqual(r.health('cvelist'), ['unhealthy'])
                self.assertIsNone(f.engine.db.execute('SELECT * FROM retry_queue').fetchone())
                source = CveListSource(Mock(github_token=None, data_dir=f.root), f.store)
                r.scheduler.sources['cvelist'] = source
                if not later_failure:
                    f.store.set_meta('github_retry_at', (r.start + timedelta(minutes=40)).isoformat())
                else:
                    f.engine.db.execute("DELETE FROM cursors WHERE source='cvelist'")
                r.advance(minutes=1)
                with patch.object(source, '_listing', side_effect=OSError('offline')) as listing:
                    r.tick()
                self.assertEqual(listing.call_count, int(later_failure))
                self.assertEqual(r.health('cvelist'), ['unhealthy'] if later_failure
                                 else ['unhealthy', 'healthy'])

    def test_deferred_deadline_survives_repeated_finalizer_errors(self):
        r = Run(self, True)
        f = r.fixture
        f.engine.db.execute("DELETE FROM cursors WHERE source='cvelist'")
        source = CveListSource(Mock(github_token=None, data_dir=f.root), f.store)
        r.scheduler.sources['cvelist'] = source
        with patch.object(source, '_listing', side_effect=OSError('offline')) as listing:
            r.tick()
            f.store.set_meta('github_retry_at', (r.start + timedelta(minutes=40)).isoformat())
            with patch.object(f.engine, '_acceptance_lapses', side_effect=RuntimeError('finalizer')):
                for _ in range(39):
                    r.advance(minutes=1)
                    r.tick()
            for _ in range(21):
                r.advance(minutes=1)
                r.tick()
        self.assertEqual([c.args[1] for c in listing.call_args_list], [r.start, f.clock()])

    def test_close_error_reported_after_remaining_spools_close(self):
        r = Run(self, False)
        closed = []

        class Spool(list):
            def close(self):
                closed.append(self)
                raise OSError(str(len(closed)))

        spools = [Spool(), Spool()]
        for ingest, spool in zip(r.fixture.fresh_sources()[1:], spools):
            r.scheduler.sources[ingest.source].poll.return_value = [replace(ingest, records=spool)]
        with patch.object(r.scheduler, '_deadman') as deadman:
            r.tick()
        self.assertEqual(list(map(id, closed)), list(map(id, spools)))
        self.assertEqual([(e['component'], e['error'], e['message']) for e in r.logs() if 'error' in e],
                         [('scheduler', 'OSError', '1')])
        deadman.assert_not_called()

    def test_shared_records_close_once(self):
        def scenario(r):
            class Spool(list):
                close = Mock()

            shared = Spool()
            for ingest in r.fixture.fresh_sources()[1:]:
                r.scheduler.sources[ingest.source].poll.return_value = [replace(ingest, records=shared)]
            r.tick()
            shared.close.assert_called_once()
        self.compare(scenario)
