from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import call, patch

from cornicen import acceptance
from cornicen.config import Config
from cornicen.engine import Engine
from cornicen.identity import AliasMap
from cornicen.scheduler import Scheduler
from cornicen.store import Store
from cornicen.watchlist import load_document
from tests.test_unknown_digest import WATCH_TEXT


class PollNoticeBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.start = datetime(2099, 8, 20, 12, tzinfo=timezone.utc)
        self.now = self.start
        self.root = Path(self.enterContext(TemporaryDirectory(dir=Path(__file__).parent)))
        self.watch_path = self.root / 'fictional-watches.toml'
        self.watch_path.write_text(WATCH_TEXT)
        self.store = Store(':memory:')
        self.db = self.store.connection
        self.addCleanup(self.db.close)
        self.store.migrate()
        self.store.set_meta('baseline_complete', '1')
        yesterday = self.start - timedelta(days=1)
        self.db.executemany('INSERT INTO cursors VALUES (?,?,?)', [
            ('cvelist', 'fictional-cve-cursor', self.start.isoformat()),
            ('kev', 'fictional-kev-cursor', self.start.isoformat()),
            ('epss', yesterday.date().isoformat(), yesterday.isoformat()),
        ])
        config = Config(':memory:', self.watch_path, None, 'https://example.invalid',
                        'fictional-topic', None)
        watches, accepts = load_document(self.watch_path)
        self.trace = []
        self.logs = []
        self.send_results = {}
        self.poll_errors = {}
        self.engine = Engine(self.store, watches, AliasMap.load(False), config,
                             lambda: self.now, SimpleNamespace(send=self.send), accepts=accepts)
        sources = {name: SimpleNamespace(poll=self.poller(name)) for name in Scheduler.intervals}
        self.scheduler = Scheduler(
            self.engine, sources, lambda: self.now, self.log,
            monotonic=lambda: (self.now - self.start).total_seconds(),
        )

    def send(self, notice):
        row_id = int(notice.key)
        self.trace.append(('send', notice.record_id, row_id))
        result = self.send_results.get(row_id, True)
        if isinstance(result, Exception):
            raise result
        return result

    def poller(self, source):
        def poll(_now):
            self.trace.append(('poll', source))
            if source in self.poll_errors:
                raise self.poll_errors[source]
            return []
        return poll

    def log(self, line):
        entry = json.loads(line)
        self.logs.append(entry)
        if 'error' in entry:
            self.trace.append(('error', entry['component']))

    def run_minute(self):
        self.scheduler.stop.clear()
        with patch.object(self.scheduler.stop, 'wait',
                          side_effect=lambda _: self.scheduler.stop.set()):
            self.assertEqual(self.scheduler.run(), 0)

    def queue_health(self, source, state, *, due=None, retry=None):
        with self.store.transaction():
            self.engine._health(source, state, 'Fictional health transition')
            episode = self.store.get_meta(f'health_episode:{source}')
            row_id = self.episode_row(source, episode)
            if due is not None or retry is not None:
                self.db.execute('UPDATE outbox SET due_at=?,next_attempt_at=? WHERE id=?',
                                ((due or self.now).isoformat(),
                                 retry.isoformat() if retry is not None else None, row_id))
        return row_id

    def outbox(self, row_id):
        row = self.db.execute('SELECT * FROM outbox WHERE id=?', (row_id,)).fetchone()
        self.assertIsNotNone(row)
        return row

    def deadlines(self, row_id):
        row = self.outbox(row_id)
        return row['due_at'], row['next_attempt_at'], row['attempts'], row['sent_at']

    def episode_row(self, source, episode):
        row = self.db.execute('SELECT id FROM outbox WHERE pair_key=?',
                              (f'|{source}|health|{episode}',)).fetchone()
        self.assertIsNotNone(row)
        return row['id']

    def raise_poll(self, *sources):
        for source in sources:
            self.poll_errors[source] = TimeoutError(f'Fictional {source} poll failure')

    def reject_ack(self, row_id, label):
        # The row ID and label come from the fixture above.
        self.db.execute(f"""CREATE TRIGGER fictional_ack_{row_id}
            BEFORE UPDATE OF sent_at ON outbox WHEN NEW.id = {row_id}
            BEGIN SELECT RAISE(ABORT, 'Fictional {label} acknowledgement failure'); END""")

    def acceptance_failure(self):
        path = self.root / 'fictional-expectations.toml'
        path.write_text('[[expect]]\nwatch_id = "fictional-media"\ncve = "CVE-2099-89201"\n')
        self.engine.config = replace(self.engine.config, acceptance_list_path=path,
                                     acceptance_watchlist_path=self.watch_path)
        return self.enterContext(patch.object(
            acceptance, 'evaluate', side_effect=OSError('Fictional acceptance failure')))

    def test_due_episodes_in_enqueue_order_with_rejected_send_and_exact_deadlines(self):
        # Cross the episode 9/10 boundary so sorting by key gives the wrong order.
        self.store.set_meta('health_episode:cvelist', '7')
        self.now -= timedelta(minutes=3)
        acknowledged = self.queue_health('cvelist', 'unhealthy')
        self.engine._flush()
        self.trace.clear()
        peer = self.queue_health('kev', 'unhealthy')
        oldest = self.queue_health('cvelist', 'healthy')
        future_due = self.queue_health('cvelist', 'unhealthy',
                                       due=self.start + timedelta(seconds=90))
        exactly_due = self.queue_health('cvelist', 'healthy', due=self.start)
        future_retry = self.queue_health('cvelist', 'unhealthy',
                                         retry=self.start + timedelta(seconds=120))
        exactly_retry = self.queue_health('cvelist', 'healthy', retry=self.start)
        self.send_results[exactly_due] = False
        self.now = self.start
        self.raise_poll('cvelist')
        untouched = (future_due, future_retry, peer)
        before = {
            row_id: (self.deadlines(row_id), self.outbox(row_id)['dirty']) for row_id in untouched
        }
        peer_poll = self.scheduler.sources['kev'].poll
        at_peer_poll = {}

        def observe_before_peer_poll(now):
            at_peer_poll.update({
                row_id: (self.deadlines(row_id), self.outbox(row_id)['dirty'])
                for row_id in untouched
            })
            # The failed send becomes eligible again before the normal flush.
            self.now += timedelta(seconds=75)
            return peer_poll(now)

        self.scheduler.sources['kev'].poll = observe_before_peer_poll
        self.run_minute()

        new_notice = self.episode_row('cvelist', 14)
        self.assertEqual(self.trace, [
            ('poll', 'cvelist'), ('send', 'cvelist', oldest), ('send', 'cvelist', exactly_due),
            ('send', 'cvelist', exactly_retry), ('send', 'cvelist', new_notice),
            ('error', 'cvelist'), ('poll', 'kev'), ('poll', 'epss'), ('send', 'kev', peer),
        ])
        self.assertEqual(at_peer_poll, before)
        self.assertEqual(self.outbox(acknowledged)['sent_at'],
                         (self.start - timedelta(minutes=3)).isoformat())
        self.assertEqual(self.deadlines(exactly_due), (
            self.start.isoformat(), (self.start + timedelta(minutes=1)).isoformat(), 1, None,
        ))
        for row_id in (oldest, exactly_retry, new_notice):
            self.assertEqual(self.outbox(row_id)['sent_at'], self.start.isoformat())
        self.assertEqual(self.outbox(peer)['sent_at'], self.now.isoformat())
        for row_id in (future_due, future_retry):
            self.assertEqual(self.deadlines(row_id), before[row_id][0])

    def test_two_raisers_send_only_first_raisers_history_inline(self):
        self.now -= timedelta(minutes=2)
        kev_old = self.queue_health('kev', 'unhealthy')
        cve_old = self.queue_health('cvelist', 'unhealthy')
        kev_recovery = self.queue_health('kev', 'healthy')
        cve_recovery = self.queue_health('cvelist', 'healthy')
        self.now = self.start
        self.raise_poll('cvelist', 'kev')

        self.run_minute()

        cve_new = self.episode_row('cvelist', 3)
        self.assertEqual(self.trace, [
            ('poll', 'cvelist'), ('send', 'cvelist', cve_old),
            ('send', 'cvelist', cve_recovery), ('send', 'cvelist', cve_new),
            ('error', 'cvelist'), ('poll', 'kev'), ('poll', 'epss'),
            ('send', 'kev', kev_old), ('send', 'kev', kev_recovery),
        ])
        self.assertEqual(self.store.get_meta('health_episode:kev'), '2')
        self.assertNotIn('cvelist', self.scheduler.next_poll)
        self.assertNotIn('kev', self.scheduler.next_poll)
        self.trace.clear()
        self.poll_errors.clear()
        self.now += timedelta(minutes=1)
        self.run_minute()
        self.assertEqual(self.trace, [('poll', 'cvelist'), ('poll', 'kev')])

    def test_failed_acks_are_excluded_from_both_flushes_and_retried_next_tick(self):
        evaluate = self.acceptance_failure()
        first = self.queue_health('cvelist', 'unhealthy')
        second = self.queue_health('cvelist', 'healthy')
        self.reject_ack(first, 'first')
        self.reject_ack(second, 'second')
        self.raise_poll('cvelist')

        with patch.object(self.engine, '_refresh_pending',
                          wraps=self.engine._refresh_pending) as refresh:
            self.run_minute()
        evaluate.assert_called_once()

        new_notice = self.episode_row('cvelist', 3)
        acceptance_notice = self.episode_row('acceptance', 1)
        self.assertEqual(self.trace, [
            ('poll', 'cvelist'), ('send', 'cvelist', first), ('send', 'cvelist', second),
            ('send', 'cvelist', new_notice), ('error', 'cvelist'), ('poll', 'kev'),
            ('poll', 'epss'), ('send', 'acceptance', acceptance_notice),
        ])
        [error] = [entry for entry in self.logs if 'error' in entry]
        self.assertEqual(error.get('health_error'), 'IntegrityError')
        self.assertEqual(error.get('health_message'), '[redacted] first [redacted] failure')
        for row_id in (first, second):
            self.assertEqual(self.deadlines(row_id), (self.start.isoformat(), None, 0, None))
            self.assertEqual(refresh.call_args_list.count(call(row_id)), 1)
            self.db.execute(f'DROP TRIGGER fictional_ack_{row_id}')

        self.now += timedelta(minutes=1)
        self.trace.clear()
        self.run_minute()

        self.assertEqual(self.trace, [
            ('poll', 'cvelist'), ('send', 'cvelist', first), ('send', 'cvelist', second),
            ('error', 'cvelist'),
        ])
        for row_id in (first, second):
            self.assertEqual(self.outbox(row_id)['sent_at'], self.now.isoformat())

    def test_next_tick_drops_exclusions_when_previous_tick_exited_early(self):
        notice = self.queue_health('cvelist', 'unhealthy')
        self.raise_poll('cvelist')
        self.reject_ack(notice, 'first')
        with patch.object(self.engine, '_acceptance_lapses',
                          side_effect=ValueError('Fictional engine finalizer failure')):
            with self.assertRaises(Exception) as error:
                self.scheduler.tick()
            self.assertIs(type(error.exception), ValueError)
            self.assertEqual(str(error.exception), 'Fictional engine finalizer failure')
            self.assertIsNone(self.outbox(notice)['sent_at'])

            self.db.execute(f'DROP TRIGGER fictional_ack_{notice}')
            self.trace.clear()
            self.poll_errors.clear()
            self.now += timedelta(minutes=1)
            self.run_minute()

        engine_notice = self.episode_row('engine', 1)
        self.assertEqual(self.trace, [
            ('poll', 'cvelist'), ('poll', 'kev'), ('poll', 'epss'),
            ('send', 'cvelist', notice), ('send', 'engine', engine_notice), ('error', 'engine'),
        ])
        self.assertEqual(self.outbox(notice)['sent_at'], self.now.isoformat())

    def test_failed_finalizer_flush_cannot_retry_same_ticks_unacknowledged_notice(self):
        notice = self.queue_health('cvelist', 'unhealthy')
        self.raise_poll('cvelist')
        self.reject_ack(notice, 'first')
        with patch.object(self.engine, '_acceptance_lapses',
                          side_effect=ValueError('Fictional engine finalizer failure')):
            self.run_minute()

        engine_notice = self.episode_row('engine', 1)
        self.assertEqual(self.trace, [
            ('poll', 'cvelist'), ('send', 'cvelist', notice), ('error', 'cvelist'),
            ('poll', 'kev'), ('poll', 'epss'), ('send', 'engine', engine_notice), ('error', 'engine'),
        ])
        self.assertIsNone(self.outbox(notice)['sent_at'])

    def test_successful_tick_flushes_due_notices_and_preserves_future_deadlines(self):
        kev = self.queue_health('kev', 'unhealthy')
        cvelist = self.queue_health('cvelist', 'unhealthy')
        later = self.queue_health('kev', 'healthy', due=self.start + timedelta(minutes=2),
                                  retry=self.start + timedelta(minutes=3))
        before = self.deadlines(later)

        self.run_minute()

        self.assertEqual(self.trace, [
            ('poll', 'cvelist'), ('poll', 'kev'), ('poll', 'epss'),
            ('send', 'kev', kev), ('send', 'cvelist', cvelist),
        ])
        self.assertEqual(self.scheduler.next_poll, {'cvelist': 3600, 'kev': 21600, 'epss': 3600})
        [status] = self.logs
        self.assertEqual((status['sent'], status['pending']), (2, 1))
        for row_id in (kev, cvelist):
            self.assertEqual(self.outbox(row_id)['sent_at'], self.start.isoformat())
        self.assertEqual(self.deadlines(later), before)

    def test_nonraising_polls_keep_regular_delivery_and_acceptance_flush(self):
        evaluate = self.acceptance_failure()
        due = self.queue_health('kev', 'unhealthy')
        later = self.queue_health('kev', 'healthy', retry=self.start + timedelta(minutes=3))
        before = self.deadlines(later)

        self.run_minute()

        acceptance_notice = self.episode_row('acceptance', 1)
        self.assertEqual(self.trace, [
            ('poll', 'cvelist'), ('poll', 'kev'), ('poll', 'epss'),
            ('send', 'kev', due), ('send', 'acceptance', acceptance_notice),
        ])
        evaluate.assert_called_once()
        self.assertEqual(self.scheduler.next_poll, {'cvelist': 3600, 'kev': 21600, 'epss': 3600})
        self.assertEqual(self.store.get_meta('acceptance_last_run'), self.start.isoformat())
        self.assertEqual(self.deadlines(later), before)
        [status] = self.logs
        self.assertEqual((status['sent'], status['pending']), (2, 1))
        for row_id in (due, acceptance_notice):
            self.assertEqual(self.outbox(row_id)['sent_at'], self.start.isoformat())

    # Known limit: a due notice under the older key format is sent by the
    # engine's flush, after peers poll (docs/alerts.md, "Failed fetches").
    @unittest.expectedFailure
    def test_due_legacy_health_notice_is_attempted_before_peers(self):
        # The delivery path accepts health rows with a legacy, pipe-free key.
        with self.store.transaction():
            legacy = self.store.queue('fictional-legacy-health', 'health', ['unhealthy'],
                                      {'record_id': 'cvelist'}, self.now.isoformat())
        self.raise_poll('cvelist')

        self.run_minute()

        current = self.episode_row('cvelist', 1)
        self.assertEqual(self.outbox(legacy)['sent_at'], self.start.isoformat())
        self.assertEqual(self.trace, [
            ('poll', 'cvelist'), ('send', 'cvelist', legacy), ('send', 'cvelist', current),
            ('error', 'cvelist'), ('poll', 'kev'), ('poll', 'epss'),
        ])

    # Known limit, unchanged from before: a notifier that raises schedules a
    # retry without its error reaching the poll's log line.
    @unittest.expectedFailure
    def test_poll_log_includes_exception_raised_by_notice_send(self):
        notice = self.queue_health('cvelist', 'unhealthy')
        self.raise_poll('cvelist')
        self.send_results[notice] = OSError('Fictional delivery failure')

        self.run_minute()

        self.assertIn(('send', 'cvelist', notice), self.trace)
        self.assertEqual(self.deadlines(notice), (
            self.start.isoformat(), (self.start + timedelta(minutes=1)).isoformat(), 1, None,
        ))
        [error] = [entry for entry in self.logs if entry.get('component') == 'cvelist']
        self.assertEqual(error.get('health_error'), 'OSError')
