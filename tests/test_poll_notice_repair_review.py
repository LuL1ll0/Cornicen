from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from cornicen import acceptance
from cornicen.config import Config
from cornicen.engine import Engine
from cornicen.identity import AliasMap
from cornicen.scheduler import Scheduler
from cornicen.store import Store
from cornicen.watchlist import load_document
from .test_unknown_digest import WATCH_TEXT


class PollNoticeRepairTests(unittest.TestCase):
    def setUp(self):
        self.start = datetime(2099, 5, 1, tzinfo=timezone.utc)
        self.now = self.start
        self.root = Path(self.enterContext(TemporaryDirectory(dir=Path(__file__).parent)))
        self.watch_path = self.root / 'fictional-watches.toml'
        self.watch_path.write_text(WATCH_TEXT)
        self.store = Store(':memory:')
        self.db = self.store.connection
        self.addCleanup(self.db.close)
        self.store.migrate()
        self.store.set_meta('baseline_complete', '1')
        self.db.executemany('INSERT INTO cursors VALUES (?,?,?)', [
            ('cvelist', 'fictional-cve-cursor', self.start.isoformat()),
            ('kev', 'fictional-kev-cursor', self.start.isoformat()),
            ('epss', (self.start - timedelta(days=1)).date().isoformat(),
             (self.start - timedelta(days=1)).isoformat()),
        ])
        config = Config(':memory:', self.watch_path, None, 'https://example.invalid',
                        'fictional-topic', None)
        watches, accepts = load_document(self.watch_path)
        self.notifier = Mock()
        self.notifier.send.return_value = True
        self.engine = Engine(self.store, watches, AliasMap.load(False), config,
                             lambda: self.now, self.notifier, accepts=accepts)
        self.sources = {source: Mock() for source in Scheduler.intervals}
        for source in self.sources.values():
            source.poll.return_value = []
        self.lines = []
        self.scheduler = Scheduler(
            self.engine, self.sources, lambda: self.now,
            lambda line: self.lines.append(json.loads(line)),
            monotonic=lambda: (self.now - self.start).total_seconds(),
        )

    def run_minute(self):
        self.scheduler.stop.clear()
        with patch.object(self.scheduler.stop, 'wait',
                          side_effect=lambda _: self.scheduler.stop.set()):
            self.assertEqual(self.scheduler.run(), 0)

    def queue_health(self, source, state='unhealthy'):
        with self.store.transaction():
            self.engine._health(source, state, 'Fictional health transition')
        episode = self.store.get_meta(f'health_episode:{source}')
        row = self.db.execute('SELECT id FROM outbox WHERE pair_key=? AND sent_at IS NULL',
                              (f'|{source}|health|{episode}',)).fetchone()
        self.assertIsNotNone(row)
        return row['id']

    def reject_acknowledgements(self):
        self.db.execute("""CREATE TRIGGER fictional_ack BEFORE UPDATE OF sent_at ON outbox
            WHEN json_extract(NEW.body_json, '$.record_id') = 'cvelist'
            BEGIN SELECT RAISE(ABORT, 'fictional acknowledgement failure'); END""")

    def configure_acceptance_failure(self):
        path = self.root / 'fictional-expectations.toml'
        path.write_text('[[expect]]\nwatch_id = "fictional-media"\ncve = "CVE-2099-80042"\n')
        self.engine.config = replace(self.engine.config, acceptance_list_path=path,
                                     acceptance_watchlist_path=self.watch_path)
        return self.enterContext(patch.object(
            acceptance, 'evaluate', side_effect=OSError('fictional self-test failure')))

    def poll_raises(self, source='cvelist'):
        self.sources[source].poll.side_effect = TimeoutError(f'fictional {source} poll failure')

    def notices(self):
        return [(notice.record_id, notice.reasons, int(notice.key))
                for (notice,), _ in self.notifier.send.call_args_list]

    def notice_sources(self):
        return [source for source, _, _ in self.notices()]

    def errors(self):
        return [line for line in self.lines if 'error' in line]

    def sent_at(self, row_id):
        return self.db.execute('SELECT sent_at FROM outbox WHERE id=?', (row_id,)).fetchone()[0]

    def trace_delivery(self):
        timeline = []

        def send(notice):
            timeline.append(('send', notice.record_id, int(notice.key)))
            return True

        self.notifier.send.side_effect = send
        return timeline

    def test_two_raising_sources_with_pending_notices(self):
        first = self.queue_health('cvelist')
        second = self.queue_health('kev')
        self.reject_acknowledgements()
        self.poll_raises()
        timeline = self.trace_delivery()

        def second_poll(now):
            timeline.append(('poll', 'kev'))
            raise TimeoutError('fictional kev poll failure')

        def third_poll(now):
            timeline.append(('poll', 'epss'))
            return []

        self.sources['kev'].poll.side_effect = second_poll
        self.sources['epss'].poll.side_effect = third_poll

        self.run_minute()

        self.assertEqual(timeline, [
            ('send', 'cvelist', first), ('poll', 'kev'), ('poll', 'epss'),
            ('send', 'kev', second),
        ])
        self.assertEqual([e['component'] for e in self.errors()], ['cvelist'])
        self.assertIsNone(self.sent_at(first))
        self.assertEqual(self.sent_at(second), self.start.isoformat())
        self.assertNotIn('cvelist', self.scheduler.next_poll)
        self.assertNotIn('kev', self.scheduler.next_poll)

    def test_failed_ack_on_due_retry_still_excludes_it_and_allows_peers(self):
        row_id = self.queue_health('cvelist')
        self.notifier.send.return_value = False
        self.engine._flush()
        self.notifier.send.reset_mock()
        self.poll_raises()
        self.reject_acknowledgements()
        timeline = self.trace_delivery()

        def peer_poll(now):
            timeline.append(('poll', 'kev'))
            return []

        self.sources['kev'].poll.side_effect = peer_poll
        self.now += timedelta(minutes=1)
        deadline = self.db.execute('SELECT next_attempt_at FROM outbox WHERE id=?',
                                   (row_id,)).fetchone()[0]
        self.assertEqual(deadline, self.now.isoformat())
        self.run_minute()
        self.now += timedelta(minutes=1)
        self.scheduler.next_poll['kev'] = 120
        self.run_minute()

        self.assertEqual(timeline, [
            ('send', 'cvelist', row_id), ('poll', 'kev'),
            ('send', 'cvelist', row_id), ('poll', 'kev'),
        ])
        self.assertEqual(
            [(e['component'], e.get('health_error')) for e in self.errors()],
            [('cvelist', 'IntegrityError')] * 2,
        )
        self.assertIsNone(self.sent_at(row_id))

    def test_health_write_failure_ends_tick_before_polling_peers(self):
        self.poll_raises()
        self.db.execute("""CREATE TRIGGER fictional_health_write BEFORE INSERT ON health
            WHEN NEW.source = 'cvelist'
            BEGIN SELECT RAISE(ABORT, 'fictional health write failure'); END""")

        self.run_minute()

        self.assertEqual([(e['component'], e.get('health_error')) for e in self.errors()],
                         [('cvelist', 'IntegrityError')])
        self.sources['kev'].poll.assert_not_called()
        self.sources['epss'].poll.assert_not_called()
        self.assertEqual(self.notices(), [])
        self.assertEqual(self.db.execute('SELECT count(*) FROM outbox').fetchone()[0], 0)

    def test_next_tick_can_ack_the_same_notice_after_a_nonraising_poll(self):
        row_id = self.queue_health('cvelist')
        self.poll_raises()
        self.reject_acknowledgements()
        self.run_minute()
        self.assertIsNone(self.sent_at(row_id))

        self.db.execute('DROP TRIGGER fictional_ack')
        self.now += timedelta(minutes=1)
        self.sources['cvelist'].poll.side_effect = None
        self.run_minute()

        self.assertEqual(self.notices(), [('cvelist', ('unhealthy',), row_id)] * 2)
        self.assertEqual(self.sent_at(row_id), self.now.isoformat())
        self.assertEqual(len(self.errors()), 1)

    def test_next_tick_failure_handler_can_retry_after_an_aborted_tick(self):
        row_id = self.queue_health('cvelist')
        self.poll_raises()
        self.reject_acknowledgements()
        with patch.object(self.engine, '_acceptance_lapses',
                          side_effect=ValueError('fictional engine finalizer failure')):
            with self.assertRaisesRegex(Exception, '^fictional engine finalizer failure$'):
                self.scheduler.tick()
            self.assertIsNone(self.sent_at(row_id))

            self.db.execute('DROP TRIGGER fictional_ack')
            self.now += timedelta(minutes=1)
            self.sources['cvelist'].poll.side_effect = None
            self.run_minute()

        self.assertEqual(self.notice_sources(), ['cvelist', 'cvelist', 'engine'])
        self.assertEqual(self.sent_at(row_id), self.now.isoformat())
        self.assertEqual([e['component'] for e in self.errors()], ['cvelist', 'engine'])

    def check_future_deadline(self, field):
        row_id = self.queue_health('cvelist')
        ready = self.start + timedelta(minutes=1, seconds=30)
        self.db.execute(f'UPDATE outbox SET {field}=? WHERE id=?', (ready.isoformat(), row_id))
        self.poll_raises()
        timeline = self.trace_delivery()

        def peer_poll(now):
            timeline.append(('poll', 'kev'))
            if now > self.start:
                self.now = ready
            return []

        self.sources['kev'].poll.side_effect = peer_poll
        self.run_minute()
        self.assertEqual(timeline, [('poll', 'kev')])
        self.assertIsNone(self.sent_at(row_id))

        self.now += timedelta(minutes=1)
        self.scheduler.next_poll['kev'] = 60
        self.run_minute()

        self.assertEqual(timeline, [('poll', 'kev'), ('poll', 'kev'), ('send', 'cvelist', row_id)])
        self.assertEqual(self.sent_at(row_id), ready.isoformat())

    def test_notice_whose_due_time_passes_during_peer_poll(self):
        self.check_future_deadline('due_at')

    def test_notice_whose_retry_deadline_passes_during_peer_poll(self):
        self.check_future_deadline('next_attempt_at')

    def test_another_sources_due_notice_waits_for_the_normal_flush(self):
        first = self.queue_health('cvelist')
        self.engine._flush()
        self.notifier.send.reset_mock()
        second = self.queue_health('kev')
        self.poll_raises()
        timeline = self.trace_delivery()

        def peer_poll(now):
            timeline.append(('poll', 'kev'))
            return []

        self.sources['kev'].poll.side_effect = peer_poll
        self.run_minute()

        self.assertEqual(timeline, [('poll', 'kev'), ('send', 'kev', second)])
        self.assertEqual(self.sent_at(first), self.start.isoformat())
        self.assertEqual(self.sent_at(second), self.start.isoformat())
        self.assertEqual([(e['component'], e.get('health_error')) for e in self.errors()],
                         [('cvelist', None)])

    def test_older_due_notice_retries_before_peers_when_latest_notice_was_sent(self):
        older = self.queue_health('cvelist')
        self.queue_health('cvelist', 'healthy')
        latest = self.queue_health('cvelist')
        self.notifier.send.side_effect = [False, True, True]
        self.engine._flush()
        self.assertIsNone(self.sent_at(older))
        self.assertEqual(self.sent_at(latest), self.start.isoformat())
        self.notifier.send.reset_mock()
        self.now += timedelta(minutes=1)
        self.poll_raises()
        timeline = self.trace_delivery()

        def peer_poll(now):
            timeline.append(('poll', 'kev'))
            return []

        self.sources['kev'].poll.side_effect = peer_poll
        self.run_minute()

        self.assertEqual(self.sent_at(older), self.now.isoformat())
        self.assertEqual(timeline, [('send', 'cvelist', older), ('poll', 'kev')])

    def test_all_due_episodes_are_attempted_in_order_even_when_acknowledgements_fail(self):
        older = self.queue_health('cvelist')
        future = self.queue_health('cvelist', 'healthy')
        latest = self.queue_health('cvelist')
        deadline = (self.start + timedelta(minutes=1)).isoformat()
        self.db.execute('UPDATE outbox SET next_attempt_at=? WHERE id=?', (deadline, future))
        self.poll_raises()
        self.reject_acknowledgements()
        self.configure_acceptance_failure()
        timeline = self.trace_delivery()

        def peer_poll(now):
            timeline.append(('poll', 'kev'))
            return []

        self.sources['kev'].poll.side_effect = peer_poll
        self.run_minute()

        self.assertEqual(timeline[:3], [
            ('send', 'cvelist', older), ('send', 'cvelist', latest), ('poll', 'kev'),
        ])
        self.assertEqual(self.notice_sources(), ['cvelist', 'cvelist', 'acceptance'])
        self.assertEqual([(e['component'], e.get('health_error')) for e in self.errors()],
                         [('cvelist', 'IntegrityError')])
        for row_id in (older, latest, future):
            self.assertIsNone(self.sent_at(row_id))
        self.assertEqual(self.db.execute('SELECT next_attempt_at FROM outbox WHERE id=?',
                                         (future,)).fetchone()[0], deadline)

    def test_due_lookup_requires_episode_metadata(self):
        row_id = self.queue_health('cvelist')
        self.assertEqual(self.engine._due_health_notices('cvelist'), (row_id,))
        self.db.execute('DELETE FROM meta WHERE k=?', ('health_episode:cvelist',))

        self.assertEqual(self.engine._due_health_notices('cvelist'), ())

    def test_due_lookup_ignores_sent_rows(self):
        acknowledged = self.queue_health('cvelist')
        self.engine._flush()
        pending = self.queue_health('cvelist', 'healthy')

        self.assertEqual(self.sent_at(acknowledged), self.start.isoformat())
        self.assertEqual(self.engine._due_health_notices('cvelist'), (pending,))

    def test_poll_failure_without_due_notice_omits_attempted_ids_from_cycle(self):
        self.queue_health('cvelist')
        self.engine._flush()
        self.poll_raises()
        with patch.object(self.engine, 'run_cycle', wraps=self.engine.run_cycle) as cycle:
            self.run_minute()

        cycle.assert_called_once_with([], failed_poll_source='cvelist')

    def test_poll_failure_only_calls_inline_flush_with_a_due_id(self):
        row_id = self.queue_health('cvelist')
        self.poll_raises()
        with patch.object(self.engine, '_flush_health_notice',
                          wraps=self.engine._flush_health_notice) as flush:
            self.run_minute()
            flush.assert_called_once_with(row_id)
            flush.reset_mock()
            self.now += timedelta(minutes=1)
            self.run_minute()
            flush.assert_not_called()

    def test_completed_tick_clears_inline_attempts(self):
        row_id = self.queue_health('cvelist')
        self.poll_raises()
        self.reject_acknowledgements()
        self.scheduler.tick()

        self.assertEqual(self.notices(), [('cvelist', ('unhealthy',), row_id)])
        self.assertEqual(self.scheduler._attempted_notices, set())

    def test_failure_handler_clears_inline_attempts_after_its_flush(self):
        row_id = self.queue_health('cvelist')
        self.poll_raises()
        self.reject_acknowledgements()
        with patch.object(self.engine, '_acceptance_lapses',
                          side_effect=ValueError('fictional engine finalizer failure')):
            self.run_minute()

        self.assertEqual(self.notice_sources(), ['cvelist', 'engine'])
        self.assertIsNone(self.sent_at(row_id))
        self.assertEqual(self.scheduler._attempted_notices, set())

    def test_acceptance_flush_sends_its_own_notice_once_without_resending_poll_notice(self):
        evaluate = self.configure_acceptance_failure()
        row_id = self.queue_health('cvelist')
        self.poll_raises()
        self.reject_acknowledgements()

        self.run_minute()

        evaluate.assert_called_once()
        self.assertEqual(self.notice_sources(), ['cvelist', 'acceptance'])
        self.assertEqual([e['component'] for e in self.errors()], ['cvelist'])
        self.assertIsNone(self.sent_at(row_id))
        self.assertEqual(self.sent_at(self.notices()[1][2]), self.now.isoformat())

    def test_failure_handler_sends_its_own_notice_once_without_resending_poll_notice(self):
        row_id = self.queue_health('cvelist')
        self.poll_raises()
        self.reject_acknowledgements()

        with patch.object(self.engine, '_acceptance_lapses',
                          side_effect=ValueError('fictional engine finalizer failure')):
            self.run_minute()

        self.assertEqual(self.notice_sources(), ['cvelist', 'engine'])
        self.assertEqual([(e['component'], e['error']) for e in self.errors()],
                         [('cvelist', 'TimeoutError'), ('engine', 'ValueError')])
        self.assertIsNone(self.sent_at(row_id))
        self.assertEqual(self.sent_at(self.notices()[1][2]), self.now.isoformat())

    def test_nonraising_tick_delivers_due_notice_and_acceptance_notice(self):
        evaluate = self.configure_acceptance_failure()
        due = self.queue_health('kev')

        self.run_minute()

        evaluate.assert_called_once()
        self.assertEqual(self.notice_sources(), ['kev', 'acceptance'])
        for _, _, row_id in self.notices():
            self.assertEqual(self.sent_at(row_id), self.start.isoformat())
        self.assertEqual(self.notices()[0][2], due)
        self.assertEqual(self.store.get_meta('acceptance_last_run'), self.start.isoformat())
        self.assertEqual(self.errors(), [])
        for source in self.sources.values():
            source.poll.assert_called_once_with(self.start)
        self.assertEqual(self.scheduler.next_poll, {'cvelist': 3600, 'kev': 21600, 'epss': 3600})
        status, = self.lines
        self.assertEqual(status['pending'], 0)

    def test_engine_failure_with_no_raising_poll_delivers_pending_and_failure_notices(self):
        self.queue_health('kev')
        with patch.object(self.engine, '_acceptance_lapses',
                          side_effect=ValueError('fictional engine finalizer failure')):
            self.run_minute()

        self.assertEqual(self.notice_sources(), ['kev', 'engine'])
        self.assertEqual([e['component'] for e in self.errors()], ['engine'])
        for _, _, row_id in self.notices():
            self.assertEqual(self.sent_at(row_id), self.start.isoformat())

    def test_startup_failure_before_first_tick_still_delivers_notice(self):
        with patch.object(self.scheduler, '_settle_debian',
                          side_effect=ValueError('fictional startup failure')):
            self.run_minute()

        self.assertEqual(self.notice_sources(), ['scheduler'])
        self.assertEqual([e['component'] for e in self.errors()], ['scheduler'])
        for source in self.sources.values():
            source.poll.assert_not_called()

    def test_nested_reload_keeps_inner_and_outer_events_in_order(self):
        with self.engine._reload_transaction():
            self.queue_health('records')
            with self.engine._reload_transaction():
                self.queue_health('kev')
            self.queue_health('cvelist')

        report = self.engine.run_cycle([])

        self.assertEqual(report.events, [
            '|records|unhealthy|1', '|kev|unhealthy|1', '|cvelist|unhealthy|1',
        ])

    def test_reload_cannot_join_an_unrelated_transaction(self):
        with self.store.transaction():
            with self.assertRaisesRegex(RuntimeError, 'reload requires an independent transaction'):
                with self.engine._reload_transaction():
                    self.fail('Fictional unrelated transaction admitted a reload')
