"""Source polling deadlines and the health transitions seen by the notifier."""
from dataclasses import replace
from datetime import timedelta
import unittest
from unittest.mock import patch

from cornicen.model import FetchStatus
from tests import test_scheduler as helpers


class SchedulerRetryTests(unittest.TestCase):
    def setUp(self):
        helpers.SchedulerTests.setUp(self)
        self.poll = self.sources['cvelist'].poll
        self.success = self.poll.return_value
        self.failure = [replace(self.success[0], status=FetchStatus.FAILED,
                                errors=('transfer interrupted',))]
        self.store.set_meta('baseline_complete', '1')

    def advance(self, minutes):
        self.clock.now += timedelta(minutes=minutes)

    def assert_delay(self, minutes, source='cvelist'):
        self.assertEqual(self.scheduler.next_poll[source] - self.clock().timestamp(),
                         minutes * 60)

    def test_failed_and_partial_fetch_sequence(self):
        partial = [replace(self.failure[0], status=FetchStatus.PARTIAL)]
        self.poll.side_effect = [partial, self.failure, partial, self.failure, self.failure]
        for minutes in (2, 5, 15, 60, 60):
            self.scheduler.tick()
            self.assert_delay(minutes)
            self.advance(minutes)

    def test_success_resets_sequence(self):
        self.poll.side_effect = [self.failure, self.failure, self.success, self.failure]
        for minutes in (2, 5, 60, 2):
            self.scheduler.tick()
            self.assert_delay(minutes)
            self.advance(minutes)

    def test_initial_success_uses_normal_interval(self):
        self.scheduler.tick()
        self.advance(59)
        self.scheduler.tick()
        self.poll.assert_called_once()
        self.advance(1)
        self.scheduler.tick()
        self.assertEqual(self.poll.call_count, 2)

    def test_short_interval_caps_backoff(self):
        self.scheduler.intervals = dict(self.scheduler.intervals, cvelist=timedelta(minutes=8))
        self.poll.return_value = self.failure
        for minutes in (2, 5, 8, 8):
            self.scheduler.tick()
            self.assert_delay(minutes)
            self.advance(minutes)

    def test_slow_failure_waits_from_poll_completion(self):
        def slow_failure(now):
            self.advance(7)
            return self.failure

        def slow_catalog(now):
            self.advance(1)
            return self.sources['kev'].poll.return_value

        self.poll.side_effect = slow_failure
        self.sources['kev'].poll.side_effect = slow_catalog
        self.scheduler.tick()
        self.assert_delay(1)  # One of the two minutes elapsed during the KEV poll.
        self.scheduler.tick()
        self.poll.assert_called_once()
        self.advance(1)
        self.scheduler.tick()
        self.assertEqual(self.poll.call_count, 2)

    def test_raised_poll_retries_each_minute_and_sends_one_failure_notice(self):
        self.poll.side_effect = TimeoutError()
        start = self.clock()

        def wait(seconds):
            self.assertEqual(seconds, 60)
            if self.clock() == start + timedelta(minutes=10):
                self.scheduler.stop.set()
            else:
                self.advance(1)

        with patch.object(self.scheduler.stop, 'wait', side_effect=wait), \
                patch.object(self.engine.notifier, 'send', wraps=self.engine.notifier.send) as send:
            self.scheduler.run()

        self.assertEqual([call.args[0] for call in self.poll.call_args_list],
                         [start + timedelta(minutes=i) for i in range(11)])
        # A raising CVE List poll no longer blocks the others; each polls
        # once and keeps its normal interval. Notices are unchanged.
        self.sources['kev'].poll.assert_called_once()
        self.sources['epss'].poll.assert_called_once()
        self.assertEqual(self.engine.notifier.delivered, [
            dict(t='2026-11-03T00:00:00Z', watch='', record='cvelist',
                 reasons=['unhealthy'], urgency='health'),
        ])
        self.assertEqual([call.args[0].body for call in send.call_args_list], [
            dict(record_id='cvelist', state='unhealthy', detail='CVE List ingest failed',
                 reason='failed', error='TimeoutError', since='2026-11-03T00:00Z'),
        ])

    def test_committed_recovery_resets_sequence_after_cycle_failure(self):
        self.poll.side_effect = [self.failure, self.success, self.failure]
        self.scheduler.tick()
        self.advance(60)  # Both release schedules have a poll due.
        with patch.object(self.engine, '_retry_records', side_effect=RuntimeError('finalization')):
            with self.assertRaisesRegex(RuntimeError, 'finalization'):
                self.scheduler.tick()
        self.assertIsNone(self.engine.db.execute(
            "SELECT 1 FROM retry_queue WHERE source='cvelist' AND record_id='@fetch'").fetchone())
        self.advance(1)
        self.scheduler.tick()
        self.assertEqual(self.poll.call_count, 3)
        self.assert_delay(2)

    def test_rolled_back_recovery_keeps_sequence(self):
        self.poll.side_effect = [self.failure, self.success, self.failure]
        self.scheduler.tick()
        self.advance(60)
        ingest = self.engine._ingest

        def rollback(result):
            ingest(result)
            raise RuntimeError('rollback')

        with patch.object(self.engine, '_ingest', side_effect=rollback):
            with self.assertRaisesRegex(RuntimeError, 'rollback'):
                self.scheduler.tick()
        self.advance(1)
        self.scheduler.tick()
        self.assert_delay(5)

    def test_failure_committed_before_cycle_error_counts_once(self):
        self.poll.return_value = self.failure
        with patch.object(self.engine, '_retry_records', side_effect=RuntimeError('finalization')):
            with self.assertRaisesRegex(RuntimeError, 'finalization'):
                self.scheduler.tick()
        self.advance(1)
        self.scheduler.tick()
        self.assertEqual(self.poll.call_count, 2)
        self.assert_delay(5)

    def test_epss_success_uses_committed_score_date(self):
        self.advance(13 * 60)
        scores = self.sources['epss'].poll.return_value[0]
        self.sources['epss'].poll.return_value = [replace(scores, cursor=self.clock().date().isoformat())]
        self.scheduler.tick()
        self.assert_delay(11 * 60, 'epss')

    def test_first_retry_delivers_same_health_transitions_earlier(self):
        self.poll.side_effect = [self.failure, self.success]
        with patch.object(self.engine.notifier, 'send', wraps=self.engine.notifier.send) as send:
            self.scheduler.tick()
            self.advance(1)
            self.scheduler.tick()
            self.advance(1)
            self.scheduler.tick()
        self.assertEqual(self.engine.notifier.delivered, [
            dict(t='2026-11-03T00:00:00Z', watch='', record='cvelist',
                 reasons=['unhealthy'], urgency='health'),
            dict(t='2026-11-03T00:02:00Z', watch='', record='cvelist',
                 reasons=['healthy'], urgency='health'),
        ])
        self.assertEqual([call.args[0].body for call in send.call_args_list], [
            dict(record_id='cvelist', state='unhealthy', detail='CVE List ingest failed',
                 reason='failed', since='2026-11-03T00:00Z'),
            dict(record_id='cvelist', state='healthy', detail='component recovered',
                 reason='recovered', since='2026-11-03T00:02Z'),
        ])
