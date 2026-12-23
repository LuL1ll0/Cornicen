from dataclasses import replace
from datetime import timedelta
from unittest.mock import Mock, patch

from cornicen.model import FetchStatus
from cornicen.sources.cvelist import CveListSource
from tests.test_poll_tick_review import TickFixture


class FetchRetryTests(TickFixture):
    def at_minute(self, minute):
        self.clock.now = self.start + timedelta(minutes=minute)
        self.scheduler.tick()

    def test_plain_fetch_failures_follow_capped_sequence_and_success_resets_it(self):
        poll = self.sources['cvelist'].poll
        complete = poll.return_value
        failed = [replace(complete[0], status=FetchStatus.FAILED)]
        poll.side_effect = [failed, failed, failed, failed, complete, failed]
        for minute, deadline in ((0, 2), (2, 7), (7, 22), (22, 82), (82, 142), (142, 144)):
            with self.subTest(minute=minute):
                self.at_minute(minute)
                self.assertEqual(self.scheduler.next_poll['cvelist'], 60 * deadline)
        self.assertEqual([call.args[0] for call in poll.call_args_list],
                         [self.start + timedelta(minutes=m) for m in (0, 2, 7, 22, 82, 142)])

    def test_retry_delay_is_capped_at_the_source_interval(self):
        self.scheduler.intervals = dict(self.scheduler.intervals, cvelist=timedelta(seconds=90))
        poll = self.sources['cvelist'].poll
        poll.return_value = [replace(poll.return_value[0], status=FetchStatus.PARTIAL)]
        self.scheduler.tick()
        self.assertEqual(self.scheduler.next_poll['cvelist'], 90)

    def test_rate_guard_deferral_then_real_failures_preserves_next_steps(self):
        source = CveListSource(Mock(github_token=None, data_dir=self.root), self.store)
        self.sources['cvelist'] = source
        with patch.object(source, '_listing', side_effect=OSError('fictional listing failure')) as listing, \
                self.assertLogs('cornicen.sources.cvelist', 'WARNING'):
            self.at_minute(0)
            self.store.set_meta('github_retry_at', (self.start + timedelta(minutes=40)).isoformat())
            for minute in range(1, 80):
                self.at_minute(minute)
        self.assertEqual([call.args[1] for call in listing.call_args_list],
                         [self.start + timedelta(minutes=m) for m in (0, 60, 65)])
        self.assertEqual(self.scheduler.next_poll['cvelist'], 80 * 60)
        self.assertEqual(self.db.execute(
            "SELECT attempts FROM retry_queue WHERE source='cvelist' AND record_id='@fetch'"
        ).fetchone()[0], 3)

    def test_active_deferral_at_normal_deadline_schedules_the_next_normal_check(self):
        source = CveListSource(Mock(github_token=None, data_dir=self.root), self.store)
        self.sources['cvelist'] = source
        with patch.object(source, '_listing', side_effect=OSError('fictional listing failure')) as listing, \
                self.assertLogs('cornicen.sources.cvelist', 'WARNING'):
            self.at_minute(0)
            self.store.set_meta('github_retry_at', (self.start + timedelta(minutes=90)).isoformat())
            self.at_minute(2)
            self.at_minute(60)
            self.assertEqual(self.scheduler.next_poll['cvelist'], 120 * 60)
            self.at_minute(90)
            self.at_minute(120)
        self.assertEqual([call.args[1] for call in listing.call_args_list],
                         [self.start + timedelta(minutes=m) for m in (0, 120)])
        self.assertEqual(self.scheduler.next_poll['cvelist'], 125 * 60)

    def test_raised_retry_retains_previous_fetch_failure_committed_before_finalizer_error(self):
        poll = self.sources['cvelist'].poll
        failed = [replace(poll.return_value[0], status=FetchStatus.FAILED)]
        poll.side_effect = [failed, TimeoutError('first'), failed]
        with patch.object(self.engine, '_acceptance_lapses', side_effect=ValueError('second')):
            self.run_minutes()
        self.clock.now += timedelta(minutes=1)
        self.scheduler.stop.clear()
        self.run_minutes()
        self.assertEqual(self.scheduler._fetch_failures.get('cvelist'), 1)
        self.at_minute(2)
        self.assertEqual([e['component'] for e in self.errors()], ['engine', 'cvelist'])
        self.assertEqual(self.scheduler.next_poll['cvelist'], 7 * 60)
