from dataclasses import replace
from datetime import timedelta
from unittest.mock import patch

from cornicen.model import FetchStatus
from tests import test_poll_tick_review as review


class PollTickRegressionTests(review.TickFixture):
    def test_successful_fetch_clears_normal_deadline(self):
        poll = self.sources['cvelist'].poll
        complete = poll.return_value
        poll.side_effect = [[replace(complete[0], status=FetchStatus.FAILED)], complete]
        self.scheduler.tick()
        self.assertEqual(self.scheduler._normal_deadlines['cvelist'], 3600)

        self.clock.now += timedelta(minutes=2)
        self.scheduler.tick()

        self.assertEqual(self.scheduler.next_poll['cvelist'], 3720)
        self.assertNotIn('cvelist', self.scheduler._normal_deadlines)

    def test_poll_log_includes_secondary_failure_message(self):
        self.sources['cvelist'].poll.side_effect = TimeoutError('first')
        self.db.execute("""CREATE TRIGGER reject_fictional_health BEFORE INSERT ON health
            WHEN NEW.source='cvelist' BEGIN SELECT RAISE(ABORT, 'transaction failed'); END""")

        self.run_minutes()

        entry, = self.errors()
        self.assertEqual((entry['message'], entry['health_message']), ('first', 'transaction failed'))

    def defer_record_recovery(self):
        self.engine.run_cycle(self.sources['cvelist'].poll.return_value)
        self.store.put_record(review.CVE, review.RECORD, self.start.isoformat())
        self.engine._retry('cvelist', review.CVE, 'fictional record retry')
        self.sources['cvelist'].poll.side_effect = TimeoutError('first')
        self.scheduler.tick()
        self.assertEqual(self.health('cvelist'), 'unhealthy')
        self.assertEqual(self.store.get_meta('deferred_recovery:cvelist'), '1')

    def test_new_retry_clears_deferred_recovery(self):
        self.defer_record_recovery()

        self.engine._retry('cvelist', review.CVE, 'fictional repeat retry')

        self.assertIsNone(self.store.get_meta('deferred_recovery:cvelist'))

    def test_cycle_failure_clears_deferred_recovery(self):
        self.defer_record_recovery()
        self.scheduler.component = 'cvelist'

        self.scheduler._failed_cycle(ValueError('second'))

        self.assertIsNone(self.store.get_meta('deferred_recovery:cvelist'))

    def test_recovery_consumes_deferred_evidence(self):
        self.defer_record_recovery()
        self.clock.now += timedelta(minutes=1)
        self.sources['cvelist'].poll.side_effect = None
        self.sources['cvelist'].poll.return_value = []

        self.scheduler.tick()

        self.assertEqual(self.notices('cvelist'),
                         [('cvelist', ('unhealthy',)), ('cvelist', ('healthy',))])
        self.assertIsNone(self.store.get_meta('deferred_recovery:cvelist'))

    def test_main_flush_skips_refresh_of_attempted_poll_notice(self):
        self.sources['cvelist'].poll.side_effect = TimeoutError('first')
        self.reject_poll_ack()
        with patch.object(self.engine, '_refresh_pending',
                          wraps=self.engine._refresh_pending) as refresh:
            self.scheduler.tick()

        row, = self.db.execute('SELECT id, sent_at FROM outbox').fetchall()
        self.assertIsNone(row['sent_at'])
        refresh.assert_called_once_with(row['id'])

    def test_inline_notice_revalidates_current_delivery_deadline(self):
        self.sources['cvelist'].poll.side_effect = TimeoutError('first')

        def defer_after_refresh(row_id):
            row = refresh(row_id)
            self.db.execute('UPDATE outbox SET next_attempt_at=? WHERE id=?',
                            ((self.start + timedelta(minutes=1)).isoformat(), row_id))
            return row

        refresh = self.engine._refresh_pending
        with patch.object(self.engine, '_refresh_pending', side_effect=defer_after_refresh):
            self.scheduler.tick()

        self.notifier.send.assert_not_called()
        status, = self.statuses()
        self.assertEqual((status['events'], status['sent'], status['pending']), (0, 0, 1))
