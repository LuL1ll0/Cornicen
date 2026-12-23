from dataclasses import replace
from datetime import timedelta
import unittest
from unittest.mock import Mock, patch

from cornicen.model import FetchStatus
from cornicen.sources.cvelist import CveListSource
from tests import test_scheduler as helpers


class DeferralRetryTests(unittest.TestCase):
    setUp = helpers.SchedulerTests.setUp

    def test_long_deferral_keeps_original_hourly_deadline(self):
        source = CveListSource(Mock(github_token=None, data_dir=self.path.parent), self.store)
        self.sources['cvelist'] = source
        start = self.clock()
        with patch.object(source, '_listing', side_effect=OSError('listing failed')) as listing:
            self.scheduler.tick()
            self.store.set_meta('github_retry_at', (start + timedelta(minutes=40)).isoformat())
            for minute in range(1, 61):
                self.clock.now = start + timedelta(minutes=minute)
                self.scheduler.tick()
                if minute == 2:
                    self.assertEqual(self.scheduler._fetch_failures['cvelist'], 1)
            # 0.17.0's hourly poll first fetches again at t0 + 60 minutes.
            self.assertEqual([c.args[1] for c in listing.call_args_list],
                             [start, start + timedelta(minutes=60)])
            self.assertEqual(self.scheduler.next_poll['cvelist'], 1793667900)  # +65 minutes

    def test_ordinary_empty_result_still_uses_fetch_row(self):
        poll = self.sources['cvelist'].poll
        poll.side_effect = [[replace(poll.return_value[0], status=FetchStatus.FAILED)], []]
        self.scheduler.tick()
        self.clock.now += timedelta(minutes=2)
        self.scheduler.tick()
        self.assertEqual(self.scheduler._fetch_failures['cvelist'], 2)
        self.assertEqual(self.scheduler.next_poll['cvelist'], 1793664420)  # +7 minutes
