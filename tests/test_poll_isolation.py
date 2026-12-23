from dataclasses import replace
from datetime import timedelta
import unittest
from unittest.mock import patch

from cornicen.model import FetchStatus

from tests import test_scheduler as helpers


class PollIsolationTests(unittest.TestCase):
    setUp = helpers.SchedulerTests.setUp

    def test_healthy_sources_progress_during_outage(self):
        def crash(now):
            self.engine.db.execute('BEGIN')
            self.store.set_meta('partial_poll', '1')
            raise RuntimeError('outage')

        self.sources['cvelist'].poll.side_effect = crash
        kev = self.sources['kev'].poll
        epss = self.sources['epss'].poll
        record = 'CVE-2026-1234'
        kev.return_value = [replace(kev.return_value[0], kev={record: {}})]
        epss.return_value = [replace(epss.return_value[0], epss={record: (.2, .8)},
                                     cursor='2026-11-03', epss_date=self.clock().date())]
        for minute in (0, 1, 360):
            self.clock.now = self.clock.now.replace(hour=minute // 60, minute=minute % 60)
            self.scheduler.tick()
            self.assertIsNone(self.store.get_meta('partial_poll'))
            self.assertEqual(kev.call_count, 1 + (minute == 360))
            self.assertEqual(epss.call_count, 1)
            self.assertEqual(self.engine.db.execute('SELECT cve FROM kev').fetchone()[0], record)
            self.assertEqual(tuple(self.engine.db.execute('SELECT cve,score FROM epss').fetchone()),
                             (record, .2))
            self.assertEqual(self.scheduler.next_poll['epss'], 1793750400)
            self.assertEqual(self.scheduler.next_poll['kev'], 1793685600 + (21600 if minute == 360 else 0))

    def test_engine_exception_propagates_and_poll_source_stays_due(self):
        error = OSError('first')
        self.sources['cvelist'].poll.side_effect = error
        self.scheduler.next_poll['cvelist'] = 1793663999
        self.scheduler._fetch_failures['cvelist'] = 2
        with patch.object(self.engine, 'run_cycle', side_effect=RuntimeError('later')) as run:
            with self.assertRaisesRegex(RuntimeError, 'later'):
                self.scheduler.tick()
        run.assert_called_once()
        self.assertEqual(self.scheduler.component, 'engine')
        self.assertEqual(self.scheduler.next_poll, {'cvelist': 1793663999})
        self.assertEqual(self.scheduler._fetch_failures, {'cvelist': 2})
        self.assertEqual(self.scheduler._unfinished_polls, {'kev': 0, 'epss': 0})

    def test_sibling_fetch_failure_and_recovery_reported_during_outage(self):
        self.store.set_meta('baseline_complete', '1')
        self.engine.db.execute('INSERT INTO health VALUES (?,?,?,?)',
                               ('epss', 'unhealthy', self.clock().isoformat(), 'previous failure'))
        self.sources['cvelist'].poll.side_effect = TimeoutError('first')
        kev = self.sources['kev'].poll
        kev.return_value = [replace(kev.return_value[0], status=FetchStatus.FAILED)]
        self.scheduler.tick()
        self.assertEqual([n['record'] for n in self.engine.notifier.delivered], ['cvelist', 'kev', 'epss'])
        self.clock.now += timedelta(minutes=1)
        self.sources['cvelist'].poll.side_effect = None
        self.scheduler.tick()
        self.assertEqual([(n['record'], n['reasons']) for n in self.engine.notifier.delivered],
                         [('cvelist', ['unhealthy']), ('kev', ['unhealthy']),
                          ('epss', ['healthy']), ('cvelist', ['healthy'])])

    def test_open_poll_transaction_rolls_back_before_next_source(self):
        self.scheduler.intervals = {k: self.scheduler.intervals[k] for k in ('kev', 'cvelist', 'epss')}

        def catalog(now):
            self.engine.db.execute('BEGIN')
            self.store.set_meta('uncommitted_catalog', '1')
            return self.sources['kev'].poll.return_value

        def crash(now):
            self.store.set_meta('uncommitted_cvelist', '1')
            raise TimeoutError('first')

        def scores(now):
            self.assertFalse(self.engine.db.in_transaction)
            self.assertIsNone(self.store.get_meta('uncommitted_catalog'))
            self.assertIsNone(self.store.get_meta('uncommitted_cvelist'))
            return self.sources['epss'].poll.return_value

        self.sources['kev'].poll.side_effect = catalog
        self.sources['cvelist'].poll.side_effect = crash
        self.sources['epss'].poll.side_effect = scores
        self.scheduler.tick()
        self.assertEqual(self.store.get_meta('complete:kev'), '1')
        self.assertEqual(self.store.get_meta('complete:epss'), '1')
