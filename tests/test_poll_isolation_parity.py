"""Observable failure boundary shared by 0.17.1 and isolated polling."""
from dataclasses import replace
from datetime import timedelta
import json
import unittest
from unittest.mock import patch

from cornicen.config import SecretToken
from tests import test_scheduler as helpers


class PollParityTests(unittest.TestCase):
    setUp = helpers.SchedulerTests.setUp

    def tick(self):
        try:
            self.scheduler.tick()
        except Exception as error:
            self.scheduler._failed_cycle(error)

    def failure_logs(self):
        return [line for line in map(json.loads, self.lines)
                if line.get('component') == 'cvelist' and 'sources' not in line]

    def notices(self, send, components=('cvelist',)):
        return [c.args[0].body for c in send.call_args_list
                if c.args[0].body.get('record_id') in components]

    def scenario(self, messages, *, order=('cvelist', 'kev', 'epss'),
                 unhealthy=(), engine_failure=False, second=False):
        self.store.set_meta('baseline_complete', '1')
        url = 'https://monitor.invalid/check'
        self.engine.config = replace(self.engine.config, deadman_url=SecretToken(url))
        self.scheduler.intervals = {k: self.scheduler.intervals[k] for k in order}
        for name in unhealthy:
            self.engine.db.execute('INSERT INTO health VALUES (?,?,?,?)',
                                   (name, 'unhealthy', self.clock().isoformat(), 'previous failure'))
        poll = self.sources['cvelist'].poll
        poll.side_effect = [*(TimeoutError(m) for m in messages), poll.return_value]
        expected_logs = []
        notices = [dict(record_id='cvelist', state='unhealthy', detail='CVE List ingest failed',
                        reason='failed', error='TimeoutError', since='2026-11-03T00:00Z')]
        with patch('cornicen.scheduler.ping') as ping, patch.object(
                self.engine.notifier, 'send', wraps=self.engine.notifier.send) as send:
            for i, message in enumerate(messages):
                if second:
                    self.sources['epss'].poll.side_effect = ValueError('second')
                with patch.object(self.engine, 'run_cycle', wraps=self.engine.run_cycle) as run:
                    if engine_failure:
                        run.side_effect = RuntimeError('engine error')
                    self.tick()
                public_message = message if message in ('first', 'last') else '[redacted]'
                expected_logs.append(dict(time=f'2026-11-03T00:{i:02}:00+00:00',
                                          component='cvelist', error='TimeoutError',
                                          message=public_message))
                self.assertEqual(self.failure_logs(), expected_logs)
                self.assertEqual(self.notices(send, ('cvelist', *unhealthy)), notices)
                ping.assert_not_called()
                self.assertNotIn('cvelist', self.scheduler.next_poll)
                if second:
                    self.assertNotIn('epss', self.scheduler.next_poll)
                self.assertNotIn('cvelist', self.scheduler._unfinished_polls)
                self.assertNotIn('cvelist', self.scheduler._fetch_failures)
                self.clock.now += timedelta(minutes=1)
            self.sources['epss'].poll.side_effect = None
            self.tick()
            self.scheduler.deadman_worker.join()
            ping.assert_called_once_with(url)
            since = f'2026-11-03T00:{len(messages):02}Z'
            for name in ('cvelist', *unhealthy):
                notices.append(dict(record_id=name, state='healthy', detail='component recovered',
                                    reason='recovered', since=since))
            self.assertEqual(self.notices(send, ('cvelist', *unhealthy)), notices)
            self.assertEqual(self.scheduler.next_poll['cvelist'], 1793667600 + 60 * len(messages))

    def test_blip(self):
        self.scenario(['timeout'])

    def test_repeated_changing_detail(self):
        self.scenario(['timeout', 'timeout', 'last'])

    def test_middle(self):
        self.scenario(['middle'], order=('kev', 'cvelist', 'epss'))

    def test_last(self):
        self.scenario(['last'], order=('kev', 'epss', 'cvelist'))

    def test_unhealthy_components(self):
        self.scenario(['blip'], unhealthy=('engine', 'scheduler'))

    def test_simultaneous_engine_failure(self):
        self.scenario(['first'], engine_failure=True)

    def test_two_raisers(self):
        self.scenario(['first'], second=True)

    def test_failure_time_precedes_slow_sibling(self):
        self.sources['cvelist'].poll.side_effect = TimeoutError('first')

        def slow_catalog(now):
            self.clock.now += timedelta(minutes=3)
            return self.sources['kev'].poll.return_value

        self.sources['kev'].poll.side_effect = slow_catalog
        with patch.object(self.engine.notifier, 'send', wraps=self.engine.notifier.send) as send:
            self.tick()
        self.assertEqual(self.failure_logs(), [
            dict(time='2026-11-03T00:00:00+00:00', component='cvelist', error='TimeoutError',
                 message='first')])
        self.assertEqual(self.notices(send), [
            dict(record_id='cvelist', state='unhealthy', detail='CVE List ingest failed',
                 reason='failed', error='TimeoutError', since='2026-11-03T00:00Z')])
        self.assertNotIn('cvelist', self.scheduler.next_poll)
        self.assertIsNone(self.scheduler.deadman_last_attempt)
