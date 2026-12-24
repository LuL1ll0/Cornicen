from dataclasses import replace
from datetime import timedelta
from unittest.mock import patch

from cornicen import acceptance
from cornicen.adapters import REGISTRY
from cornicen.adapterstore import stamp
from tests.test_poll_tick_review import CVE, WATCH, TickFixture


class StartupTests(TickFixture):
    def configure_acceptance(self):
        pinned = self.root / 'fictional-pinned.toml'
        pinned.write_text(WATCH)
        expectations = self.root / 'fictional-expectations.toml'
        expectations.write_text(f'[[expect]]\nwatch_id = "fictional-media"\ncve = "{CVE}"\n')
        self.engine.config = replace(self.engine.config, acceptance_list_path=expectations,
                                     acceptance_watchlist_path=pinned)

    def test_startup_watch_reload_raise_uses_existing_engine_boundary(self):
        self.path.write_text(WATCH.replace('8.2.90', '8.2.91'))
        reload_watches = self.engine.reload_watches
        timeline = []

        def apply(watches):
            timeline.append(('reload', self.clock()))
            if self.clock() == self.start:
                raise OSError('fictional startup reload failure')
            return reload_watches(watches)

        poll = self.sources['cvelist'].poll

        def observe(now):
            timeline.append(('poll', now))
            return poll.return_value

        poll.side_effect = observe
        with patch.object(self.engine, 'reload_watches', side_effect=apply):
            self.run_minutes(2)
        next_minute = self.start + timedelta(minutes=1)
        self.assertEqual(timeline, [('reload', self.start), ('reload', next_minute),
                                    ('poll', next_minute)])
        self.assertEqual([(e['component'], e['error'], e['message']) for e in self.errors()],
                         [('engine', 'OSError', 'watch list apply failed (OSError)')])
        self.assertEqual(self.engine.watches[0].version, '8.2.91')
        self.assertEqual(self.notices('engine'), [('engine', ('unhealthy',)), ('engine', ('healthy',))])

    def test_startup_watch_rejection_is_retained_when_poll_raises(self):
        self.path.write_text(WATCH + '\nfictional_invalid_key = true\n')
        poll = self.sources['cvelist'].poll
        seen = []

        def fail(now):
            seen.append((self.health('watchlist'), self.store.get_meta('watchlist_rejected')))
            raise TimeoutError('first')

        poll.side_effect = fail
        self.run_minutes()
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0][0], 'unhealthy')
        self.assertIsNotNone(seen[0][1])
        self.assertEqual(self.notices('watchlist'), [('watchlist', ('unhealthy',))])
        self.assertEqual(self.notices('cvelist'), [('cvelist', ('unhealthy',))])

    def test_acceptance_raise_keeps_fixed_health_and_delivery_during_poll_outage(self):
        self.configure_acceptance()
        self.sources['cvelist'].poll.side_effect = TimeoutError('first')
        with patch.object(acceptance, 'evaluate', side_effect=OSError('fictional private input')) as evaluate:
            self.run_minutes()
        evaluate.assert_called_once()
        self.assertEqual(self.health('acceptance'), 'unhealthy')
        self.assertEqual(self.store.get_meta('acceptance_last_run'), self.start.isoformat())
        self.assertEqual(self.notices('acceptance'), [('acceptance', ('unhealthy',))])
        self.assertEqual(self.db.execute(
            "SELECT detail FROM health WHERE source='acceptance'").fetchone()[0],
            'Acceptance self-test failed')
        self.assertEqual([e['component'] for e in self.errors()], ['cvelist'])
        self.assertNotIn('fictional private input', str(self.lines))

    def test_acceptance_flush_does_not_resend_unacknowledged_poll_notice(self):
        self.configure_acceptance()
        self.sources['cvelist'].poll.side_effect = TimeoutError('first')
        self.reject_poll_ack()
        with patch.object(acceptance, 'evaluate', side_effect=OSError('fictional private input')):
            self.run_minutes()
        self.assertEqual((self.notices(), self.health('acceptance')),
                         ([('cvelist', ('unhealthy',)), ('acceptance', ('unhealthy',))],
                          'unhealthy'))
        self.assertEqual([e['component'] for e in self.errors()], ['cvelist'])

    def test_acceptance_raise_without_poll_outage_delivers_in_same_tick(self):
        self.configure_acceptance()
        with patch.object(acceptance, 'evaluate', side_effect=OSError('fictional private input')):
            self.run_minutes()
        self.assertEqual(self.notices('acceptance'), [('acceptance', ('unhealthy',))])
        self.assertEqual(self.store.get_meta('acceptance_last_run'), self.start.isoformat())
        self.assertEqual(self.errors(), [])

    def test_debian_settlement_raise_keeps_retry_and_adapter_turn_during_poll_outage(self):
        self.engine.config = replace(self.engine.config, adapters={'debian': True})
        self.store.set_meta('debian:unconfirmed', 'true')
        self.store.set_meta('debian:last_attempt', stamp(self.start))
        registry = dict(REGISTRY, debian=replace(REGISTRY['debian'], gate='met'))
        health = self.engine._health
        order = []

        def settle(source, *args, **kwargs):
            if source == 'debian':
                order.append('settle')
                if len(order) == 1:
                    raise OSError('fictional settlement failure')
            return health(source, *args, **kwargs)

        def fail(now):
            order.append('poll')
            self.assertIsNotNone(self.store.get_meta('debian:last_attempt'))
            raise TimeoutError('first')

        self.sources['cvelist'].poll.side_effect = fail
        with patch('cornicen.adapters.REGISTRY', registry), \
                patch('cornicen.adapterfactories.production_factories', return_value={}), \
                patch.object(self.engine, '_health', side_effect=settle), \
                self.assertLogs('cornicen.adapterstore', 'WARNING') as logged:
            self.run_minutes()
        self.assertEqual(len(logged.records), 1)
        self.assertIn('Debian health settlement failed', logged.output[0])
        self.assertEqual(order[:3], ['settle', 'poll', 'settle'])
        self.assertIsNone(self.store.get_meta('debian:last_attempt'))
        self.assertEqual(self.health('debian'), 'unhealthy')
        self.assertEqual(self.notices('debian'), [('debian', ('unhealthy',))])
        self.assertEqual([e['component'] for e in self.errors()], ['cvelist'])
