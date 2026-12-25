import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cornicen.adapterstore import AdapterStore
from cornicen.store import Store


START = '2026-11-03T07:00:00Z'
LATER = '2026-11-03T08:00:00Z'


class RebaselineCoverageTests(unittest.TestCase):
    def setUp(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.store = Store(directory / 'state.db')
        self.db = self.store.connection
        self.addCleanup(self.db.close)
        self.store.migrate()
        self.adapters = AdapterStore(self.store, directory)
        self.adapters.reconcile_required('debian', ('a', 'b'), START)
        self.adapters.stage_members('debian', 'a', [], START)
        self.assertEqual(self.adapters.commit_staged('debian', 'a', START), 'COMPLETE')
        self.adapters.gap('debian', START, 'member lost')

    def assert_coverage_refused(self):
        before = list(self.db.iterdump())
        with self.assertRaises(ValueError):
            self.adapters.rebaseline('debian', LATER)
        self.assertEqual(list(self.db.iterdump()), before)

    def test_missing_required_manifest_refuses_coverage(self):
        self.assert_coverage_refused()

    def test_pending_required_retry_refuses_coverage(self):
        self.adapters.stage_members('debian', 'b', [], START)
        self.assertEqual(self.adapters.commit_staged('debian', 'b', START, rebaseline=True), 'COMPLETE')
        self.adapters.retry('debian', 'b', START, 'PARTIAL')
        self.assert_coverage_refused()

    def test_complete_coverage_advances_and_acknowledges_once(self):
        self.adapters.stage_members('debian', 'b', [], START)
        self.assertEqual(self.adapters.commit_staged('debian', 'b', START, rebaseline=True), 'COMPLETE')
        self.assertEqual(self.adapters.rebaseline('debian', LATER), 'complete')
        self.assertEqual(self.db.execute('SELECT cursor_tick FROM adapter_state').fetchone()[0], LATER)
        self.assertEqual(self.db.execute('SELECT acknowledged_at FROM gap_ledger').fetchone()[0], LATER)
        before = list(self.db.iterdump())
        self.assertEqual(self.adapters.rebaseline('debian', LATER), 'complete')
        self.assertEqual(list(self.db.iterdump()), before)

    def test_complete_coverage_recovers_from_a_cursor_ahead_of_the_clock(self):
        self.adapters.stage_members('debian', 'b', [], START)
        self.assertEqual(self.adapters.commit_staged('debian', 'b', START, rebaseline=True), 'COMPLETE')
        self.db.execute("UPDATE adapter_state SET cursor_tick='2099-01-01T00:00:00Z'")
        self.assertEqual(self.adapters.rebaseline('debian', LATER), 'complete')
        self.assertEqual(self.db.execute('SELECT cursor_tick FROM adapter_state').fetchone()[0], LATER)
        self.assertEqual(self.db.execute('SELECT acknowledged_at FROM gap_ledger').fetchone()[0], LATER)

    def test_cursor_and_acknowledgement_roll_back_together(self):
        self.adapters.stage_members('debian', 'b', [], START)
        self.assertEqual(self.adapters.commit_staged('debian', 'b', START, rebaseline=True), 'COMPLETE')
        before = list(self.db.iterdump())
        acknowledge = self.adapters._acknowledge_rebaseline

        def interrupt(source, tick):
            acknowledge(source, tick)
            self.assertEqual(self.db.execute('SELECT cursor_tick FROM adapter_state').fetchone()[0], LATER)
            raise KeyboardInterrupt

        with patch.object(self.adapters, '_acknowledge_rebaseline', side_effect=interrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.adapters.rebaseline('debian', LATER)
        self.assertEqual(list(self.db.iterdump()), before)

    def test_staged_rebaseline_rolls_back_acceptance_if_required_part_is_missing(self):
        stage = self.adapters.stage_members('debian', 'a', [], LATER)
        before = self.db.execute('SELECT fetched_at FROM manifests WHERE resource=\'a\'').fetchone()[0]
        with self.assertRaises(ValueError):
            self.adapters.rebaseline('debian', LATER)
        after = self.db.execute('SELECT fetched_at FROM manifests WHERE resource=\'a\'').fetchone()[0]
        self.assertEqual(after, before)
        self.assertIsNone(self.db.execute('SELECT acknowledged_at FROM gap_ledger').fetchone()[0])
        self.assertIsNone(self.db.execute('SELECT cursor_tick FROM adapter_state').fetchone()[0])
        self.assertEqual(self.db.execute('SELECT path FROM staged_containers').fetchone()[0], str(stage))
        self.assertTrue(stage.is_file())

    def test_any_source_with_required_parts_can_acknowledge_absence_while_blocked(self):
        self.adapters.reconcile_required('github', ('a', 'b'), START)
        self.adapters.stage_members('github', 'a', [], START)
        self.assertEqual(self.adapters.commit_staged('github', 'a', START), 'COMPLETE')
        self.adapters.retry('github', 'b', START, 'PARTIAL')
        self.adapters.gap('github', START, 'member lost')
        self.db.execute("INSERT INTO manifest_members VALUES ('github','a','old','digest')")
        self.adapters.stage_members('github', 'a', [], LATER)
        self.assertEqual(self.adapters.rebaseline('github', LATER), 'absence')
        self.assertEqual(json.loads(self.store.get_meta('ack_absent:github:a')), ['old'])
        self.assertIsNone(self.db.execute("SELECT acknowledged_at FROM gap_ledger WHERE source='github'").fetchone()[0])

    def test_debian_can_acknowledge_absence_while_coverage_is_blocked(self):
        self.db.execute("INSERT INTO manifest_members VALUES ('debian','a','old','digest')")
        self.adapters.stage_members('debian', 'a', [], LATER)
        self.assertEqual(self.adapters.rebaseline('debian', LATER), 'absence')
        self.assertEqual(json.loads(self.store.get_meta('ack_absent:debian:a')), ['old'])
        self.assertIsNone(self.db.execute('SELECT acknowledged_at FROM gap_ledger').fetchone()[0])
        self.assertEqual(tuple(self.db.execute(
            'SELECT cursor_tick,cursor_digest,cutoff,rebaselined_at FROM adapter_state').fetchone()),
            (None, None, START, None))
        self.assertEqual(self.db.execute('SELECT fetched_at FROM manifests').fetchone()[0], START)
