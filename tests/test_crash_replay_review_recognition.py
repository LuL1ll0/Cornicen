from pathlib import Path
import re
import traceback
import unittest
from unittest.mock import patch

from tests.replay_v11 import crash_replay
from tests.replay_v11.fixture_adapter import ValidationBackend

from tests.crash_replay_review_support import HARNESS, LEGACY_HARNESS, ROOT, load_harness, replace, run_all


ADAPTER = 'src/cornicen/adapterstore.py'
GITHUB_HOLD = ('src/cornicen/sources/github_advisories.py', 'set_hold', 1)


def fictional_transaction(store):
    with store.transaction() as db:
        db.execute('SELECT 1').fetchone()


class FictionalStop(BaseException):
    pass


class RecognitionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.before = load_harness('fictional_legacy_recognition', ROOT / LEGACY_HARNESS)

    def test_whitespace_reason_is_rejected(self):
        changed = crash_replay.SKIPPED_SITES | {GITHUB_HOLD: (('github',), ' \t ')}
        with patch.object(crash_replay, 'SKIPPED_SITES', changed):
            with self.assertRaisesRegex(AssertionError, r'set_hold.*empty skip reason'):
                run_all(crash_replay)

    def test_duplicate_skip_key_is_rejected(self):
        entry = f'    ({GITHUB_HOLD!r}, (("github",), "Fictional duplicate")),\n'
        self.assert_duplicate_rejected('SKIPPED_SITES', entry, 'set_hold')

    def test_duplicate_count_key_is_rejected(self):
        entry = f'    ({(ADAPTER, "ensure")!r}, 900),\n'
        self.assert_duplicate_rejected('SITE_COUNTS', entry, 'ensure')

    def assert_duplicate_rejected(self, name, entry, function):
        path = ROOT / HARNESS
        opener = f"{name} = unique_entries('{name}', (\n"
        source = replace(path.read_text(), opener, opener + entry)
        with self.assertRaisesRegex(AssertionError, rf'(?is)duplicate.*{function}|{function}.*duplicate'):
            module = load_harness('fictional_duplicate', path, source)
            run_all(module)

    def test_missing_skip_family_is_rejected(self):
        changed = crash_replay.SKIPPED_SITES | {GITHUB_HOLD: (('foundation',), 'Fictional reason')}
        with patch.object(crash_replay, 'SKIPPED_SITES', changed):
            with self.assertRaisesRegex(AssertionError, r'github_.*set_hold.*unrecognised skip in github'):
                run_all(crash_replay)

    def test_extra_skip_family_is_rejected(self):
        changed = crash_replay.SKIPPED_SITES | {GITHUB_HOLD: (('github', 'foundation'), 'Fictional reason')}
        with patch.object(crash_replay, 'SKIPPED_SITES', changed):
            with self.assertRaisesRegex(AssertionError, r'unreached skip entry .*set_hold.*foundation'):
                run_all(crash_replay)

    def test_compensating_per_function_counts_are_rejected(self):
        counts = crash_replay.SITE_COUNTS
        changed = counts | {(ADAPTER, 'ensure'): 2, (ADAPTER, '_process_resources'): 1}
        self.assertEqual(sum(changed.values()), sum(counts.values()))
        with patch.object(crash_replay, 'SITE_COUNTS', changed):
            with self.assertRaisesRegex(AssertionError, r'_process_resources.*expected 1.*observed 2'):
                run_all(crash_replay)

    def test_under_observed_function_is_rejected_at_suite_end(self):
        counts = crash_replay.SITE_COUNTS | {(ADAPTER, 'ensure'): 2}
        with patch.object(crash_replay, 'SITE_COUNTS', counts):
            with self.assertRaisesRegex(AssertionError, r'ensure.*expected 2.*observed 1'):
                run_all(crash_replay)

    def test_other_file_with_known_function_name_is_unrecognised(self):
        self.assert_conflicting_function_is_rejected(crash_replay.SITE_COUNTS)

    def test_count_alone_does_not_classify_other_files_function(self):
        file = str(Path(__file__).resolve().relative_to(ROOT))
        counts = crash_replay.SITE_COUNTS | {(file, 'commit_advisory'): 1}
        self.assert_conflicting_function_is_rejected(counts)

    def assert_conflicting_function_is_rejected(self, counts):
        def commit_advisory(store):
            with store.transaction():
                pass

        action = ValidationBackend.action

        def action_with_commit(backend, row):
            if 'cycle' in row:
                commit_advisory(backend.store)
            return action(backend, row)

        with patch.object(ValidationBackend, 'action', action_with_commit):
            legacy = self.before.run('boundary')
            filename = Path(__file__).name
            self.assertTrue(any(point.startswith(f'record:{filename}/commit_advisory/')
                                for point in legacy.points))
            with patch.object(crash_replay, 'SITE_COUNTS', counts):
                with self.assertRaisesRegex(AssertionError, rf'boundary.*{re.escape(filename)}/commit_advisory'):
                    crash_replay.run('boundary')

    def test_recognition_and_ordinary_scenario_errors_both_surface(self):
        self.assert_scenario_errors(RuntimeError)

    def test_recognition_and_terminal_scenario_errors_both_surface(self):
        self.assert_scenario_errors(FictionalStop)

    def assert_scenario_errors(self, error_type):
        action = ValidationBackend.action
        message = 'fictional scenario stopped'

        def failing_action(backend, row):
            if 'cycle' in row:
                fictional_transaction(backend.store)
                raise error_type(message)
            return action(backend, row)

        with patch.object(ValidationBackend, 'action', failing_action):
            with self.assertRaisesRegex(error_type, message):
                self.before.run('boundary')
            with self.assertRaises((AssertionError, error_type)) as failure:
                crash_replay.run('boundary')
        messages = []
        error = failure.exception
        while error is not None:
            messages.append(str(error))
            error = error.__cause__ or error.__context__
        self.assertIn(message, '\n'.join(messages))
        self.assertRegex('\n'.join(messages), r'boundary.*fictional_transaction')
        rendered = ''.join(traceback.format_exception(failure.exception))
        self.assertIn(f'{error_type.__name__}: {message}', rendered)
        self.assertRegex(rendered, r'boundary.*fictional_transaction')

    def test_transaction_in_interrupted_action_retry_is_recognised(self):
        before, legacy_error = self.run_interrupted_action(self.before)
        self.assertIsNone(legacy_error)
        self.assertTrue(before.crashed)
        _, error = self.run_interrupted_action(crash_replay)
        self.assertIsNotNone(error, 'The transaction ran when retrying the action and passed recognition')
        self.assertRegex(str(error), r'boundary.*fictional_transaction')

    def run_interrupted_action(self, module):
        action = ValidationBackend.action
        interrupted = []
        retried = []

        def action_with_retry_commit(backend, row):
            if interrupted and row is interrupted[-1]:
                fictional_transaction(backend.store)
                retried.append(row['t'])
            try:
                return action(backend, row)
            except module.Crash:
                interrupted.append(row)
                raise

        result, failure = None, None
        with patch.object(ValidationBackend, 'action', action_with_retry_commit):
            try:
                result = module.run('boundary', 0)
            except AssertionError as error:
                failure = error
        self.assertEqual(len(retried), 1)
        return result, failure

    def test_all_skip_reasons_explain_the_skip(self):
        self.assertEqual([site for site, (_, reason) in crash_replay.SKIPPED_SITES.items()
                          if not reason.strip()], [], 'Give every skip a non-whitespace reason')
