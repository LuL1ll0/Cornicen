from pathlib import Path
import unittest

from tests.crash_replay_review_support import (EXISTING, HARNESS, LEGACY_HARNESS,
                                              RECOGNITION, RECOGNITION_COUNT,
                                              child, replace, scratch_tree, test_count)


ADAPTER = Path('src/cornicen/adapterstore.py')
ENGINE = Path('src/cornicen/engine.py')
STORE = Path('src/cornicen/store.py')
ENSURE = '    def ensure(self, source, tick):\n'
ISOLATED = '    def _isolated(self, source, record, action, *, key=None):\n'
RESTORE = '    def restore_health(self,source,tick):\n'
BODY = ('from pathlib import Path\n'
        'Path("fictional-commit-ran").touch()\n'
        'db.execute("SELECT 1").fetchone()\n')


def transaction(store, spaces):
    pad = ' ' * spaces
    return (f'{pad}with {store}.transaction() as db:\n'
            + ''.join(f'{pad}    {line}\n' for line in BODY.splitlines()))


def edit(tree, path, before, after):
    file = tree / path
    file.write_text(replace(file.read_text(), before, after))


def helper(tree, path, signature, call):
    addition = '\ndef _fictional_commit(store):\n' + transaction('store', 4)
    file = tree / path
    file.write_text(file.read_text() + addition)
    edit(tree, path, signature, signature + call)


class ProductTransactionTests(unittest.TestCase):
    def setUp(self):
        scratch = scratch_tree()
        self.addCleanup(scratch.cleanup)
        self.tree = Path(scratch.name)

    def probe(self, scenario, crash=None):
        tree = self.tree
        harness_file = tree / HARNESS
        current = harness_file.read_text()
        args = ('-c', 'from tests.replay_v11 import crash_replay; '
                f'crash_replay.run({scenario!r}, {crash!r})')
        marker = tree / 'fictional-commit-ran'
        try:
            harness_file.write_text((tree / LEGACY_HARNESS).read_text())
            before = child(tree, *args)
            self.assertEqual(before.returncode, 0, before.stdout)
            self.assertTrue(marker.exists(), f'Before: {scenario} never ran the added transaction')
            marker.unlink()
        finally:
            harness_file.write_text(current)
        probe = child(tree, *args)
        self.assertTrue(marker.exists(), f'Current: {scenario} never ran the added transaction\n{probe.stdout}')
        marker.unlink()
        return probe

    def check_existing(self, scenario, site, *additional_tests):
        probe = self.probe(scenario)
        result = child(self.tree, '-m', 'unittest', '-f', *additional_tests, *EXISTING)
        self.assertIn(result.returncode, (0, 1), result.stdout)
        print(f'{self._testMethodName}: before accepted; current probe exit {probe.returncode}; '
              f'suite {test_count(result)} tests, exit {result.returncode}; '
              f'commit executed in suite: {(self.tree / "fictional-commit-ran").exists()}', flush=True)
        self.assertEqual(probe.returncode, 1, probe.stdout)
        self.assertRegex(probe.stdout, rf'{scenario}: .*{site}.*(?:unrecognised|observed)')
        self.assertEqual(result.returncode, 1, 'The test suite accepted the extra transaction')
        self.assertRegex(result.stdout, rf'{site}.*(?:unrecognised|observed)')

    def test_new_function_in_known_file(self):
        helper(self.tree, ADAPTER, ENSURE, '        _fictional_commit(self.store)\n')
        self.check_existing('boundary', '_fictional_commit')

    def test_new_file(self):
        (self.tree / 'src/cornicen/fictional_commit.py').write_text(
            'def write_fictional_commit(store):\n' + transaction('store', 4))
        edit(self.tree, ADAPTER, ENSURE, ENSURE +
             '        from cornicen.fictional_commit import write_fictional_commit\n'
             '        write_fictional_commit(self.store)\n')
        self.check_existing('boundary', 'fictional_commit.py/write_fictional_commit')

    def test_second_transaction_in_skipped_function(self):
        validation = '        v.source_id(source)\n        with self.store.transaction():\n'
        edit(self.tree, ADAPTER, validation, '        v.source_id(source)\n' +
             transaction('self.store', 8) + '        with self.store.transaction():\n')
        self.check_existing('boundary', 'adapterstore.py/ensure')

    def test_second_transaction_in_crashed_function(self):
        edit(self.tree, ENGINE, ISOLATED, ISOLATED + transaction('self.store', 8))
        self.check_existing('aggregate', 'engine.py/_isolated')

    def test_move_transaction_to_another_function(self):
        ensure = (ENSURE + '        v.source_id(source)\n'
                  '        with self.store.transaction():\n'
                  "            self.db.execute('INSERT OR IGNORE INTO adapter_state(source,cutoff) VALUES (?,?)', (source,tick))\n")
        edit(self.tree, ADAPTER, ensure, ENSURE + '        v.source_id(source)\n'
             '        self._fictional_ensure(source, tick)\n\n'
             '    def _fictional_ensure(self, source, tick):\n' +
             transaction('self.store', 8).replace('            db.execute("SELECT 1").fetchone()\n',
                                                   ensure.splitlines(keepends=True)[-1]))
        self.check_existing('boundary', 'adapterstore.py/_fictional_ensure')

    def test_single_family_timeline(self):
        helper(self.tree, ADAPTER, RESTORE,
               "        if source == 'msrc' and tick == '2026-11-03T09:00:00Z':\n"
               '            _fictional_commit(self.store)\n')
        self.check_existing(
            'csaf_inventory', 'adapterstore.py/_fictional_commit',
            f'{RECOGNITION}.CrashReplayRecognitionTests.test_additional_adapter_timelines_through_crash_wrapper')

    def test_only_on_adapter_error_retry(self):
        signature = ('    def retry(self,source,resource,tick,error,*,retry_after=None,'
                     'rate_reset=None,rate_limited=False):\n')
        helper(self.tree, ADAPTER, signature,
               "        if source == 'fixture_a':\n"
               '            _fictional_commit(self.store)\n')
        self.check_existing('boundary', 'adapterstore.py/_fictional_commit')

    def test_nested_transaction(self):
        original = ENSURE + '        v.source_id(source)\n        with self.store.transaction():\n'
        edit(self.tree, ADAPTER, original, original + transaction('self.store', 12))
        self.check_existing('boundary', 'adapterstore.py/ensure')

    def test_helper_called_from_two_known_functions(self):
        helper(self.tree, ADAPTER, ENSURE, '        _fictional_commit(self.store)\n')
        edit(self.tree, ADAPTER, RESTORE, RESTORE + '        _fictional_commit(self.store)\n')
        self.check_existing('boundary', 'adapterstore.py/_fictional_commit')

    def test_reopen_initialization_stays_outside_injection(self):
        helper(self.tree, STORE, '    def migrate(self):\n',
               '        if self.connection.execute(\n'
               '            "SELECT 1 FROM sqlite_schema WHERE name=\'meta\'").fetchone():\n'
               '            _fictional_commit(self)\n')
        probe = self.probe('boundary', crash=0)
        self.assertEqual(probe.returncode, 0, probe.stdout)

    def test_two_transaction_calls_on_one_line_need_two_skip_entries(self):
        original = ENSURE + '        v.source_id(source)\n        with self.store.transaction():\n'
        edit(self.tree, ADAPTER, original, original.rstrip()[:-1] + ', self.store.transaction():\n')
        script = '''from tests.replay_v11 import crash_replay as r
key = ('src/cornicen/adapterstore.py', 'ensure')
r.SITE_COUNTS[key] = 2
r.SKIPPED_SITES[(*key, 2)] = r.SKIPPED_SITES.pop((*key, 1))
r.run_all()
'''
        result = child(self.tree, '-c', script)
        self.assertEqual(result.returncode, 1, 'Both transactions were accepted under skip entry #2')
        self.assertRegex(result.stdout, r'ensure.*unrecognised skip')

    def test_line_shifts_keep_recognition_and_the_point_pin(self):
        for path, anchor in ((ADAPTER, ENSURE), (ENGINE, ISOLATED)):
            edit(self.tree, path, anchor, '\n\n\n' + anchor)
        result = child(self.tree, '-m', 'unittest', RECOGNITION)
        self.assertEqual(test_count(result), RECOGNITION_COUNT)
        self.assertEqual(result.returncode, 0, result.stdout)
