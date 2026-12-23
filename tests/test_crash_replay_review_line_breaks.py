import os
from pathlib import Path
import unittest

from tests.crash_replay_review_support import (HARNESS, RECOGNITION, RECOGNITION_COUNT,
                                              child, replace, scratch_tree, test_count)


# One altered physical line per run. Completeness-only edits are exercised by
# the recognition module, which is the entry point that calls run_all().
BREAKS = (
    ('allow whitespace reasons', '            if not reason.strip():', '            if not reason:'),
    ('allow empty reasons', '            if not reason.strip():', '            if False:'),
    ('lose the repository-relative path',
     '    return str(path.relative_to(root) if path.is_relative_to(root) else path)',
     '    return path.name'),
    ('ignore call order within functions',
     '    ordinals = {(start + line - 1, column + indents[line - 1]): ordinal',
     '    ordinals = {(start + line - 1, column + indents[line - 1]): 1'),
    ('stop detecting unknown functions',
     "            return f'{label}: unrecognised transaction site'", '            return None'),
    ('collapse distinct bytecode positions', '        sites.add((code, frame.f_lasti))',
     '        sites.add(code)'),
    ('stop checking extra sites during a run', '        if len(sites) > expected:', '        if False:'),
    ('skip validation for absent families', '            if family not in families:', '            if not families:'),
    ('accept an unlisted skip if counts match', '            if family not in families:', '            if False:'),
    ('stop recording reached skip families', '            self.skips.add((skip, family))',
     '            pass'),
    ('accept site-count entries with zero visits',
     "                errors.append(f'unreached site-count entry {label}')", '                pass'),
    ('accept a nonzero shortfall in the site count', '            elif observed != expected:',
     '            elif observed > expected:'),
    ('accept skip entries with empty family lists',
     "                errors.append(f'unreached skip entry {file}/{function} #{ordinal} (no families)')",
     '                pass'),
    ('ignore absent skip families if some family visited', '                if (key, family) not in self.skips:',
     '                if not any(site == key for site, _ in self.skips):'),
    ('accept skip entries with zero visits', '                if (key, family) not in self.skips:',
     '                if False:'),
    ('skip the Debian settlement replay', "    run('debian_exports', staged[1], inventory=inventory)",
     '    pass'),
    ('interrupt the first Debian stage instead of the second',
     "    run('debian_exports', staged[1], inventory=inventory)",
     "    run('debian_exports', staged[0], inventory=inventory)"),
    ('skip the combined inventory check', '    inventory.check_complete()', '    pass'),
    ('use the foundation family for every scenario', "        ('msrc', msrc), ('github', github)) if matches), 'foundation')",
     "        ('msrc', msrc), ('github', github)) if False), 'foundation')"),
    ('discard the passed-in shared inventory', '    if inventory is None:', '    if True:'),
    ('create crash points at skipped sites', '        if not active or kind is None:',
     '        if not active:'),
    ('invert the Synology engine classification',
     "            adapter or (engine and function in ('_evaluate', '_flush'))",
     "            adapter or (engine and function not in ('_evaluate', '_flush'))"),
    ('observe only sites already given a crash kind', '        if recognising:',
     '        if recognising and kind is not None:'),
    ('disable transaction observation', '            error = inventory.observe(name, family, frame, kind)',
     '            error = None'),
    ('leave injection enabled at rejected sites', '                kind = None\n        if kind',
     '                pass\n        if kind'),
    ('lose recognition errors when an action fails', '        if recognition_errors:', '        if False:'),
    ('hide the scenario error from the traceback',
     "                raise AssertionError('\\n'.join([*sorted(recognition_errors), str(error)])) from error",
     "                raise AssertionError('\\n'.join(sorted(recognition_errors))) from None"),
    ('lose recognition errors when the action succeeds', '    if recognition_errors:\n        raise',
     '    if False:\n        raise'),
    ('overstate a live site count', "    (('src/cornicen/adapterstore.py', 'ensure'), 1),",
     "    (('src/cornicen/adapterstore.py', 'ensure'), 2),"),
    ('understate a live site count', "    (('src/cornicen/adapterstore.py', 'dispatch'), 2),",
     "    (('src/cornicen/adapterstore.py', 'dispatch'), 1),"),
    ('replace a live skip family with another family',
     "     (('github',), 'persist rate-limit hold; not yet crashed')),",
     "     (('foundation',), 'persist rate-limit hold; not yet crashed')),"),
    ('replace a live skip reason with spaces',
     "     (('github',), 'persist rate-limit hold; not yet crashed')),",
     "     (('github',), '   ')),"),
)

REVIEW_CLASS = 'tests.test_crash_replay_review_recognition.RecognitionTests'
RECOGNITION_CLASS = f'{RECOGNITION}.CrashReplayRecognitionTests'
REGRESSION_CHECKS = {
    'allow whitespace reasons': f'{REVIEW_CLASS}.test_whitespace_reason_is_rejected',
    'skip validation for absent families': f'{REVIEW_CLASS}.test_missing_skip_family_is_rejected',
    'accept an unlisted skip if counts match':
        f'{RECOGNITION_CLASS}.test_unlisted_skip_is_rejected_when_site_count_matches',
    'accept a nonzero shortfall in the site count':
        f'{REVIEW_CLASS}.test_under_observed_function_is_rejected_at_suite_end',
    'accept skip entries with empty family lists':
        f'{RECOGNITION_CLASS}.test_skip_entry_with_empty_family_list_is_rejected',
    'ignore absent skip families if some family visited':
        f'{REVIEW_CLASS}.test_extra_skip_family_is_rejected',
    'interrupt the first Debian stage instead of the second':
        f'{RECOGNITION_CLASS}.test_inventory_interrupts_the_second_debian_stage',
    'leave injection enabled at rejected sites':
        f'{RECOGNITION_CLASS}.test_rejected_site_does_not_inject_a_crash',
    'lose recognition errors when an action fails':
        f'{REVIEW_CLASS}.test_recognition_and_terminal_scenario_errors_both_surface',
    'hide the scenario error from the traceback':
        f'{REVIEW_CLASS}.test_recognition_and_ordinary_scenario_errors_both_surface',
}
REVIEW_CHECKS = tuple(test for test in REGRESSION_CHECKS.values() if test.startswith(REVIEW_CLASS))

EXISTING_CONTROLS = (
    'tests.test_task1_b2.B2Tests.test_unjournaled_charge_detected',
    'tests.test_task4_b2.Task4B2Tests.test_debian_zero_retry_attempts_rejected',
)


class LineBreakTests(unittest.TestCase):
    def assert_controls_pass(self, tree):
        control = child(tree, '-m', 'unittest', *REVIEW_CHECKS, RECOGNITION)
        self.assertEqual(control.returncode, 0, control.stdout)
        self.assertEqual(test_count(control), RECOGNITION_COUNT + len(REVIEW_CHECKS))
        control = child(tree, '-m', 'unittest', *EXISTING_CONTROLS)
        self.assertEqual(control.returncode, 0, control.stdout)
        self.assertEqual(test_count(control), len(EXISTING_CONTROLS))

    def test_unmodified_harness_passes_regression_controls(self):
        with scratch_tree() as scratch:
            self.assert_controls_pass(Path(scratch))

    @unittest.skipUnless(os.environ.get('CORNICEN_SCALE') == '1', 'opt-in scale')
    def test_added_lines_have_effective_regression_checks(self):
        with scratch_tree() as scratch:
            tree = Path(scratch)
            harness_file = tree / HARNESS
            source = harness_file.read_text()
            self.assert_controls_pass(tree)
            for name, before, after in BREAKS:
                line = source[:source.index(before)].count('\n') + 1
                with self.subTest(line=line, breakage=name):
                    modified = replace(source, before, after)
                    self.assertEqual(sum(a != b for a, b in zip(source.splitlines(), modified.splitlines())), 1)
                    harness_file.write_text(modified)
                    focused = REGRESSION_CHECKS.get(name)
                    checks = (focused,) if focused else (RECOGNITION,)
                    recognition = child(tree, '-m', 'unittest', *checks)
                    existing = child(tree, '-m', 'unittest', *EXISTING_CONTROLS)
                    print(f'{HARNESS}:{line} {name}: recognition {test_count(recognition)} '
                          f'tests, exit {recognition.returncode}; existing controls {test_count(existing)} '
                          f'tests, exit {existing.returncode}', flush=True)
                    self.assertIn(existing.returncode, (0, 1), existing.stdout)
                    self.assertEqual(recognition.returncode, 1, f'Recognition accepted: {name}')
