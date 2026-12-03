"""script-purpose: Check that Part A diagnostics preserve the generic vocabulary.
script-class: harness
script-trigger: Manual verification after changing structured diagnostic text.
script-tests: tests/test_kev_triage_line.py, tests/test_unknown_digest_outputs.py

Read Cornicen source and the frozen vocabulary fixtures.
Test fixtures may write temporary data. Exit 0 on success, 1 on test failure.
Run with PYTHONPATH=src:. python3 tools/test-t3a-vocabulary.py.
"""

import unittest


if __name__ == '__main__':
    names = [
        'tests.test_kev_triage_line.KevTriageLineTests.test_vocabulary_exemption',
        'tests.test_unknown_digest_outputs.UnknownPrivacyTests.test_T12_vocabulary_and_redaction_are_unchanged',
    ]
    suite = unittest.defaultTestLoader.loadTestsFromNames(names)
    raise SystemExit(not unittest.TextTestRunner().run(suite).wasSuccessful())
