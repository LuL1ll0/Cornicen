"""script-purpose: Check that structured audit output leaves the generic wordlist frozen.
script-class: harness
script-trigger: Manual verification of vocabulary generation.
script-tests: tests/test_unknown_digest_outputs.py, tests/test_cvelist_gap.py

Read the generated vocabulary and exercise the diagnostic boundary using local fixtures.
Writes only transient offline test data. Exit 0 on success or 1 on test failure.
Run with PYTHONPATH=src:. python3 tools/test-gen-vocabulary.py.
"""

import unittest

from gen_vocabulary import ROOT, generate


class GenerationTests(unittest.TestCase):
    def test_fetch_labels_do_not_expand_generic_vocabulary(self):
        vocabulary = generate().splitlines()
        for word in ('attempt', 'end-of-day', 'lookup', '_fetchstep'):
            with self.subTest(word=word):
                self.assertNotIn(f'    {word!r},', vocabulary)

    def test_generated_vocabulary_matches_checked_in_bytes(self):
        target = ROOT / 'src/cornicen/vocabulary.py'
        self.assertEqual(generate().encode('utf-8'), target.read_bytes())


if __name__ == '__main__':
    names = [
        'tests.test_unknown_digest_outputs.UnknownPrivacyTests.test_T12_vocabulary_and_redaction_are_unchanged',
        'tests.test_cvelist_gap.GapTests.test_t18_privacy_never_uses_free_text_detail',
    ]
    suite = unittest.defaultTestLoader.loadTestsFromNames(names)
    suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(GenerationTests))
    raise SystemExit(not unittest.TextTestRunner().run(suite).wasSuccessful())
