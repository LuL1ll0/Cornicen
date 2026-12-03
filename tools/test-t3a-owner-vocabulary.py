"""script-purpose: Check that fixed watch-list verdict text does not expand public vocabulary.
script-class: harness
script-trigger: Direct unittest invocation.
script-tests: none: this file is the harness.

Read Cornicen source and compare its generated vocabulary to the checked-in file.
Writes nothing. Unittest exits 0 on success, 1 on failure, or 2 on invalid arguments.
"""

import unittest

from gen_vocabulary import ROOT, generate


class WatchlistOwnerVocabularyTests(unittest.TestCase):
    def test_owner_details_and_proof_do_not_expand_public_diagnostics(self):
        generated = generate()
        self.assertEqual(generated, (ROOT / 'src/cornicen/vocabulary.py').read_text())
        for word in ('_validateddocument', 'health_episode:watchlist', 'last_error:watchlist',
                     'watch-list', 'work'):
            self.assertNotIn(f"    '{word}',\n", generated)


if __name__ == '__main__':
    unittest.main()
