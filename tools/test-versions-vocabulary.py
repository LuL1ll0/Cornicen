"""script-purpose: Verify that versions file literals stay outside the generated vocabulary.
script-class: harness
script-trigger: Manual verification of vocabulary generation.
script-tests: tests/test_versionsfile.py

Reads an invented source tree in a temporary directory. Writes temporary
fixtures only. Unittest exits 0 on success or 1 on failure.
"""

from pathlib import Path
import tempfile
import unittest

from gen_vocabulary import generate


class VersionsVocabularyTests(unittest.TestCase):
    def test_versions_protocol_is_excluded(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'src' / 'cornicen'
            source.mkdir(parents=True)
            baseline = generate(root)
            (source / 'versionsfile.py').write_text("MESSAGE = 'exampleprivateword'\n")
            self.assertEqual(generate(root), baseline)


if __name__ == '__main__':
    unittest.main()
