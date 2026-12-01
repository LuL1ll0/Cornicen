"""Offline acceptance tests for drafting watches from fictional package inventories."""

from contextlib import ExitStack, chdir, redirect_stderr, redirect_stdout
import builtins
import io
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import tomllib
import unittest
from unittest.mock import patch

from cornicen import cli, importer
from cornicen.applicability import matching_entries, resolve
from cornicen.identity import AliasMap
from cornicen.store import Store
from cornicen.watchlist import load_document_text
from tools.gen_vocabulary import generate

FIXTURES = Path(__file__).parent / 'fixtures' / 'watch_import'
PYPI_ROOT = 'https://pypi.org'
LEGACY_ROOT = 'https://pypi.python.org'
RED_HAT = 'https://access.redhat.com/downloads/content/package-browser'


def invoke(*args):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            code = cli.main(list(map(str, args)))
        except SystemExit as error:
            code = error.code
    return code, out.getvalue(), err.getvalue()


def cna(entry):
    return {'containers': {'cna': {'affected': [entry]}}}


class WatchImportTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enter_tempdir())
        self.input = self.root / 'example-inventory'
        self.output = self.root / 'example-draft'

    def enter_tempdir(self):
        directory = tempfile.TemporaryDirectory(dir='.')
        self.addCleanup(directory.cleanup)
        return directory.name

    def run_import(self, fmt='pip'):
        return invoke('watch', 'import', '--format', fmt, '--out', self.output, self.input)

    def draft(self, text, fmt='pip'):
        self.input.write_bytes(text.encode())
        code, counts, err = self.run_import(fmt)
        self.assertEqual((code, err), (0, ''), counts)
        return self.output.read_text(), counts.strip()

    def test_wi_1_golden_files(self):
        for label in ('pip', 'rpm', 'dpkg', 'mixed'):
            with self.subTest(label=label):
                data = (FIXTURES / f'{label}.txt').read_bytes()
                self.input.write_bytes(data)
                code, counts, err = self.run_import('pip' if label == 'mixed' else label)
                self.assertEqual((code, err), (0, ''), counts)
                published = self.output.read_bytes()
                self.assertEqual(published, (FIXTURES / f'{label}.toml').read_bytes())
                text = published.decode()
                lines = data.decode('utf-8-sig').split('\n')
                items = [n for n, line in enumerate(lines, 1)
                         if line.strip(' \t\r') and not line.lstrip(' \t').startswith('#')]
                markers = re.findall(r'^# line (\d+): (?:watch |stub: )', text, re.M)
                self.assertCountEqual(map(int, markers), items)
                document = tomllib.loads(text)
                self.assertLessEqual(document.keys(), {'watch'})
                for watch in document.get('watch', []):
                    self.assertEqual(set(watch), {'id', 'name', 'version', 'scheme', 'package'})
                self.output.unlink()
        self.assertEqual(importer.comment('\ud800'), r'\uD800')

    def test_wi_2_matching(self):
        text, _ = self.draft('Fictional_Lib==93.4')
        (watch,), _ = load_document_text(text)
        aliases = AliasMap.load()
        paths = ('Fictional_Lib', 'fictional_lib', 'fictional-lib')
        roots = [PYPI_ROOT, LEGACY_ROOT, *(f'{PYPI_ROOT}/project/{p}' for p in paths)]
        self.assertEqual(len(watch.package), 10)
        for root in roots:
            for slash in ('', '/'):
                for name in ('Fictional_Lib', 'fictional-lib'):
                    row = dict(collectionURL=root + slash, packageName=name)
                    self.assertEqual(matching_entries(cna(row), watch, aliases, packages=True),
                                     ('package', [row]))
        for root, name in [(PYPI_ROOT, 'fictional.lib'),
                           (LEGACY_ROOT + '/project/Fictional_Lib', 'fictional-lib'),
                           *((PYPI_ROOT + '/project/' + part, 'fictional-lib') for part in
                             ('FICTIONAL_LIB', 'fictional.lib', 'fictional%2Dlib', 'otherpkg',
                              'fictional-lib?x', 'fictional-lib#x')),
                           ('https://example.invalid', 'fictional-lib')]:
            row = dict(collectionURL=root, packageName=name)
            self.assertEqual(matching_entries(cna(row), watch, aliases, packages=True), (None, []))

    def test_wi_3_accounting_and_grouping(self):
        long_name = 'a' + '-' * 198 + 'b'
        text, counts = self.draft('Fictional_Lib==93.4\nfictional-lib==98.1\n'
                                  'ExamplePkg==93.4\nexamplepkg==93.4\na' + '_' * 199 +
                                  'b==93.4\n' + long_name + '==98.1\n' +
                                  '\n' * 99993 + 'example-last==93.4')
        self.assertEqual(counts, 'items 7, watches 4, stubs 3')
        watches, _ = load_document_text(text)
        self.assertEqual([w.name for w in watches],
                         ['Fictional_Lib', 'ExamplePkg', long_name, 'example-last'])
        self.assertEqual(len(watches[2].id), 64)
        self.assertEqual(watches[-1].id, 'pip-100000-example-last')
        for marker in ('2: stub: another version of the package on line 1',
                       '4: stub: same package and version as line 3',
                       '5: stub: cannot be written as a watch'):
            self.assertIn('# line ' + marker + '\n', text)

    def test_wi_4_staging_name_never_equals_destination(self):
        from cornicen.maintenance import publish
        draws = iter(['example0', 'example1'])
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / '.example0.staging'
            with patch('tempfile._get_candidate_names', return_value=draws):
                publish(output, lambda path: path.write_text('draft\n'))
            self.assertEqual(output.read_text(), 'draft\n')
            self.assertEqual(sorted(p.name for p in Path(folder).iterdir()), ['.example0.staging'])

    def test_wi_4_publication(self):
        self.input.write_text('examplepkg==93.4')
        self.output.write_bytes(b'existing')
        self.assertEqual(self.run_import()[0], 1)
        self.assertEqual(self.output.read_bytes(), b'existing')
        self.output.unlink()
        self.output.symlink_to('missing-example-target')
        self.assertEqual(self.run_import()[0], 1)
        self.assertEqual(os.readlink(self.output), 'missing-example-target')
        self.output.unlink()
        link = os.link

        def race(source, destination):
            self.output.write_bytes(b'other writer')
            link(source, destination)

        with patch('cornicen.maintenance.os.link', side_effect=race):
            self.assertEqual(self.run_import()[0], 1)
        self.assertEqual(self.output.read_bytes(), b'other writer')
        self.assertEqual(set(self.root.iterdir()), {self.input, self.output})
        self.output.unlink()
        with patch.object(importer, 'render', side_effect=RuntimeError):
            self.assertEqual(self.run_import()[0], 1)
        self.assertEqual(set(self.root.iterdir()), {self.input})
        original_mask = os.umask(0o200)
        try:
            self.assertEqual(self.run_import()[0], 0)
            self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o600)
        finally:
            os.umask(original_mask)

    def test_wi_4_long_destination_name(self):
        # The staging name embeds the destination name (shared with db backup),
        # so a name this long still fits; ~230+ characters is the documented limit.
        self.output = self.root / ('x' * 200)
        self.output.touch()
        self.output.unlink()
        _, counts = self.draft('examplepkg==93.4')
        self.assertEqual(counts, 'items 1, watches 1, stubs 0')

    def test_wi_5_isolation(self):
        self.input = self.input.absolute()
        self.output = self.output.absolute()
        (self.root / 'other.txt').write_text('fictional-include==98.1')
        for fmt in ('pip', 'rpm', 'dpkg'):
            self.input.write_bytes((FIXTURES / f'{fmt}.txt').read_bytes())
            opened = set()
            def trace(original):
                def track(path, *args, **kwargs):
                    opened.add(Path(path).absolute())
                    return original(path, *args, **kwargs)
                return track

            with chdir(self.root), ExitStack() as stack:
                for target in ('cornicen.cli.load_config', 'cornicen.cli.Store',
                               'urllib.request.urlopen', 'socket.socket', 'socket.getaddrinfo',
                               'subprocess.Popen', 'os.system', 'sqlite3.connect'):
                    stack.enter_context(patch(target, side_effect=AssertionError(target)))
                for module in (builtins, io, os):
                    stack.enter_context(patch.object(module, 'open', trace(module.open)))
                link = stack.enter_context(patch('cornicen.maintenance.os.link', wraps=os.link))
                code, counts, err = self.run_import(fmt)
            self.assertEqual((code, err), (0, ''), counts)
            source, destination = link.call_args.args
            self.assertEqual(destination, self.output)
            self.assertEqual(source.parent.absolute(), self.root.absolute())
            self.assertTrue(source.name.endswith('.staging'))
            self.assertEqual(opened, {self.input.absolute(), source.absolute()})
            self.output.unlink()

    def test_wi_6_messages(self):
        self.input = self.root / 'ExamplePrivateMarker'
        self.output = self.root / 'FictionalPrivateMarker'
        for data, reason in ((None, 'input file not readable'),
                             (b'#' * (2097152 + 1), 'input exceeds 2 MiB'),
                             (b'ExamplePrivateMarker\xff', 'input is not UTF-8'),
                             (b'ExamplePrivateMarker\0', 'input contains NUL'),
                             (b'ExamplePrivateMarker\n' * 10001, 'input exceeds 10000 items at line 10001')):
            if data is not None:
                self.input.write_bytes(data)
            self.assertEqual(self.run_import(), (1, f'command failed: ValueError: {reason}\n', ''))
        self.input.write_text('ExamplePrivateMarker==93.4\nexamplepkg==FictionalPrivateMarker')
        self.assertEqual(self.run_import(), (0, 'items 2, watches 1, stubs 1\n', ''))
        self.assertEqual(self.run_import(),
                         (1, 'command failed: ValueError: draft destination not writable\n', ''))

        self.output.unlink()
        for corrupted in ('[', ''):
            with self.subTest(corrupted=corrupted), patch.object(importer, 'render', return_value=corrupted):
                self.assertEqual(self.run_import(),
                                 (1, 'command failed: ValueError: draft validation failed\n', ''))
        self.output = self.root / 'fictional-missing-parent' / self.output.name
        self.assertEqual(self.run_import(),
                         (1, 'command failed: ValueError: draft destination not writable\n', ''))

    def test_wi_7_guard_rejects_renderer_corruption(self):
        self.input.write_text('examplepkg==93.4')
        render = importer.render
        accept = ('\n[[accept]]\ncve="CVE-2099-9999"\nwatch="pip-00001-examplepkg"\n'
                  'reason="fictional reason"\nuntil=2099-01-01\n')
        for corrupt in (lambda s: '', lambda s: s + accept, lambda s: s + '[',
                        lambda s: s.replace('93.4', '98.1')):
            with patch.object(importer, 'render', side_effect=lambda *args: corrupt(render(*args))):
                self.assertEqual(self.run_import(),
                                 (1, 'command failed: ValueError: draft validation failed\n', ''))
            self.assertEqual(set(self.root.iterdir()), {self.input})
        with patch.object(importer, 'load_document_text', side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                importer.import_file('pip', self.input, self.output)
        self.assertFalse(self.output.exists())

    def test_wi_8_caps(self):
        data = b'examplepkg\n' * 10000 + b'#'
        self.input.write_bytes(data.ljust(2097152, b' '))
        self.assertEqual(self.run_import(), (0, 'items 10000, watches 0, stubs 10000\n', ''))
        self.output.unlink()
        for data in (self.input.read_bytes() + b' ', b'examplepkg\n' * 10001):
            self.input.write_bytes(data)
            self.assertEqual(self.run_import()[0], 1)
            self.assertFalse(self.output.exists())

    def test_wi_9_versions(self):
        aliases = AliasMap.load()
        for fmt, line, root, version in [('pip', '==', PYPI_ROOT, '93.4'),
                                         ('rpm', '\t', RED_HAT, '(none):93.4-98.example')]:
            text, _ = self.draft('examplepkg' + line + version, fmt)
            (watch,), _ = load_document_text(text)
            self.assertEqual(watch.version, version)
            row = dict(version=version, status='affected')
            versions = [row]
            if fmt == 'pip':
                versions += [dict(version=v, status='unaffected') for v in ('99.1', '99.1.0')]
            entry = dict(packageName='examplepkg', collectionURL=root, versions=versions)
            def state():
                return resolve(cna(entry), None, watch, aliases, packages=True).state.value
            self.assertEqual(state(), 'affected')
            if fmt == 'rpm':
                row['versionType'] = 'rpm'
                self.assertEqual(state(), 'unknown')
                del row['versionType']
                entry.update(vendor='Example Vendor', product='Example Product')
                self.assertEqual(state(), 'unknown')
            self.output.unlink()

    def test_wi_10_watch_check_filename(self):
        # Captured from the v0.10.3 parser reconstructed without watch import.
        help_text = (
            'usage: cornicen watch check [-h] [--days DAYS] [--file FILE] [--strict]\n'
            '\noptions:\n'
            '  -h, --help   show this help message and exit\n'
            '  --days DAYS\n'
            '  --file FILE\n'
            '  --strict\n'
        )
        error_text = (
            'usage: cornicen [-h] [--config CONFIG]\n'
            '                {run,healthcheck,report,adapter,db,version,status,gap,explain,'
            'outbox,watch,selftest,replay,notify} ...\n'
            'cornicen: error: unrecognized arguments: extra\n'
        )
        # argparse wraps usage lines differently across Python versions (3.11 breaks
        # before "...", 3.13+ does not), so compare the words with whitespace runs
        # collapsed; any added, removed or renamed option still fails.
        def words(result):
            code, out, err = result
            return code, ' '.join(out.split()), ' '.join(err.split())
        with patch.dict(os.environ, {'COLUMNS': '80', 'NO_COLOR': '1'}):
            self.assertEqual(words(invoke('watch', 'check', '--file', 'import', '--help')),
                             words((0, help_text, '')))
            self.assertEqual(words(invoke('watch', 'check', '--file', 'import', 'extra')),
                             words((2, '', error_text)))

    def test_wi_11_vocabulary(self):
        self.assertEqual(generate().encode(), Path('src/cornicen/vocabulary.py').read_bytes())

    def test_wi_12_watch_check_id_guidance(self):
        draft, _ = self.draft('examplepkg==93.4')
        (watch,), _ = load_document_text(draft)
        database = self.root / 'example.db'
        live = self.root / 'live.toml'
        live.write_text(f'[[watch]]\nid="{watch.id}"\nname="Example Package"\n'
                        'match=["examplevendor:examplepkg"]\nversion="93.4"\nscheme="dotted"\n')
        store = Store(str(database))
        try:
            store.migrate()
            store.set_meta('applied_watches', json.dumps(tomllib.loads(live.read_text())['watch']))
            store.connection.execute('INSERT INTO pairs VALUES (?,?,?,?,?,?,?,?,?,?)',
                                     (watch.id, 'CVE-2099-9999', 'affected', 1, 0, 0, 1,
                                      'fictional', 'high', 'example'))
            store.connection.commit()
        finally:
            store.connection.close()
        config = self.root / 'example.toml'
        config.write_text(f'db_path="{database}"\nwatchlist_path="{live}"\n')
        args = ('--config', config, 'watch', 'check', '--file', self.output, '--strict')
        self.assertEqual(invoke(*args),
                         (1, 'watch validation error: watch entry 1: package only watch requires a new id\n', ''))
        self.output.write_text(draft.replace(watch.id, 'fictional-fresh'))
        result = invoke(*args)
        self.assertEqual(result[0], 0, result)
