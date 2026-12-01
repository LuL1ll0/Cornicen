"""script-purpose: Verify installed versions, binding and fixed diagnostics.
script-class: harness
script-trigger: Unittest discovery and make gate.
script-tests: tests/test_versionsfile.py

Reads invented inventory and writes temporary fixtures. Unittest exits 0 on
success or 1 on failure.
"""

from dataclasses import replace
from datetime import UTC, datetime
import errno
import os
from pathlib import Path
import signal
import tempfile
import unittest
from unittest.mock import patch

from cornicen.accept import Accept, state
from cornicen.diagnostics import FixedDiagnostic
from cornicen.public_text import public_text
from cornicen.versions import Scheme
from cornicen.versionsfile import bind_versions, parse_versions, read_versions
from cornicen.watchlist import OsvSelector, WatchlistError, load_watchlist_text


STAMP = '2099-01-02T03:04:05Z'


def declared_watch(watch_id):
    watches = load_watchlist_text(f'''[[watch]]
id = "{watch_id}"
name = "Example package"
product_only = ["{watch_id}"]
version = "93.4"
scheme = "dotted"
eol = true
''')
    return watches[0]


WATCH = declared_watch('examplepkg')


def entry(watch='examplepkg', version='93.4.2', confirmed=STAMP):
    return (f'[[installed]]\nwatch = "{watch}"\nversion = "{version}"\n'
            f'confirmed = {confirmed}\n').encode()


class VersionsFileTests(unittest.TestCase):
    def fixed_error(self, function, *args):
        with self.assertRaises(WatchlistError) as caught:
            function(*args)
        error = caught.exception
        self.assertTrue(error.__suppress_context__)
        self.assertIsNone(error.__cause__)
        for problems in (error.problems, error.public_problems):
            self.assertTrue(problems)
            for problem in problems:
                self.assertIs(type(problem), FixedDiagnostic)
        return error

    def assert_fixed_text(self, error, expected):
        self.assertEqual(str(error), expected)
        self.assertEqual(list(error.public_problems), [expected])
        self.assertEqual(public_text(str(error)), expected)

    def test_valid_entry(self):
        other = replace(WATCH, id='otherexamplepkg')
        parsed = parse_versions(entry())
        binding = bind_versions(parsed, (other, WATCH))
        self.assertEqual(binding.effective, (other, replace(WATCH, version='93.4.2')))
        self.assertEqual(binding.unknown, 0)
        self.assertEqual(binding.matched[WATCH.id].confirmed, datetime(2099, 1, 2, 3, 4, 5, tzinfo=UTC))
        offset = parse_versions(entry(confirmed='2099-01-02T04:04:05+01:00'))
        confirmed = offset.entries[WATCH.id].confirmed
        self.assertEqual(confirmed, datetime(2099, 1, 2, 3, 4, 5, tzinfo=UTC))
        self.assertIs(confirmed.tzinfo, UTC)
        self.assertEqual(parsed, offset)
        with self.assertRaises(TypeError):
            parsed.entries['extra'] = parsed.entries[WATCH.id]
        self.assertEqual(bind_versions(parse_versions(b''), (WATCH,)).effective, (WATCH,))

    def test_rejects(self):
        for data in (b'[unknown]', entry() + b'private = true', b'[[installed]]',
                     entry() + entry('ExamplePkg'), entry('example pkg'), entry('x' * 65),
                     entry(confirmed=STAMP[:-1]), entry(confirmed=f'"{STAMP}"'),
                     entry(confirmed='0001-01-01T00:00:00+23:59'), entry(version=' '),
                     b'\xff', b'[', b'installed = 3', b'installed = [3]'):
            with self.subTest(data=data):
                self.fixed_error(parse_versions, data)
        for version in ('>=93.4', '=93.4.2', '93.4,94', '93..4'):
            with self.subTest(version=version):
                self.fixed_error(bind_versions, parse_versions(entry(version=version)), (WATCH,))
        with patch('cornicen.versionsfile.tomllib.loads', side_effect=RecursionError):
            self.fixed_error(parse_versions, entry())

    def test_trim_preserves_accept_and_spelling(self):
        parsed = parse_versions(entry(version=' 93.4.2 '))
        self.assertEqual(parsed.entries[WATCH.id].version, '93.4.2')
        watch, = bind_versions(parsed, (WATCH,)).effective
        accept = Accept('CVE-2099-12345', WATCH.id, 'example', None, True, '93.4.2', 1)
        self.assertEqual(state(accept, {watch.id: watch}, datetime(2099, 1, 2, tzinfo=UTC), 'UTC'), 'active')
        spelling = parse_versions(entry(version=' v93.4.2 '))
        watch, = bind_versions(spelling, (replace(WATCH, scheme=Scheme.SEMVER),)).effective
        self.assertEqual(watch.version, 'v93.4.2')

    def test_debian_osv_tilde(self):
        watch = replace(WATCH, scheme=Scheme.DEBIAN)
        parsed = parse_versions(entry(version='93.4.2~rc1'))
        self.fixed_error(bind_versions, parsed, (watch,))
        selected = replace(watch, osv=(OsvSelector('Debian', 'examplepkg'),))
        self.assertEqual(bind_versions(parsed, (selected,)).effective[0].version, '93.4.2~rc1')

    def test_unknown_watch_ignored(self):
        parsed = parse_versions(entry('NoSuchWatch'))
        for declared in ((WATCH,), (replace(WATCH, id='nosuchWatch'),), (WATCH,), (replace(WATCH, id='nosuchWatch'),)):
            binding = bind_versions(parsed, declared)
            if declared == (WATCH,):
                self.assertEqual((binding.unknown, binding.matched, binding.effective), (1, {}, declared))
            else:
                self.assertEqual(binding.matched, {'nosuchWatch': parsed.entries['nosuchwatch']})
                self.assertEqual(binding.unknown, 0)
                self.assertEqual(binding.effective, (replace(declared[0], version='93.4.2'),))

    def test_errors_are_fixed_text(self):
        watch = replace(WATCH, id='private-examplepkg')
        data = entry('otherexamplepkg') + entry(watch.id, 'private-example-version')
        error = self.fixed_error(bind_versions, parse_versions(data), (watch,))
        self.assertIn('2', str(error))
        for value in (str(error), *error.public_problems, public_text(str(error))):
            for marker in (watch.id, 'private-example-version', STAMP):
                self.assertNotIn(marker, value)

    def test_parser_fixed_text(self):
        cases = (
            (b'[PRIVATE-MARKER-1', 'Invalid versions file'),
            (entry() + b'PRIVATE-MARKER-2 = true', 'Invalid versions file entry 1'),
            (entry().replace(b'"93.4.2"', b'["PRIVATE-MARKER-3"]'), 'Invalid versions file entry 1'),
        )
        for data, expected in cases:
            with self.subTest(data=data):
                self.assert_fixed_text(self.fixed_error(parse_versions, data), expected)

    def test_path_fixed_text(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory) / 'PRIVATE-MARKER-4'
            parent.mkdir()
            for path in (parent / 'PRIVATE-MARKER-5', parent):
                with self.subTest(path=path):
                    self.assert_fixed_text(self.fixed_error(read_versions, path), 'Cannot read versions file')

    def test_read_rejects_file_growing_after_fstat(self):
        real_open, real_fstat, real_read = os.open, os.fstat, os.read
        calls = []
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'versions.toml'
            limit = 1024 * 1024
            path.write_bytes(b' ' * limit)

            def open_file(name, flags):
                fd = real_open(name, flags)
                calls.append(('open', fd))
                self.assertEqual(name, path)
                self.assertEqual(flags & os.O_ACCMODE, os.O_RDONLY)
                required = os.O_NONBLOCK | os.O_CLOEXEC
                self.assertEqual(flags & required, required)
                return fd

            def stat_file(fd):
                calls.append(('fstat', fd))
                result = real_fstat(fd)
                self.assertEqual(result.st_size, limit)
                with path.open('ab') as stream:
                    stream.write(b' ')
                return result

            def read_file(fd, size):
                calls.append(('read', fd))
                return real_read(fd, size)

            with (patch('os.open', side_effect=open_file),
                  patch('os.fstat', side_effect=stat_file),
                  patch('os.read', side_effect=read_file)):
                error = self.fixed_error(read_versions, path)
            self.assert_fixed_text(error, 'Cannot read versions file')
            self.assertGreaterEqual(len(calls), 3)
            fd = calls[0][1]
            self.assertEqual(calls[:2], [('open', fd), ('fstat', fd)])
            for call in calls[2:]:
                self.assertEqual(call, ('read', fd))
            with self.assertRaises(OSError) as caught:
                real_fstat(fd)
            self.assertEqual(caught.exception.errno, errno.EBADF)

    def test_read_size_boundary(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'versions.toml'
            self.fixed_error(read_versions, path)
            self.fixed_error(read_versions, path.parent)
            data = b' ' * (1024 * 1024)
            path.write_bytes(data)
            self.assertEqual(read_versions(path), data)
            self.assertEqual(parse_versions(data).entries, {})
            path.write_bytes(data + b' ')
            self.fixed_error(read_versions, path)

    def test_read_fifo(self):
        def timed_out(*args):
            self.fail('FIFO read blocked')

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'versions.fifo'
            os.mkfifo(path)
            old_handler = signal.signal(signal.SIGALRM, timed_out)
            try:
                signal.alarm(5)
                self.fixed_error(read_versions, path)
            finally:
                signal.alarm(0)
                signal.signal(signal.SIGALRM, old_handler)

    @unittest.skipIf(os.geteuid() == 0, 'root can read mode 000')
    def test_read_permission_error(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'versions.toml'
            path.touch()
            path.chmod(0)
            self.fixed_error(read_versions, path)
