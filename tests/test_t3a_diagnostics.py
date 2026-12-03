from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import sqlite3
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from cornicen import cli
from cornicen.config import Config
from cornicen.engine import Engine
from cornicen.health import assess
from cornicen.identity import AliasMap
from cornicen.model import FetchStatus, IngestResult, Origin
from cornicen.store import Store
from cornicen.watchlist import load_document
from tests.test_t3a_reload import CVE, WATCH, WATCH_TEXT, example_record


COMMANDS = (('status',), ('status', '--json'), ('report',), ('report', '--format', 'jsonl'))
NOW = datetime(2099, 1, 6, 7, tzinfo=timezone.utc)
FETCH_DIAGNOSTIC = 'TimeoutError: Invented fixture endpoint timed out'
FETCH_DETAIL = 'Incomplete ingest; retry pending; last error: ' + FETCH_DIAGNOSTIC
ALIAS = '''version = "invented-first"
[[alias]]
identities = ["invented-vendor:fictional-media", "invented-vendor:fictional-signal"]
'''
SKEW = 'matching configuration differs from what the daemon applied'
UNKNOWN = 'applied configuration unknown'


class DiagnosticTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory(dir='.')
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.db = self.root / 'fictional.sqlite'
        self.watch = self.root / 'fictional-watch.toml'
        self.config = self.root / 'fictional-config.toml'
        self.alias = self.root / 'fictional-alias.toml'
        self.watch.write_text(WATCH_TEXT + 'eol = true\nlatest_release = "github:invented-vendor/fictional-media"\n')
        self.alias.write_text(ALIAS)
        self.config.write_text(f'db_path="{self.db}"\nwatchlist_path="{self.watch}"\n'
                               f'aliases_path="{self.alias}"\n')

    def invoke(self, *args):
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = cli.main(['--config', str(self.config), *args])
        return code, stdout.getvalue(), stderr.getvalue()

    def seeded(self):
        store = Store(str(self.db))
        self.addCleanup(store.connection.close)
        store.migrate()
        watches, _ = load_document(self.watch)
        aliases = AliasMap.load(extra=self.alias)
        config = Config(str(self.db), self.watch, self.alias, '', 'invented', None)
        engine = Engine(store, watches, aliases, config, lambda: NOW, Mock())
        store.set_meta('baseline_complete', '1')
        engine.run_cycle([IngestResult('cvelist', FetchStatus.COMPLETE, Origin.DELTA, None, NOW,
                                       records=(example_record('8.2.90'),))])
        return engine

    def interleave(self, target, *args, writer=None):
        if writer is None:
            writer = self.seeded()
        commits = []

        def reader(*args, **kwargs):
            store = Store(*args, **kwargs)

            def write_between_reads(sql):
                if target in sql and not commits:
                    writer.reload_watches((replace(writer.watches[0], version='8.2.91'), *writer.watches[1:]))
                    commits.append(writer.db.execute('SELECT state FROM pairs').fetchone()[0])

            store.connection.set_trace_callback(write_between_reads)
            return store

        with patch.object(cli, 'Store', side_effect=reader):
            result = self.invoke(*args)
        self.assertEqual(commits, ['not_affected'])
        self.assertEqual(result[0], 0, result)
        return result[1]

    def test_T_A3a(self):
        with self.watch.open('a') as watch_file:
            watch_file.write('''
[[watch]]
id = "fictional-package"
name = "Fictional Package"
package = [{ collection_url = "https://packages.example.invalid/", package_name = "fictional-package" }]
version = "4.8.19"
scheme = "dotted"
''')
        writer = self.seeded()
        original = writer.watches
        for target in ("SELECT v FROM meta WHERE k='applied_watches'",
                       'SELECT watch_id,record_id,state,alias_map_version FROM pairs WHERE baseline=0'):
            with self.subTest(target=target):
                # Package-only validation reads sqlite_master before reading applied_watches.
                text = self.interleave(target, 'report', writer=writer)
                self.assertIn('Open matches: 1', text.splitlines()[0])
                self.assertIn('Not affected (recorded, no alert): 0', text.splitlines()[0])
                self.assertEqual([(row['record_id'], row['state']) for row in
                                  map(json.loads, (line for line in text.splitlines() if line.startswith('{')))],
                                 [(CVE, 'affected')])
            writer.reload_watches(original)

    def test_T_A3b(self):
        text = self.interleave('SELECT * FROM pairs WHERE watch_id=', 'explain', CVE, '--watch', WATCH)
        pair = next(line for line in text.splitlines() if line.startswith(('Stored pair state:', 'Applied pair state:')))
        self.assertEqual(json.loads(pair.partition(': ')[2])['state'], 'affected')
        self.assertIn('Current decision: applicability=affected', text)

    def test_T_A3c(self):
        engine = self.seeded()

        def explain():
            code, text, errors = self.invoke('explain', CVE, '--watch', WATCH)
            self.assertEqual((code, errors), (0, ''))
            return text

        original = self.watch.read_text()
        self.watch.write_text(original.replace('8.2.90', '8.2.91'))
        watch_skew = explain()
        self.watch.write_text(original)
        self.alias.write_text(ALIAS.replace('fictional-signal', 'fictional-beacon'))
        alias_skew = explain()
        self.alias.write_text(ALIAS.replace('invented-first', 'invented-reformatted') + '\n# equivalent\n')
        equivalent = explain()
        engine.db.execute("DELETE FROM meta WHERE k='applied_aliases_hash'")
        unknown = explain()
        self.assertEqual([SKEW in watch_skew, SKEW in alias_skew, SKEW in equivalent,
                          UNKNOWN in unknown], [True, True, False, True])
        self.assertIn('Applied pair state:', watch_skew)
        self.assertIn('Applied pair state:', alias_skew)

    def assert_unavailable_json(self, text, errors):
        self.assertEqual(errors, '')
        result = json.loads(text)
        self.assertNotIn('eol_coverage_limited', result)
        self.assertNotIn('versions_unconfirmed', result)
        self.assertEqual((result['available'], result['container_healthy'], result['sources'],
                          result['accepted'], result['release_checks']), (False, False, {}, [], 0))

    def test_T_A5a(self):
        for broken in ('missing', 'corrupt'):
            if broken == 'corrupt':
                self.db.write_bytes(b'invented non-database fixture')
            for args in COMMANDS:
                with self.subTest(database=broken, args=args):
                    code, text, errors = self.invoke(*args)
                    self.assertEqual(code, 1)
                    if args == ('status', '--json'):
                        self.assert_unavailable_json(text, errors)
                    else:
                        failure = ('unhealthy: database unavailable' if broken == 'missing' else
                                   'command failed: DatabaseError: file is not a database')
                        self.assertEqual((text, errors), (failure + '\n', ''))

    def late_failure(self, args):
        fired = []
        reads = []
        get_meta = Store.get_meta

        class LateReadConnection:
            def __init__(self, connection):
                self.connection = connection

            def __getattr__(self, name):
                return getattr(self.connection, name)

            def execute(self, sql, *args):
                if sql.startswith('SELECT source,record_id,attempts FROM dead_letters ORDER BY'):
                    fired.append('dead_letters')
                    raise sqlite3.OperationalError('database unavailable')
                result = self.connection.execute(sql, *args)
                if sql.startswith('SELECT'):
                    reads.append(sql)
                return result

        def controlled_store(*args, **kwargs):
            store = Store(*args, **kwargs)
            store.connection = LateReadConnection(store.connection)
            return store

        def controlled_meta(store, key):
            if key == 'reconcile_at':
                fired.append(key)
                raise sqlite3.OperationalError('database unavailable')
            return get_meta(store, key)

        with (patch.object(cli, 'Store', side_effect=controlled_store),
              patch.object(Store, 'get_meta', controlled_meta)):
            result = self.invoke(*args)
        self.assertEqual(fired, ['reconcile_at' if args[0] == 'status' else 'dead_letters'])
        self.assertTrue(reads)
        return result

    def test_T_A5b(self):
        self.seeded()
        for args in COMMANDS:
            with self.subTest(args=args):
                code, text, errors = self.late_failure(args)
                self.assertEqual(code, 1)
                if args == ('status', '--json'):
                    self.assert_unavailable_json(text, errors)
                else:
                    self.assertEqual((text, errors),
                                     ('command failed: OperationalError: database unavailable\n', ''))

    def test_overlay_late_failure_class_only(self):
        self.seeded()
        self.enable_fictional_overlay()
        for args in COMMANDS:
            with self.subTest(args=args):
                code, text, errors = self.late_failure(args)
                self.assertEqual(code, 1)
                if args == ('status', '--json'):
                    self.assert_unavailable_json(text, errors)
                else:
                    failure = ('command failed: OperationalError: database unavailable\n'
                               if args[0] == 'status' else 'command failed: OperationalError\n')
                    self.assertEqual((text, errors), (failure, ''))

    def enable_fictional_overlay(self):
        overlay = self.root / 'fictional-versions.toml'
        overlay.write_text('[[installed]]\nwatch="fictional-media"\n'
                           'version="8.2.91"\nconfirmed=2099-01-06T07:00:00Z\n')
        with self.config.open('a') as target:
            target.write(f'versions_path="{overlay}"\n')

    def test_review1_overlay_failure_forms(self):
        self.enable_fictional_overlay()
        for args in COMMANDS:
            with self.subTest(database='missing', args=args):
                code, text, errors = self.invoke(*args)
                self.assertEqual(code, 1)
                if args == ('status', '--json'):
                    self.assert_unavailable_json(text, errors)
                else:
                    self.assertEqual((text, errors), ('unhealthy: database unavailable\n', ''))

        self.db.write_bytes(b'invented non-database fixture')
        for args in COMMANDS:
            with self.subTest(database='corrupt', args=args):
                code, text, errors = self.invoke(*args)
                self.assertEqual(code, 1)
                if args == ('status', '--json'):
                    self.assert_unavailable_json(text, errors)
                else:
                    failure = ('command failed: DatabaseError: file is not a database\n'
                               if args[0] == 'status' else 'command failed: DatabaseError\n')
                    self.assertEqual((text, errors), (failure, ''))

        self.db.unlink()
        engine = self.seeded()
        with self.subTest(failure='late read'):
            code, text, errors = self.late_failure(('status', '--json'))
            self.assertEqual(code, 1)
            self.assert_unavailable_json(text, errors)
        with self.subTest(failure='JSON serialization'):
            engine.db.execute("UPDATE cursors SET value=? WHERE source='cvelist'",
                              (b'invented-cursor-blob',))
            code, text, errors = self.invoke('status', '--json')
            self.assertEqual(code, 1)
            self.assert_unavailable_json(text, errors)

    def test_review1_encoding_preflight(self):
        self.watch.write_text(self.watch.read_text() +
                              f'\n[[accept]]\nwatch="{WATCH}"\ncve="{CVE}"\n'
                              'reason="Invented café decision"\nuntil=2099-01-06\n')
        self.seeded()
        for overlay in (False, True):
            if overlay:
                self.enable_fictional_overlay()
            with self.subTest(overlay=overlay, stream='stdout'):
                with io.TextIOWrapper(io.BytesIO(), encoding='ascii', errors='strict',
                                      write_through=True) as stdout:
                    stderr = io.StringIO()
                    with redirect_stdout(stdout), redirect_stderr(stderr):
                        code = cli.main(['--config', str(self.config), 'status'])
                    lines = stdout.buffer.getvalue().decode('ascii').splitlines()
                self.assertEqual((code, stderr.getvalue()), (1, ''))
                self.assertEqual(len(lines), 1, lines)
                self.assertTrue(lines[0].startswith('command failed: UnicodeEncodeError:'), lines)
            with self.subTest(overlay=overlay, stream='stderr'):
                # The first rendition is on stdout. An unencodable diagnostic
                # destined for stderr must prevent either stream's publication.
                render = cli.report

                def report_then_fail_encoding(*args, **kwargs):
                    code = render(*args, **kwargs)
                    print('Invented café diagnostic', file=sys.stderr)
                    return code

                stdout = io.StringIO()
                with io.TextIOWrapper(io.BytesIO(), encoding='ascii', errors='strict',
                                      write_through=True) as stderr:
                    with (redirect_stdout(stdout), redirect_stderr(stderr),
                          patch.object(cli, 'report', side_effect=report_then_fail_encoding)):
                        code = cli.main(['--config', str(self.config), 'report'])
                    self.assertEqual(stderr.buffer.getvalue(), b'')
                lines = stdout.getvalue().splitlines()
                self.assertEqual(code, 1)
                self.assertEqual(len(lines), 1, lines)
                self.assertTrue(lines[0].startswith('command failed: UnicodeEncodeError:'), lines)

    def test_review2_first_stdout_write_failure(self):
        self.seeded()

        class FailsFirstWrite(io.StringIO):
            attempts = 0

            def write(self, value):
                self.attempts += 1
                if self.attempts == 1:
                    raise BrokenPipeError('Invented write failure')
                return super().write(value)

        # These are the v0.14.0 flush-failure forms. For JSON, A5 removes
        # the watch-derived fields even when the successful document loaded.
        notice = f'{WATCH}: {cli.EOL_COVERAGE_NOTICE}\n'
        diagnostic = 'command failed: BrokenPipeError: [redacted] failure\n'
        for overlay in (False, True):
            if overlay:
                self.enable_fictional_overlay()
            for args in COMMANDS:
                with self.subTest(overlay=overlay, args=args):
                    stdout, stderr = FailsFirstWrite(), io.StringIO()
                    with redirect_stdout(stdout), redirect_stderr(stderr):
                        code = cli.main(['--config', str(self.config), *args])
                    self.assertGreater(stdout.attempts, 1)
                    self.assertEqual(code, 1)
                    if args == ('status', '--json'):
                        self.assertTrue(stdout.getvalue().startswith('{'), stdout.getvalue())
                        self.assert_unavailable_json(stdout.getvalue(), stderr.getvalue())
                        self.assertNotIn(WATCH, stdout.getvalue())
                    elif args == ('report', '--format', 'jsonl'):
                        self.assertEqual((stdout.getvalue(), stderr.getvalue()), (diagnostic, notice))
                    else:
                        coverage = '' if overlay and args == ('status',) else notice
                        self.assertEqual((stdout.getvalue(), stderr.getvalue()), (diagnostic + coverage, ''))

    def failed_fetch(self, engine):
        engine.run_cycle([IngestResult('cvelist', FetchStatus.FAILED, Origin.DELTA, None, NOW,
                                       errors=(FETCH_DIAGNOSTIC,))])

    def assert_status_detail(self, args, output, source, expected):
        code, out, err = output
        self.assertEqual((code, err), (0, ''))
        if '--json' in args:
            self.assertTrue(json.loads(out)['available'])
            self.assertEqual(json.loads(out)['sources'][source]['detail'], expected)
        else:
            line = next(line for line in out.splitlines() if line.startswith(f'{source}: '))
            self.assertEqual(line, f'{source}: unhealthy; {expected}')

    def test_r4_unchanged_fetch_preserves_full_diagnostic_with_record_retry(self):
        engine = self.seeded()
        with engine.store.transaction():
            engine._retry('cvelist', CVE, 'ValueError: Invented unrelated record failure')
            engine.db.execute('UPDATE retry_queue SET next_attempt_at=? WHERE record_id=?',
                              ((NOW + timedelta(days=1)).isoformat(), CVE))
        self.failed_fetch(engine)

        def stored():
            return tuple(engine.db.execute("SELECT state,detail FROM health WHERE source='cvelist'").fetchone())

        self.assertEqual(stored(), ('unhealthy', FETCH_DETAIL))
        self.assertEqual([row[0] for row in engine.db.execute("SELECT record_id FROM retry_queue ORDER BY record_id")],
                         ['@fetch', CVE])
        engine.run_cycle([IngestResult('cvelist', FetchStatus.COMPLETE, Origin.DELTA, None, NOW,
                                       unchanged=True)])
        self.assertEqual([row[0] for row in engine.db.execute("SELECT record_id FROM retry_queue")], [CVE])
        with self.subTest(view='stored'):
            self.assertEqual(stored(), ('unhealthy', FETCH_DETAIL))
        for args in (('status',), ('status', '--json')):
            with self.subTest(view=args):
                self.assert_status_detail(args, self.invoke(*args), 'cvelist', FETCH_DETAIL)

    def test_r4_fetch_failure_status_does_not_read_dead_letters(self):
        engine = self.seeded()
        self.failed_fetch(engine)
        self.assertEqual(engine.store.get_meta('last_error:cvelist'), FETCH_DIAGNOSTIC)
        commands = (('status',), ('status', '--json'))
        expected = {args: self.invoke(*args) for args in commands}

        denied = []

        def authorize(action, table, *_):
            if action == sqlite3.SQLITE_READ and table == 'dead_letters':
                denied.append(table)
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        def reader(*args, **kwargs):
            store = Store(*args, **kwargs)
            store.connection.set_authorizer(authorize)
            return store

        for args in commands:
            with self.subTest(table='available', args=args):
                self.assert_status_detail(args, expected[args], 'cvelist', FETCH_DETAIL)
            with self.subTest(table='denied', args=args), patch.object(cli, 'Store', side_effect=reader):
                denied.clear()
                actual = self.invoke(*args)
                self.assertEqual((actual, denied), (expected[args], []))

        engine.db.execute('DROP TABLE dead_letters')
        for args in commands:
            with self.subTest(table='absent', args=args):
                self.assertEqual(self.invoke(*args), expected[args])

    def test_r4_assess_preserves_record_retry_detail_before_any_cycle(self):
        sentinel = 'ValueError: Invented /fictional/legacy/exception-sentinel 8.2.90'
        store = Store(str(self.db))
        self.addCleanup(store.connection.close)
        store.migrate()
        db = store.connection
        db.execute('INSERT INTO retry_queue VALUES (?,?,?,?,?)',
                   ('cvelist', CVE, 1, NOW.isoformat(), sentinel))
        db.execute('INSERT INTO dead_letters VALUES (?,?,?,?,?,?)',
                   ('kev', CVE, 5, NOW.isoformat(), sentinel, '0.14.0'))
        for source in ('cvelist', 'kev'):
            store.set_meta('last_error:' + source, sentinel)
        for embedded in (False, True):
            detail = 'Incomplete ingest; retry pending'
            expected = detail + '; last error: ' + sentinel
            db.executemany('INSERT OR REPLACE INTO health VALUES (?,?,?,?)',
                           [(source, 'unhealthy', NOW.isoformat(),
                             expected if embedded else detail)
                            for source in ('cvelist', 'kev')])
            for source in ('cvelist', 'kev'):
                with self.subTest(embedded=embedded, source=source, view='assess'):
                    self.assertEqual(assess(source, store, NOW, None), ('unhealthy', expected))
                for args in (('status',), ('status', '--json')):
                    with self.subTest(embedded=embedded, source=source, view=args):
                        self.assert_status_detail(args, self.invoke(*args), source, expected)

    def test_review2_json_database_close_failure_discards_spool(self):
        self.seeded()

        class FailingClose:
            def __init__(self, connection):
                self.connection = connection

            def __getattr__(self, name):
                return getattr(self.connection, name)

            def close(self):
                self.connection.close()
                raise OSError('Invented database close failure')

        def controlled_store(*args, **kwargs):
            store = Store(*args, **kwargs)
            store.connection = FailingClose(store.connection)
            return store

        for overlay in (False, True):
            if overlay:
                self.enable_fictional_overlay()
            with self.subTest(overlay=overlay), patch.object(cli, 'Store', side_effect=controlled_store):
                code, out, err = self.invoke('status', '--json')
                self.assertEqual(code, 1)
                self.assert_unavailable_json(out, err)
