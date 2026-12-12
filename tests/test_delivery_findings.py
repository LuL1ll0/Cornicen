"""Regressions for delivery and diagnostics findings that stay within one function."""

from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from io import StringIO
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from cornicen import cli
from cornicen.config import Config, load_config
from cornicen.engine import Engine
from cornicen.identity import AliasMap
from cornicen.model import FetchStatus, IngestResult, Notification, Origin
from cornicen.notify.webhook import payload
from cornicen.releases import ReleaseChecker
from cornicen.render import render
from cornicen.store import Store
from cornicen.versionsfile import bind_versions, parse_versions
from cornicen.watchlist import load_watchlist, load_watchlist_text

NOW = datetime(2026, 12, 11, 8, tzinfo=timezone.utc)
CVE = 'CVE-2026-1234'
# Split so the parity scan of this folder does not read it as a fixture watch.
WATCH = '[[' + '''watch]]
id = "widget"
name = "Example Widget"
match = ["example:widget"]
version = "1.0"
scheme = "dotted"
'''
EOL_LINE = 'EOL: unsupported by the vendor — fixes unlikely; isolate or replace'


class Receiver:
    def __init__(self):
        self.messages = []

    def send(self, notification):
        self.messages.append(notification)
        return True


class CommandTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory(dir='.')
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.config_file = self.root / 'config.toml'
        self.watch_file = self.root / 'watch.toml'
        self.db_file = self.root / 'state.db'
        self.watch_file.write_text(WATCH, encoding='utf-8')
        self.configure()

    def configure(self, extra=''):
        self.config_file.write_text(f'db_path = {json.dumps(str(self.db_file))}\n'
                                    f'watchlist_path = {json.dumps(str(self.watch_file))}\n' + extra,
                                    encoding='utf-8')

    def open_store(self):
        store = Store(str(self.db_file))
        self.addCleanup(store.connection.close)
        store.migrate()
        return store

    def run_cli(self, *args):
        stdout, stderr = StringIO(), StringIO()
        with patch.dict(os.environ, {}, clear=True), redirect_stdout(stdout), redirect_stderr(stderr):
            status = cli.main(['--config', str(self.config_file), *args])
        return status, stdout.getvalue(), stderr.getvalue()

    def test_explain_uses_version_from_the_configured_versions_file(self):
        versions_path = self.root / 'versions.toml'
        versions = b'[[installed]]\nwatch = "widget"\nversion = "2.0"\nconfirmed = 2026-12-11T08:00:00Z\n'
        versions_path.write_bytes(versions)
        self.configure(f'versions_path = {json.dumps(str(versions_path))}\n')
        config = load_config(self.config_file, {})
        store = self.open_store()
        effective = bind_versions(parse_versions(versions), load_watchlist(self.watch_file)).effective
        Engine(store, effective, AliasMap.load(), config, lambda: NOW, Mock())
        store.put_record(CVE, {'cveMetadata': {'cveId': CVE, 'state': 'PUBLISHED'},
                               'containers': {'cna': {'affected': [{'vendor': 'example',
                                  'product': 'widget', 'defaultStatus': 'unaffected',
                                  'versions': [{'version': '2.0', 'status': 'affected'}]}]}}},
                         NOW.isoformat())

        status, stdout, stderr = self.run_cli('explain', CVE, '--watch', 'widget')
        self.assertEqual((status, stderr), (0, ''))
        self.assertIn('version=2.0;', stdout)
        self.assertIn('applicability=affected;', stdout)
        self.assertNotIn('matching configuration differs', stdout)

    def test_explain_with_an_unreadable_versions_file_does_not_fall_back(self):
        self.configure(f'versions_path = {json.dumps(str(self.root / "absent.toml"))}\n')
        self.open_store()
        status, stdout, stderr = self.run_cli('explain', CVE, '--watch', 'widget')
        self.assertNotEqual(status, 0)
        self.assertNotIn('version=1.0;', stdout + stderr)

    def test_ntfy_config_refuses_an_invalid_port(self):
        for port in ('not-a-port', '0', '65536', '-1'):
            with self.subTest(port):
                self.configure(f'ntfy_url = "http://ntfy.invalid:{port}/prefix"\n')
                with self.assertRaisesRegex(ValueError, 'ntfy_url'):
                    load_config(self.config_file, {})

    def test_ntfy_config_accepts_the_port_bounds(self):
        for url in ('http://ntfy.invalid/prefix', 'http://ntfy.invalid:1', 'https://[2001:db8::1]:65535/a'):
            with self.subTest(url):
                self.configure(f'ntfy_url = "{url}"\n')
                self.assertEqual(load_config(self.config_file, {}).ntfy_url, url)

    def test_report_uses_one_watch_filter_for_the_notice_the_counts_and_every_row(self):
        self.watch_file.write_text(WATCH + 'eol = true\n', encoding='utf-8')
        store = self.open_store()
        rows = {'unknown': ('CVE-2026-1001', 'unknown', 0, 0), 'open': ('CVE-2026-1002', 'affected', 0, 0),
                'baseline-affected': ('CVE-2026-1003', 'affected', 1, 0),
                'baseline-exploited': ('CVE-2026-1004', 'unknown', 1, 1),
                'not-affected': ('CVE-2026-1005', 'not_affected', 0, 0)}
        store.connection.executemany(
            'INSERT INTO pairs (watch_id,record_id,state,episode,baseline,exploited) VALUES (?,?,?,1,?,?)',
            [('widget', *row) for row in rows.values()])
        for group, row in rows.items():
            for spelling in ('widget', 'WIDGET'):
                with self.subTest(group=group, spelling=spelling):
                    status, stdout, stderr = self.run_cli('report', '--watch', spelling, '--group', group,
                                                          '--format', 'jsonl')
                    self.assertEqual(status, 0)
                    found = {json.loads(line)['record_id'] for line in stdout.splitlines()}
                    self.assertIn(row[0], found)
                    self.assertIn('widget: coverage limited:', stderr)
        exact, folded = (self.run_cli('report', '--watch', spelling) for spelling in ('widget', 'WIDGET'))
        self.assertEqual(folded, exact)
        _, stdout, stderr = self.run_cli('report', '--watch', 'other', '--format', 'jsonl')
        self.assertEqual((stdout, 'coverage limited' in stderr), ('', False))


class DiscordTests(unittest.TestCase):
    def content(self, evidence):
        message = Notification('1', 'widget', CVE, ('new match',), 'normal', {'evidence': evidence})
        discord = payload(message, 'discord')
        self.assertEqual(discord['allowed_mentions'], {'parse': []})
        return discord['content']

    def test_markdown_headings_are_escaped(self):
        self.assertIn('\n\\# Heading in evidence\n',
                      self.content('version match\n# Heading in evidence\nregular text'))
        self.assertIn('\n  \\### Indented\n', self.content('version match\n  ### Indented\nregular text'))

    def test_subtext_is_escaped(self):
        self.assertIn('\n\\-# Subtext in evidence\n',
                      self.content('version match\n-# Subtext in evidence\nregular text'))
        self.assertIn('\n\t\\-# Indented\n', self.content('version match\n\t-# Indented\nregular text'))

    def test_a_bare_carriage_return_also_starts_a_line(self):
        content = self.content('version match\r# Heading\r-# Subtext\r\n# Last')
        self.assertIn('\r\\# Heading\r\\-# Subtext\r\n\\# Last', content)

    def test_hash_inside_a_line_is_left_alone(self):
        self.assertIn('issue #12 and C# code', self.content('issue #12 and C# code'))


class ReleaseNoticeTests(unittest.TestCase):
    def setUp(self):
        self.store = Store(':memory:')
        self.addCleanup(self.store.connection.close)
        self.store.migrate()
        self.now = NOW

    def engine(self, eol):
        watch = load_watchlist_text(WATCH + f'eol = {str(eol).lower()}\n'
                                    'latest_release = "github:example/widget"\n')
        config = Config(':memory:', Path('unused'), None, 'https://ntfy.invalid', 'test', None)
        self.receiver = Receiver()
        return Engine(self.store, watch, AliasMap.load(), config, lambda: self.now, self.receiver)

    def check(self, engine):
        response = SimpleNamespace(status=200, body=b'{"tag_name":"2.0","draft":false,"prerelease":false}')
        github = SimpleNamespace(http=SimpleNamespace(clock=lambda: 0, github_token=None),
                                 latest_release=lambda *args, **kwargs: response)
        ReleaseChecker(github).check(engine)

    def sent(self, engine):
        self.now += timedelta(days=1)
        engine._flush()
        digest, = self.receiver.messages
        _, body, priority, _ = render(digest)
        self.assertEqual(priority, 3)
        self.assertIn('Latest release: 2.0', body)
        item, = digest.body['items']
        return body, render(Notification(**item))[1]

    def test_eol_notice_leads_latest_release_watch_alert(self):
        engine = self.engine(True)
        self.check(engine)
        body, item = self.sent(engine)
        self.assertEqual(item.splitlines()[0], EOL_LINE)
        self.assertLess(body.index(EOL_LINE), body.index('Latest release: 2.0'))

    def test_notice_queued_by_an_earlier_version_still_carries_the_warning(self):
        engine = self.engine(True)
        self.check(engine)
        self.store.connection.execute("UPDATE outbox SET body_json=json_remove(body_json,'$.eol')")
        _, item = self.sent(engine)
        self.assertEqual(item.splitlines()[0], EOL_LINE)

    def test_warning_follows_the_watch_when_the_notice_is_sent(self):
        for before, after in ((False, True), (True, False)):
            with self.subTest(before=before, after=after):
                self.setUp()
                self.check(self.engine(before))
                _, item = self.sent(self.engine(after))
                self.assertEqual(EOL_LINE in item, after)


class VersionStatusTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory(dir='.')
        self.addCleanup(directory.cleanup)
        path = str(Path(directory.name) / 'state.db')
        store = Store(path)
        self.addCleanup(store.connection.close)
        store.migrate()
        config = Config(path, Path('unused'), None, 'https://ntfy.invalid', 'test', None)
        self.engine = Engine(store, load_watchlist_text(WATCH), AliasMap.load(), config,
                             lambda: NOW, Receiver())

    def delta(self, hour, affected):
        content = NOW.replace(hour=hour)
        record = {'cveMetadata': {'cveId': CVE, 'state': 'PUBLISHED'},
                  'containers': {'cna': {'affected': [dict(vendor='example', product='widget', **affected)]}}}
        return IngestResult('cvelist', FetchStatus.COMPLETE, Origin.DELTA,
                            f'cve_{content:%Y-%m-%d_%H}00Z', content, records=(record,))

    def cursor(self):
        return self.engine.db.execute("SELECT value FROM cursors WHERE source='cvelist'").fetchone()[0]

    def test_misspelled_version_status_does_not_advance_coverage(self):
        def version(status, **extra):
            return {'versions': [{'version': '1.0', 'status': status, **extra}]}
        bad = (version('affectd'), version('Affected'), version(''),
               version('affected', versionType='semver', lessThan='2.0',
                       changes=[{'at': '1.5', 'status': 'unafected'}]),
               {'defaultStatus': 'afected', 'versions': []})
        for affected in bad:
            with self.subTest(affected):
                self.setUp()
                valid = self.delta(6, version('affected'))
                self.engine.run_cycle([valid])
                self.assertEqual(self.cursor(), valid.cursor)
                self.engine.run_cycle([self.delta(7, affected)])
                self.assertEqual(self.cursor(), valid.cursor)

    def test_every_documented_status_is_accepted(self):
        for hour, status in enumerate(('affected', 'unaffected', 'unknown')):
            good = self.delta(hour, {'defaultStatus': status, 'versions': [
                {'version': '1.0', 'status': status, 'versionType': 'semver', 'lessThan': '2.0',
                 'changes': [{'at': '1.5', 'status': status}]}]})
            self.engine.run_cycle([good])
            self.assertEqual(self.cursor(), good.cursor)
