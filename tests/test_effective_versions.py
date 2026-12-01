"""script-purpose: Verify startup and reload matching with installed versions.
script-class: harness
script-trigger: Unittest discovery and make gate.
script-tests: tests/test_effective_versions.py

Exercises local daemon state using invented inventory and temporary databases.
Unittest exits 0 on success or 1 on failure.
"""

from contextlib import closing, redirect_stderr, redirect_stdout
from datetime import UTC, datetime
import io
import json
import os
from pathlib import Path
import shutil
import signal
import sqlite3
import tempfile
import unittest
from unittest.mock import Mock, patch

from cornicen import accept, cli, versionsfile
from cornicen.engine import Engine
from cornicen.model import FetchStatus, IngestResult, Origin
from cornicen.scheduler import Scheduler
from tests.replay.harness import FakeClock, RecordingNotifier

CVE = 'CVE-2099-9342'
PRODUCT = 'examplecorp:examplepkg'


def watch(version='93.4.2', *, scheme='semver', selectors=(PRODUCT,), watch_id='examplepkg'):
    return (f'[[watch]]\nid="{watch_id}"\nname="Example package"\n'
            f'match={json.dumps(selectors)}\nversion="{version}"\nscheme="{scheme}"\n')


def pin(version):
    return (f'[[accept]]\ncve="{CVE}"\nwatch="examplepkg"\nreason="Example decision"\n'
            f'until_version_change=true\nversion="{version}"\n')


def installed(version):
    return (f'[[installed]]\nwatch="examplepkg"\nversion="{version}"\n'
            'confirmed=2099-01-02T03:04:05Z\n')


def rows(engine, query):
    return [tuple(row) for row in engine.db.execute(query)]


def pair_rows(engine):
    return (rows(engine, 'SELECT * FROM pairs ORDER BY watch_id,record_id'),
            rows(engine, "SELECT * FROM events WHERE watch_id!='' ORDER BY key"),
            rows(engine, "SELECT * FROM outbox WHERE pair_key NOT LIKE '|%' ORDER BY id"))


class EffectiveVersionsTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(dir='.')
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.config = self.root / 'config.toml'
        self.watch = self.root / 'watch.toml'
        self.overlay = self.root / 'versions.toml'
        self.db = self.root / 'state.db'
        self.clock = FakeClock(datetime(2099, 5, 2, 7, tzinfo=UTC))
        self.notifier = RecordingNotifier(self.clock)
        clock = self.clock

        class FixedTime(datetime):
            @classmethod
            def now(cls, tz=None):
                return clock().astimezone(tz)

        self.enterContext(patch.object(cli, 'datetime', FixedTime))
        self.enterContext(patch.dict(os.environ, {}, clear=True))
        self.enterContext(patch.object(cli, '_notifier', return_value=self.notifier))
        self.watch.write_text(watch())

    def configure(self, enabled):
        self.config.write_text(f'db_path="{self.db}"\nwatchlist_path="{self.watch}"\n'
                               + (f'versions_path="{self.overlay}"\n' if enabled else ''))

    def invoke(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(['--config', str(self.config), 'run'])
        return code, out.getvalue(), err.getvalue()

    def start(self, action, *, enabled=True):
        self.configure(enabled)
        result = []
        errors = []

        def run(scheduler):
            scheduler.clock = self.clock
            scheduler.gap_audit = None
            scheduler.engine.release_checker = None
            scheduler.sources = {key: Mock() for key in scheduler.intervals}
            for source in scheduler.sources.values():
                source.poll.return_value = []
            try:
                result.append(action(scheduler))
            except Exception as error:
                errors.append(error)
            return 0

        with patch.object(Scheduler, 'run', run):
            code, out, err = self.invoke()
        if errors:
            raise errors[0]
        self.assertEqual(code, 0, (out, err))
        return result[0]

    def rewrite(self, text):
        replacement = self.root / 'replacement.toml'
        replacement.write_text(text)
        replacement.replace(self.watch)

    def seed(self, engine, affected_version):
        now = self.clock()
        engine.run_cycle([
            IngestResult('cvelist', FetchStatus.COMPLETE, Origin.SNAPSHOT, 'initial', now),
            IngestResult('kev', FetchStatus.COMPLETE, Origin.CATALOG, 'initial', now, kev={}),
            IngestResult('epss', FetchStatus.COMPLETE, Origin.SCORES, 'initial', now,
                         epss={CVE: (.01, .1)}, epss_date=now.date())])
        affected = {'vendor': 'examplecorp', 'product': 'examplepkg', 'defaultStatus': 'unaffected',
                    'versions': [{'version': affected_version, 'status': 'affected'}]}
        record = {'cveMetadata': {'cveId': CVE, 'state': 'PUBLISHED'},
                  'containers': {'cna': {'affected': [affected]}}}
        engine.run_cycle([IngestResult('cvelist', FetchStatus.COMPLETE, Origin.DELTA,
                                       'next', now, (record,))])

    def assert_state(self, engine, pair, events, pending):
        self.assertEqual(rows(engine, 'SELECT state,episode,notified FROM pairs'), [pair] if pair else [])
        self.assertEqual(rows(engine, "SELECT key FROM events WHERE watch_id!='' ORDER BY rowid"),
                         [(f'{engine.watches[-1].id}|{CVE}|{reason}|1',) for reason in events])
        reasons = rows(engine, "SELECT reasons_json FROM outbox WHERE pair_key NOT LIKE '|%' "
                               "AND sent_at IS NULL ORDER BY id")
        self.assertEqual([json.loads(value) for value, in reasons], [pending] if pending else [])

    def assert_accept(self, engine, state):
        entry, = engine.accepts
        self.assertEqual(accept.state(entry, {w.id: w for w in engine.watches},
                                      self.clock(), engine.config.timezone), state)

    def compare_restart(self, original, target, affected, *, held=False, removing=False):
        entry = pin(original) if held else ''
        self.watch.write_text(watch(target if removing else original) + entry)
        self.overlay.write_text(installed(original))
        self.clock.now = self.clock.now.replace(hour=7)
        clears = original == affected and not held
        new = ['new match']

        def seed(scheduler):
            engine = scheduler.engine
            self.assertEqual(engine.watches[0].version, original)
            self.seed(engine, affected)
            if clears:
                self.clock.now = self.clock.now.replace(hour=8)
                engine.run_cycle([])
            pair = ('affected', 1, int(clears)) if held or clears else ('not_affected', 1, 0)
            self.assert_state(engine, pair, new if held or clears else [], new if held else [])
            if held:
                self.assert_held(engine)

        self.start(seed, enabled=removing)
        backup = self.root / 'backup.db'
        shutil.copyfile(self.db, backup)
        pair = ('not_affected', 2, 0) if clears else ('affected', 1, 0)

        def check(scheduler):
            engine = scheduler.engine
            if held:
                self.assert_accept(engine, 'lapsed-version')
            self.assertEqual(engine.watches[0].version, target.strip())
            self.assert_state(engine, pair, new, [] if clears else new)
            before = pair_rows(engine)
            engine.run_cycle([])
            events = new + ['acceptance lapsed'] if held else new
            self.assert_state(engine, pair, events, [] if clears else events)
            return before, pair_rows(engine)

        if removing:
            with patch.object(versionsfile, 'read_versions', wraps=versionsfile.read_versions) as read:
                try:
                    first = self.start(check, enabled=False)
                finally:
                    read.assert_not_called()
        else:
            self.overlay.write_text(installed(target))
            first = self.start(check)
        shutil.copyfile(backup, self.db)
        if removing:
            self.overlay.unlink()
            self.watch.write_text(watch(original) + entry)

            def check_original(scheduler):
                self.assertEqual(scheduler.engine.watches[0].version, original)
                self.assert_state(scheduler.engine, ('not_affected', 1, 0), [], [])

            self.start(check_original, enabled=False)
        self.watch.write_text(watch(target) + entry)
        second = self.start(check, enabled=False)
        self.assertEqual(first, second)

    def test_startup_equals_hand_edit(self):
        for case, original, target, affected, held in (
                ('clear', '93.4.1', '93.4.2', '93.4.1', False),
                ('activate', '93.4.1', '93.4.2', '93.4.2', False),
                ('lapse', '93.4.1', '93.4.2', '*', True),
                ('spelling', '93.4.2', ' v93.4.2 ', '*', True)):
            with self.subTest(case=case):
                self.db.unlink(missing_ok=True)
                self.compare_restart(original, target, affected, held=held)

    def test_removed_path_returns_to_declared(self):
        self.compare_restart('93.4.1', '93.4.2', '93.4.2', removing=True)

    def test_hot_reload_reapplies(self):
        extra = 'examplecorp:otherpkg'
        self.watch.write_text(watch(scheme='dotted', selectors=(extra,)) + pin('93.4'))
        self.overlay.write_text(installed('93.4'))

        def exercise(scheduler):
            engine = scheduler.engine
            self.seed(engine, '93.4')
            self.assert_state(engine, None, [], [])
            self.overlay.write_text(installed('93.4.1'))
            candidate = watch(scheme='dotted', selectors=(extra, PRODUCT))
            self.rewrite(candidate + pin('93.4'))
            scheduler._reload()
            self.assertEqual(engine.watches[0].version, '93.4')
            self.assert_state(engine, ('affected', 1, 0), ['new match'], ['new match'])
            before = engine.watches, engine.accepts, scheduler.watch_stamp, pair_rows(engine)
            self.rewrite(candidate.replace('dotted', 'semver'))
            with patch('cornicen.scheduler.validate_watch_transition',
                       wraps=cli.validate_watch_transition) as validate:
                scheduler._reload()
            self.assertEqual(validate.call_args.args[1][0].version, '93.4.2')
            self.assertEqual(rows(engine, "SELECT state,detail FROM health WHERE source='watchlist'"),
                             [('unhealthy', 'Watchlist reload rejected')])
            self.assertEqual(rows(engine, "SELECT key FROM events WHERE record_id='watchlist'"),
                             [('|watchlist|unhealthy|1',)])
            self.assertEqual((engine.watches, engine.accepts, scheduler.watch_stamp, pair_rows(engine)), before)

        with patch.object(versionsfile, 'read_versions', wraps=versionsfile.read_versions) as read:
            self.start(exercise)
            read.assert_called_once_with(self.overlay)

        # Restart with the accepted selectors and scheme, changing only the overlay.
        self.rewrite(watch(scheme='dotted', selectors=(extra, PRODUCT)) + pin('93.4'))

        def restarted(scheduler):
            self.assertEqual(scheduler.engine.watches[0].version, '93.4.1')
            self.assert_state(scheduler.engine, ('not_affected', 2, 0), [], [])

        self.start(restarted)

    def assert_held(self, engine):
        self.assert_accept(engine, 'active')
        self.assert_state(engine, ('affected', 1, 0), ['new match'], ['new match'])
        body, = rows(engine, "SELECT body_json FROM outbox WHERE pair_key NOT LIKE '|%'")
        self.assertTrue(json.loads(body[0])['accepted']['held'])

    def test_masked_hand_edit(self):
        self.overlay.write_text(installed('93.4.2'))
        self.watch.write_text(watch('93.4.1') + pin('93.4.2'))

        def edit(scheduler):
            engine = scheduler.engine
            self.seed(engine, '93.4.2')
            self.assert_held(engine)
            self.notifier.delivered.clear()
            self.rewrite(watch('93.4.3') + pin('93.4.2'))
            self.assert_dirty(engine, 0)
            scheduler._reload()
            self.assert_dirty(engine, 1)
            self.clock.now = self.clock.now.replace(hour=8)
            check(scheduler)

        def check(scheduler):
            self.assert_held(scheduler.engine)
            scheduler.engine.run_cycle([])
            self.assert_held(scheduler.engine)
            self.assertEqual(self.notifier.delivered, [])

        with patch.object(Engine, '_rematch_record', autospec=True,
                          side_effect=Engine._rematch_record) as rematch:
            self.start(edit)
            rematch.assert_not_called()
            self.start(check)
            rematch.assert_not_called()

    def assert_dirty(self, engine, expected):
        self.assertEqual(rows(engine, "SELECT dirty FROM outbox WHERE pair_key NOT LIKE '|%' "
                                     "AND sent_at IS NULL"), [(expected,)])

    def test_unknown_watch_reappears(self):
        anchor = watch(watch_id='examplebase', selectors=('examplecorp:examplebase',))
        added = watch('93.4.1', watch_id='ExamplePkg')
        self.watch.write_text(anchor)
        self.overlay.write_text(installed('93.4.2'))

        def exercise(scheduler):
            engine = scheduler.engine
            self.seed(engine, '93.4.2')
            self.assert_state(engine, None, [], [])
            self.overlay.unlink()
            # Each tick is also the checkpoint for the later heartbeat count.
            for present in (False, True, False, True):
                self.rewrite(anchor + (added if present else ''))
                scheduler.tick()
                if present:
                    self.assertEqual(engine.watches[-1].version, '93.4.2')
                    self.assert_state(engine, ('affected', 1, 0), ['new match'], ['new match'])
                else:
                    self.assert_state(engine, None, [], [])

        with patch.object(versionsfile, 'read_versions', wraps=versionsfile.read_versions) as read:
            self.start(exercise)
            read.assert_called_once_with(self.overlay)

    def test_startup_refusals(self):
        # cli.main catches Exception to turn ordinary failures into diagnostics.
        class FifoTimeout(BaseException):
            pass

        def timed_out(signum, frame):
            raise FifoTimeout

        failures = {'missing': 'Cannot read versions file', 'directory': 'Cannot read versions file',
                    'fifo': 'Cannot read versions file', 'utf8': 'Invalid versions file',
                    'toml': 'Invalid versions file', 'misfit': 'Invalid versions file entry 1'}
        if os.geteuid() != 0:
            failures['unreadable'] = 'Cannot read versions file'
        for database in ('absent', 'unmigrated'):
            for case, message in failures.items():
                with self.subTest(database=database, case=case):
                    self.db = self.root / f'{database}-{case}.db'
                    if database == 'unmigrated':
                        with closing(sqlite3.connect(self.db)) as db:
                            db.execute('CREATE TABLE meta(k TEXT PRIMARY KEY,v TEXT NOT NULL)')
                    before = self.db.read_bytes() if self.db.exists() else None
                    self.overlay = self.root / (database + case)
                    if case == 'directory':
                        self.overlay.mkdir()
                    elif case == 'fifo':
                        if not hasattr(signal, 'SIGALRM'):
                            self.skipTest('FIFO timeout requires SIGALRM')
                        os.mkfifo(self.overlay)
                    elif case == 'unreadable':
                        self.overlay.touch(mode=0)
                    elif case != 'missing':
                        self.overlay.write_bytes({'utf8': b'\xff', 'toml': b'[',
                                                  'misfit': installed('93.4').encode()}[case])
                    self.configure(True)
                    with patch.object(cli, 'Store', wraps=cli.Store) as store, patch.object(cli, 'Engine') as engine:
                        if case == 'fifo':
                            previous = signal.signal(signal.SIGALRM, timed_out)
                            try:
                                signal.alarm(2)
                                outcome = self.invoke()
                            except FifoTimeout:
                                self.fail('CLI blocked reading the versions FIFO')
                            finally:
                                signal.alarm(0)
                                signal.signal(signal.SIGALRM, previous)
                        else:
                            outcome = self.invoke()
                    store.assert_not_called()
                    engine.assert_not_called()
                    self.assertEqual(outcome, (1, f'command failed: WatchlistError: {message}\n', ''))
                    self.assertEqual(self.db.read_bytes() if self.db.exists() else None, before)

    def test_feature_off_paths(self):
        def exercise(scheduler):
            engine = scheduler.engine
            self.seed(engine, '93.4.2')
            self.assert_dirty(engine, 0)
            self.rewrite(self.watch.read_text())
            scheduler._reload()
            self.assert_dirty(engine, 1)
            engine.db.execute('INSERT INTO retry_queue VALUES (?,?,?,?,?)',
                              ('watchlist', CVE, 1, self.clock().isoformat(), 'Example retry'))
            self.rewrite('[')
            scheduler.tick()
            self.assertEqual(rows(engine, 'SELECT * FROM retry_queue'), [])
            self.assertEqual(rows(engine, "SELECT type FROM events WHERE record_id='watchlist' ORDER BY rowid"),
                             [('unhealthy',), ('healthy',)])
            self.assert_state(engine, ('affected', 1, 0), ['new match'], ['new match'])

        with patch.object(versionsfile, 'read_versions', side_effect=AssertionError) as read:
            self.start(exercise, enabled=False)
            read.assert_not_called()
