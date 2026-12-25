from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from cornicen.config import load_config
from cornicen.engine import Engine
from cornicen.health import container_healthy
from cornicen.identity import AliasMap
from cornicen.store import Store
from tests.replay.harness import FakeClock, RecordingNotifier, as_ingest, load_timeline


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.store = Store(':memory:')
        self.store.migrate()
        self.addCleanup(self.store.connection.close)

    def test_migration_is_repeatable(self):
        self.store.migrate()
        tables = {r[0] for r in self.store.connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertTrue({'records', 'kev', 'epss', 'pairs', 'events', 'outbox',
                         'cursors', 'health', 'meta', 'retry_queue'} <= tables)
        self.assertEqual(self.store.get_meta('schema_version'), '1')

    def test_nested_transaction_rolls_back_only_failed_record(self):
        with self.store.transaction():
            self.store.set_meta('good', 'yes')
            with self.assertRaises(ValueError):
                with self.store.transaction():
                    self.store.set_meta('bad', 'no')
                    raise ValueError('bad record')
        self.assertEqual(self.store.get_meta('good'), 'yes')
        self.assertIsNone(self.store.get_meta('bad'))

    def test_outer_rollback_includes_event_and_outbox(self):
        with self.assertRaises(ValueError):
            with self.store.transaction():
                self.store.connection.execute(
                    "INSERT INTO events VALUES ('w|c|new match|1','w','c','new match',1,'now')")
                self.store.queue('w|c', 'normal', ['new match'], {}, 'later')
                raise ValueError('abort')
        self.assertEqual(self.store.connection.execute('SELECT count(*) FROM events').fetchone()[0], 0)
        self.assertEqual(self.store.connection.execute('SELECT count(*) FROM outbox').fetchone()[0], 0)

    def test_long_retention_finishes_interrupted_baseline_and_health(self):
        for days in (999999, 10**12):
            with self.subTest(days=days), TemporaryDirectory(dir='.') as folder:
                config_path = Path(folder) / 'cornicen.toml'
                db_path = Path(folder) / 'state.sqlite'
                config_path.write_text(f'db_path = "{db_path}"\nretention_days = {days}\n')
                config = load_config(config_path, {})
                self.assertEqual(config.retention_days, days)
                clock = FakeClock(datetime(2026, 11, 3, 7, tzinfo=timezone.utc))
                notifier = RecordingNotifier(clock)
                timeline = load_timeline('same_cycle_coalesce')
                ingests = [as_ingest(row['ingest']) for row in timeline[1:4]]
                old = 'CVE-2099-05000'
                record = {'cveMetadata': {'cveId': old, 'state': 'PUBLISHED'},
                          'containers': {'cna': {'affected': []}}}
                store = Store(db_path)
                try:
                    store.migrate()
                    store.put_record(old, record, '0001-01-01T00:00:00+00:00')
                    engine = Engine(store, (), AliasMap(), config, clock, notifier)
                    event = engine._event

                    def interrupt(*args, **kwargs):
                        result = event(*args, **kwargs)
                        if args[1] == 'baseline':
                            raise KeyboardInterrupt
                        return result

                    with patch.object(engine, '_event', side_effect=interrupt):
                        with self.assertRaises(KeyboardInterrupt):
                            engine.run_cycle(ingests)
                    self.assertIsNone(store.get_meta('baseline_complete'))
                    self.assertEqual(notifier.delivered, [])
                finally:
                    store.connection.close()
                store = Store(db_path)
                try:
                    engine = Engine(store, (), AliasMap(), config, clock, notifier)
                    engine.run_cycle([])
                    engine.run_cycle([])
                    self.assertEqual(store.get_meta('baseline_complete'), '1')
                    self.assertTrue(container_healthy(store, clock(), config))
                    self.assertIsNotNone(engine._record(old))
                    self.assertEqual([n['reasons'] for n in notifier.delivered], [['baseline']])
                finally:
                    store.connection.close()

    def test_retention_at_current_ordinal_keeps_oldest_record(self):
        now = datetime(2026, 11, 3, 7, tzinfo=timezone.utc)
        db = self.store.connection
        db.execute('INSERT INTO records VALUES (?,?,?)',
                   ('oldest', '{}', '0001-01-01T00:00:00+00:00'))
        self.store.prune_records(now, now.toordinal())
        self.assertEqual([row[0] for row in db.execute('SELECT id FROM records')], ['oldest'])

    def test_retention_prunes_strictly_before_valid_cutoff(self):
        now = datetime(2026, 11, 3, 7, tzinfo=timezone.utc)
        for days in (365, now.toordinal() - 1):
            with self.subTest(days=days):
                cutoff = now - timedelta(days=days)
                prior = (cutoff - timedelta(microseconds=1)).isoformat()
                db = self.store.connection
                db.executemany('INSERT INTO records VALUES (?,?,?)',
                               [('older', '{}', prior), ('equal', '{}', cutoff.isoformat())])
                self.store.prune_records(now, days)
                self.assertEqual([row[0] for row in db.execute('SELECT id FROM records')], ['equal'])
                db.execute('DELETE FROM records')

    def test_merge_keeps_id_due_and_one_unsent_row(self):
        with self.store.transaction():
            first = self.store.queue('w|c', 'normal', ['new match'], {'v': 1}, 'later')
            second = self.store.queue('w|c', 'urgent', ['KEV added'], {'v': 2}, 'now')
        row = self.store.connection.execute('SELECT * FROM outbox').fetchone()
        self.assertEqual(first, second)
        self.assertEqual(json.loads(row['reasons_json']), ['new match', 'KEV added'])
        self.assertEqual(row['urgency'], 'urgent')
        self.assertEqual(row['due_at'], 'now')
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.connection.execute(
                "INSERT INTO outbox(pair_key,urgency,reasons_json,body_json,due_at) VALUES ('w|c','normal','[]','{}','now')")
        self.store.connection.execute("UPDATE outbox SET sent_at='now'")
        with self.store.transaction():
            self.assertNotEqual(first, self.store.queue('w|c', 'normal', ['correction'], {}, 'later'))
