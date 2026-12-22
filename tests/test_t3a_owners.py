from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
import zlib
from unittest.mock import Mock, patch

import cornicen
from cornicen import cli
from cornicen.config import Config
from cornicen.engine import Engine
from cornicen.identity import AliasMap
from cornicen.model import FetchStatus, IngestResult, Notification, Origin
from cornicen.notify.file import FileNotifier
from cornicen.render import render
from cornicen.scheduler import Scheduler
from cornicen.store import Store, TransactionAborted
from cornicen.watchlist import load_document
from tests.replay.harness import FakeClock
from tests.test_t3a_reload import B, BOTH, CVE, REJECTED, RETRIES, WATCH, WATCH_TEXT, WATCH_VERSION, example_record


OLD = 'CVE-2097-81992'
BASE = 'base-src' in Path(cornicen.__file__).parts
NOW = datetime(2099, 1, 6, 7, tzinfo=timezone.utc)


# v0.16.0 captures include every row in every table and every raw JSONL field.
# The accompanying assertions pin logical identities, durable IDs and bodies.
BASE_SNAPSHOTS = {
    'order all': '8dc38686f503419b833f282bbc95342b0c1a848fc72412f894adac2026b48113',
    'raw all': '420361e8650f544f629d1f4f378811182f8853144d0c9528dcc539ae06711877',
    'order kev': 'fb96a78abc286ab5a76e008bf89a5cf694245ea5134e9ea96e1de22e862ddfd4',
    'raw kev': '01d34769dd663e5ce823c32e845d061ffa96f54b26fe9058edede9a992de641c',
    'order epss': '6eb0752b54b600e0ecdbf769d76fe4e5ca5707d1ad8798007b4a81efaea69bc5',
    'raw epss': 'e3366d36bdf5e28c657c499ddf1887dbe7c8cd3d1ba60694e50bf8c9683aacb6',
    'order coverage': '3e8cae6691e61213f9a7a5f3c862a67dd2a19b5f269ec8741d2fcaaf8efc77d0',
    'raw coverage': 'a076c37f609fff8f5bee5677c530bc25b3fcbd66f0d71777f2c735babfd7b773',
    'finalizer entry': '135288f7b557431d097d15a36815009bed819635a8cf363c48cae53160ebee89',
    'finalizer notices': '6429a5d498b22e5d735b27a60fe8e8d924b77cde649b52553cff9779859801d4',
    'failure flush': 'b548c17dd2bf115b41014e9050af1b8050d27b7f10c1246cd4d0573691807c04',
}


def fingerprint(value):
    # Compare the contents of compressed SQLite records independently of zlib's encoder.
    def decode(blob):
        return json.loads(zlib.decompress(blob))

    return sha256(json.dumps(value, sort_keys=True, default=decode).encode()).hexdigest()


class OwnerTests(unittest.TestCase):
    maxDiff = None

    def fresh(self, *, baseline=True):
        folder = TemporaryDirectory(dir='.')
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.path = self.root / 'invented-watch.toml'
        self.path.write_text(WATCH_TEXT)
        self.config = Config(str(self.root / 'invented.sqlite'), self.path, None, '', 'invented', None)
        self.clock = FakeClock(NOW)
        self.store = Store(self.config.db_path)
        self.addCleanup(self.store.connection.close)
        self.store.migrate()
        self.db = self.store.connection
        self.observer = Store(self.config.db_path, read_only=True)
        self.addCleanup(self.observer.connection.close)
        self.raw = self.root / 'invented-notices.jsonl'
        self.notifier = FileNotifier(self.raw)
        self.engine = Engine(self.store, load_document(self.path)[0], AliasMap(),
                             self.config, self.clock, self.notifier)
        self.logs = []
        feeds = {name: Mock() for name in Scheduler.intervals}
        for feed in feeds.values():
            feed.poll.return_value = []
        self.scheduler = Scheduler(self.engine, feeds, self.clock, self.logs.append)
        self.scheduler.component = 'engine'
        if baseline:
            self.store.set_meta('baseline_complete', '1')
        for name in ('cvelist', 'kev', 'epss'):
            self.db.execute('INSERT INTO cursors VALUES (?,?,?)',
                            (name, 'invented-' + name, NOW.isoformat()))
            self.store.set_meta('complete:' + name, '1')

    def rows(self, sql, params=(), *, observer=True):
        db = self.observer.connection if observer else self.db
        return [dict(row) for row in db.execute(sql, params)]

    def snapshot(self):
        return {row['name']: sorted(self.rows('SELECT * FROM "' + row['name'] + '"'),
                                    key=lambda fields: repr(fields))
                for row in self.rows("SELECT name FROM sqlite_master WHERE type='table'")}

    def notices(self):
        return [json.loads(line) for line in self.raw.read_text().splitlines()] if self.raw.exists() else []

    def order(self, *expected):
        self.assertEqual([(n['key'], n['record_id'], n['reasons']) for n in self.notices()],
                         [(str(i), record, [state]) for i, record, state in expected])

    def assert_base_snapshot(self, key, snapshot):
        # The captures predate matching revision 4. Only that cell may differ.
        if not BASE and isinstance(snapshot, dict) and 'meta' in snapshot:
            meta = [dict(row) for row in snapshot['meta']]
            for row in meta:
                if row['k'] == 'applied_matching_revision':
                    self.assertEqual(row['v'], '4', key)
                    row['v'] = '3'
            snapshot = dict(snapshot, meta=meta)
        self.assertEqual(fingerprint(snapshot), BASE_SNAPSHOTS[key], key)

    def outbox(self):
        return self.rows('SELECT * FROM outbox ORDER BY id')

    def health(self, source='watchlist'):
        return self.rows('SELECT * FROM health WHERE source=?', (source,))

    def prior(self, source, state='unhealthy', detail='Invented previous outage'):
        self.db.execute('INSERT OR REPLACE INTO health VALUES (?,?,?,?)',
                        (source, state, NOW.isoformat(), detail))

    def work(self, cve=CVE, source='watchlist', *, attempts=1):
        record = example_record('8.2.90')
        record['cveMetadata']['cveId'] = cve
        self.store.put_record(cve, record, NOW.isoformat())
        self.db.execute('INSERT INTO kev VALUES (?,?)',
                        (cve, json.dumps({'cveID': cve, 'dateAdded': '2099-01-06'})))
        self.db.execute('INSERT INTO retry_queue VALUES (?,?,?,?,?)',
                        (source, cve, attempts, NOW.isoformat(), 'Invented initial retry'))

    def old_record(self):
        self.db.execute('INSERT INTO records VALUES (?,?,?)',
                        (OLD, '{}', '2097-01-06T07:00:00+00:00'))

    def fault(self, target, *, action='ABORT'):
        self.db.execute('DROP TRIGGER IF EXISTS invented_owner_fault')
        self.db.execute(f"""CREATE TRIGGER invented_owner_fault BEFORE {target}
                        BEGIN SELECT RAISE({action}, 'Invented owner fault'); END""")

    def fault_retention(self):
        self.old_record()
        self.fault(f"DELETE ON records WHEN OLD.id='{OLD}'")

    def unchanged(self, *sources):
        return [IngestResult(source, FetchStatus.COMPLETE, Origin.DELTA, None, self.clock(),
                             unchanged=True) for source in sources]

    def failed_cycle(self, ingests=(), *, error=sqlite3.IntegrityError):
        with self.assertRaises(error) as caught:
            self.engine.run_cycle(ingests)
        if error is sqlite3.IntegrityError:
            self.assertEqual(str(caught.exception), 'Invented owner fault')
        before_flush = self.snapshot()
        self.scheduler._failed_cycle(caught.exception)
        return before_flush

    def check_finalizer_faults(self):
        targets = {
            'epss': "UPDATE ON health WHEN OLD.source='epss'",
            'kev': "INSERT ON health WHEN NEW.source='kev' AND NEW.state='healthy'",
            'retention': f"DELETE ON records WHEN OLD.id='{OLD}'",
            'watchlist': "INSERT ON health WHEN NEW.source='watchlist' AND NEW.state='healthy'",
        }
        for name, target in targets.items():
            with self.subTest(fault=name):
                self.fresh()
                for source in ('cvelist', 'kev', 'epss', 'watchlist'):
                    self.prior(source, 'healthy' if source == 'epss' else 'unhealthy')
                self.work()
                self.old_record()
                self.fault(target)
                before = self.snapshot()
                failed = self.failed_cycle(self.unchanged('cvelist', 'kev', 'epss'))
                after = self.snapshot()
                self.assert_base_snapshot('finalizer entry', failed)
                self.assertEqual(failed['retry_queue'], [])
                self.assertEqual([(r['record_id'], r['state']) for r in failed['pairs']],
                                 [(CVE, 'affected')])
                self.assertEqual([(r['record_id'], r['type']) for r in failed['events']],
                                 [(CVE, 'new match')])
                self.assertEqual([(r['id'], r['sent_at'], r['attempts']) for r in failed['outbox']],
                                 [(1, None, 0)])
                for table in before.keys() - {'retry_queue', 'pairs', 'events', 'outbox',
                                               'sqlite_sequence', 'outbox_event_keys', 'epss_crossings'}:
                    self.assertEqual(failed[table], before[table], table)
                self.assertEqual(failed['epss_crossings'][0]['record_id'], CVE)
                self.assertEqual(failed['outbox_event_keys'][0]['outbox_id'], 1)
                self.order((1, CVE, 'new match'), (2, 'engine', 'unhealthy'))
                self.assertEqual([(r['id'], r['attempts'], r['sent_at']) for r in self.outbox()],
                                 [(i, 1, NOW.isoformat()) for i in (1, 2)])
                for table in before.keys() - {'events', 'outbox', 'sqlite_sequence', 'outbox_event_keys',
                                               'health', 'meta', 'pairs'}:
                    self.assertEqual(after[table], failed[table], table)
                self.assertEqual(self.notices()[0]['body'], json.loads(failed['outbox'][0]['body_json']))
                self.assertEqual(self.notices()[1]['body'], json.loads(self.outbox()[1]['body_json']))
                self.assertEqual(self.notices()[1]['body'], {
                    'record_id': 'engine', 'state': 'unhealthy', 'detail': 'processing cycle failed',
                    'reason': 'failed', 'error': 'IntegrityError', 'since': '2099-01-06T07:00Z'})
                self.assert_base_snapshot('finalizer notices', self.notices())
                engine, = (r for r in after['health'] if r['source'] == 'engine')
                failure = json.loads(self.logs[-1])
                base_message = 'Invented owner fault'
                public_message = '[redacted] owner [redacted]'
                self.assertEqual(failure, {'time': NOW.isoformat(), 'component': 'engine',
                                           'error': 'IntegrityError', 'message': public_message})
                self.assertEqual(engine['detail'], 'IntegrityError: ' + (base_message if BASE else public_message))
                # Normalize the exact authorized A4 change and compare every other field.
                engine['detail'] = 'IntegrityError: ' + base_message
                self.assert_base_snapshot('failure flush', after)

    def test_watch_retry_commit_survives_finalizer_faults(self):
        self.check_finalizer_faults()

    def test_retry_owners_commit_before_next_record(self):
        with self.subTest(owner="cursor completion"):
            self.fresh()
            for source, record_id in zip(('cvelist', 'kev', 'watchlist'), ('CVE-2099-81994', B, CVE)):
                self.work(record_id, source=source)
                self.store.set_meta('pending_ingest:' + source, json.dumps(
                    {'cursor': 'invented-retry-' + source, 'content_time': NOW.isoformat()}))
            finish = self.engine._finish_health
            isolated = self.engine._isolated
            seen = []

            def inspect_record(source, *args, **kwargs):
                for previous in seen:
                    self.assertEqual(self.rows('SELECT value FROM cursors WHERE source=?', (previous,)),
                                     [{'value': 'invented-retry-' + previous}])
                    self.assertEqual(self.rows('SELECT * FROM retry_queue WHERE source=?', (previous,)), [])
                seen.append(source)
                return isolated(source, *args, **kwargs)

            def inspect():
                self.assertEqual(self.rows('SELECT * FROM retry_queue'), [])
                self.assertEqual({r['source']: r['value'] for r in self.rows('SELECT * FROM cursors')},
                                 dict(epss='invented-epss', **{
                                     s: 'invented-retry-' + s for s in ('cvelist', 'kev', 'watchlist')}))
                self.assertEqual(self.rows("SELECT * FROM meta WHERE k LIKE 'pending_ingest:%'"), [])
                return finish()

            with (patch.object(self.engine, '_isolated', side_effect=inspect_record),
                  patch.object(self.engine, '_finish_health', side_effect=inspect) as finalize):
                self.engine.run_cycle([])
            finalize.assert_called_once()
            self.assertEqual(seen, ['cvelist', 'kev', 'watchlist'])

        with self.subTest(owner="hard rollback on the second watch-list record"):
            self.fresh()
            self.work()
            self.work(B)
            self.fault(f"DELETE ON retry_queue WHEN OLD.record_id='{B}'", action='ROLLBACK')
            failed = self.failed_cycle(error=TransactionAborted)
            self.assertEqual([(r['record_id'], r['attempts']) for r in failed['retry_queue']], [(B, 1)])
            self.assertEqual([r['record_id'] for r in failed['pairs']], [CVE])
            self.order((1, CVE, 'new match'), (2, 'engine', 'unhealthy'))

        self.fresh()
        self.work()
        self.db.execute('DELETE FROM kev')
        self.db.execute('DELETE FROM records')
        self.fault("INSERT ON events WHEN NEW.record_id='records'")
        with self.assertRaisesRegex(sqlite3.IntegrityError, 'Invented owner fault'):
            self.engine.run_cycle([])
        self.assertEqual(self.health('records')[0]['detail'], f'Missing stored record: {CVE}')
        self.assertEqual(self.rows('SELECT * FROM events'), [])
        self.assertEqual(self.outbox(), [])

    def check_orders(self):
        cases = {
            'all': [('cvelist', 'healthy'), ('kev', 'healthy'), ('epss', 'healthy'), ('watchlist', 'healthy')],
            'kev': [('kev', 'unhealthy'), ('watchlist', 'healthy')],
            'epss': [('epss', 'unhealthy'), ('watchlist', 'healthy')],
            'coverage': [('watchlist', 'healthy'), ('epss', 'unhealthy')],
        }
        for variant, health in cases.items():
            with self.subTest(variant=variant):
                self.fresh()
                self.work()
                self.prior('watchlist')
                if variant == 'all':
                    for source in ('cvelist', 'kev', 'epss'):
                        self.prior(source)
                    ingests = self.unchanged('cvelist', 'kev', 'epss')
                elif variant == 'coverage':
                    self.db.execute("DELETE FROM cursors WHERE source='epss'")
                    ingests = []
                else:
                    ingests = [IngestResult(variant, FetchStatus.FAILED, Origin.DELTA, None,
                                            NOW, errors=('Invented feed failure',))]
                self.engine.run_cycle(ingests)
                self.order((1, CVE, 'new match'),
                           *((i, record, state) for i, (record, state) in enumerate(health, 2)))
                for i, (component, state) in enumerate(health, 2):
                    row = self.outbox()[i - 1]
                    self.assertEqual((row['id'], row['pair_key'], row['attempts'], row['sent_at']),
                                     (i, f'|{component}|health|1', 1, NOW.isoformat()))
                    self.assertEqual(self.store.get_meta('health_episode:' + component), '1')
                    expected = {'record_id': component, 'state': state,
                                'since': '2099-01-06T07:00Z'}
                    if state == 'healthy':
                        expected.update(reason='recovered', detail='component recovered')
                    else:
                        expected.update(reason='incomplete' if variant == 'coverage' else 'failed',
                                        detail={'kev': 'KEV fetch failed',
                                                'epss': 'EPSS fetch failed'}[component])
                    self.assertEqual(json.loads(row['body_json']), expected)
                    self.assertEqual(self.notices()[i - 1]['body'], expected)
                self.assertEqual(self.notices()[0]['body'], json.loads(self.outbox()[0]['body_json']))
                self.assert_base_snapshot('order ' + variant, self.snapshot())
                self.assert_base_snapshot('raw ' + variant, self.notices())

    def test_watch_notice_order_matches_base(self):
        self.check_orders()

    def test_review2_cvelist_notice_precedes_watch_retry_notice(self):
        self.check_orders()

    def test_review2_non_watch_writes_keep_base_transactions(self):
        self.check_finalizer_faults()

    def test_watch_verdict_reconciles_after_failed_finalizer(self):
        for baseline, fail_fallback in ((True, False), (False, False), (False, True)):
            with self.subTest(baseline=baseline, fail_fallback=fail_fallback):
                self.fresh(baseline=baseline)
                self.prior('watchlist')
                self.work()
                self.fault_retention()
                failed = self.failed_cycle()
                self.assertEqual(failed['health'][0]['state'], 'unhealthy')
                self.order((1, CVE, 'new match'), (2, 'engine', 'unhealthy'))
                self.db.execute('DROP TRIGGER invented_owner_fault')
                if fail_fallback:
                    if BASE:
                        continue  # The base has no fallback enqueue to fault.
                    self.fault("INSERT ON events WHEN NEW.record_id='watchlist'")
                    before = self.snapshot()
                    with self.assertRaisesRegex(sqlite3.IntegrityError, 'Invented owner fault'):
                        self.engine.run_cycle([])
                    self.assertEqual(self.snapshot(), before)
                    self.assertIsNone(self.store.get_meta('baseline_complete'))
                    self.db.execute('DROP TRIGGER invented_owner_fault')
                self.engine.run_cycle([])
                expected = [(1, CVE, 'new match'), (2, 'engine', 'unhealthy')]
                if not baseline:
                    expected.append((3, 'baseline', 'baseline'))
                if not BASE:
                    expected.append((len(expected) + 1, 'watchlist', 'healthy'))
                    self.assertEqual(self.health()[0]['detail'], 'No watch-list work pending')
                self.order(*expected)
                before = self.snapshot()
                self.fault("UPDATE ON health WHEN OLD.source='watchlist'")
                self.engine.run_cycle([])
                self.assertEqual(self.snapshot(), before)
                if not baseline:
                    self.scheduler.tick()
                    self.order(*expected, (len(expected) + 1, 'engine', 'healthy'))

    def test_no_slot_recovery_after_unmarked_legacy_rejection(self):
        self.fresh(baseline=False)
        with self.store.transaction():
            self.engine._health('watchlist', 'unhealthy', 'Invented legacy outage')
        self.engine._flush()
        legacy = self.outbox()[0]
        self.assertIsNotNone(legacy['sent_at'])
        legacy_body = json.loads(legacy['body_json'])
        self.assertEqual(legacy_body['reason'], 'rejected')
        self.assertNotIn('explicit', legacy_body)
        self.work()  # An older database can have retry work without last_error metadata.
        for key in ('watchlist_rejected', 'last_error:watchlist'):
            self.assertIsNone(self.store.get_meta(key))
        self.fault_retention()

        failed = self.failed_cycle()
        self.assertFalse(failed['retry_queue'])
        self.assertIsNone(self.store.get_meta('baseline_complete'))
        self.assertEqual(self.health()[0]['state'], 'unhealthy')
        self.order((1, 'watchlist', 'unhealthy'), (2, CVE, 'new match'), (3, 'engine', 'unhealthy'))

        self.db.execute('DROP TRIGGER invented_owner_fault')
        self.engine.run_cycle([])
        self.order((1, 'watchlist', 'unhealthy'), (2, CVE, 'new match'), (3, 'engine', 'unhealthy'),
                   (4, 'baseline', 'baseline'), (5, 'watchlist', 'healthy'))
        self.assertEqual(self.health()[0]['state'], 'healthy')
        self.assertEqual(self.outbox()[0], legacy)

    def test_ordinary_health_notice_uses_enqueue_time(self):
        self.fresh()
        self.clock.now = NOW + timedelta(seconds=59, milliseconds=900)
        stored_time = self.clock().isoformat()

        def cross_minute_boundary():
            self.clock.now += timedelta(milliseconds=200)

        self.db.create_function('invented_cross_minute', 0, cross_minute_boundary)
        self.db.execute("""CREATE TRIGGER invented_kev_clock AFTER INSERT ON health
                        WHEN NEW.source='kev' AND NEW.state='unhealthy'
                        BEGIN SELECT invented_cross_minute(); END""")
        self.engine.run_cycle([IngestResult('kev', FetchStatus.FAILED, Origin.CATALOG, None,
                                           self.clock(), errors=('Invented catalog timeout',))])
        self.assertEqual(self.health('kev')[0]['since'], stored_time)
        self.assertEqual(self.clock(), NOW + timedelta(minutes=1, milliseconds=100))
        raw, = (notice for notice in self.notices() if notice['record_id'] == 'kev')
        self.assertEqual((raw['body']['since'], render(Notification(**raw))[1]),
                         ('2099-01-06T07:01Z', 'kev: unhealthy — failed since 2099-01-06T07:01Z'))

    def test_failed_flush_reconciles_only_current_unsent_same_state_episode(self):
        for refusal, correct_detail in ((False, False), (True, False), (True, True)):
            with self.subTest(refusal=refusal, correct_detail=correct_detail):
                self.fresh()
                self.work()
                self.path.write_text('[invented broken')
                send = self.notifier.send

                def refuse_watch(notice):
                    return False if notice.record_id == 'watchlist' else send(notice)

                with patch.object(self.notifier, 'send', side_effect=refuse_watch):
                    self.scheduler._reload()
                    self.engine._flush()
                self.assertEqual(json.loads(self.outbox()[0]['body_json'])['detail'], BOTH)
                stamp = self.store.get_meta('watchlist_rejected')
                self.clock.now += timedelta(minutes=1)
                self.fault_retention()
                with patch.object(self.notifier, 'send', side_effect=refuse_watch if refusal else send):
                    failed = self.failed_cycle()
                self.assertEqual(json.loads(failed['outbox'][0]['body_json'])['detail'], BOTH)
                after_flush = self.outbox()[0]
                before = self.snapshot()
                self.db.execute('DROP TRIGGER invented_owner_fault')
                if correct_detail:
                    self.db.execute("UPDATE health SET detail=? WHERE source='watchlist'",
                                    (REJECTED,))
                    self.fault("UPDATE ON health WHEN OLD.source='watchlist'")
                self.engine.run_cycle([])
                self.assertEqual(self.health()[0]['detail'], REJECTED)
                self.assertEqual(self.store.get_meta('watchlist_rejected'), stamp)
                self.assertEqual(self.snapshot()['events'], before['events'])
                after = self.outbox()[0]
                if refusal:
                    self.order((2, CVE, 'new match'), (3, 'engine', 'unhealthy'))
                    self.assertEqual(after, dict(after_flush, body_json=after['body_json']))
                    self.assertEqual(after['attempts'], 2)
                    self.assertEqual(after['next_attempt_at'], '2099-01-06T07:03:00+00:00')
                    self.assertEqual(json.loads(after['body_json']), {
                        'record_id': 'watchlist', 'state': 'unhealthy', 'detail': REJECTED,
                        'reason': 'rejected', 'explicit': True, 'since': '2099-01-06T07:00Z'})
                    self.clock.now += timedelta(minutes=2)
                    self.engine.run_cycle([])
                    self.order((2, CVE, 'new match'), (3, 'engine', 'unhealthy'), (1, 'watchlist', 'unhealthy'))
                    self.assertEqual(self.notices()[-1]['body'], json.loads(after['body_json']))
                else:
                    self.order((1, 'watchlist', 'unhealthy'), (2, CVE, 'new match'),
                               (3, 'engine', 'unhealthy'))
                    self.assertEqual(self.notices()[0]['body'], json.loads(after_flush['body_json']))
                    self.assertEqual(after, after_flush)
                self.fault("UPDATE ON health WHEN OLD.source='watchlist'")
                before = self.snapshot()
                self.engine.run_cycle([])
                self.assertEqual(self.snapshot(), before)

    def test_opposite_state_watch_history_keeps_base_delivery(self):
        self.fresh()
        self.work()
        with self.store.transaction():
            self.engine._health('watchlist', 'unhealthy', 'Invented pending work',
                                'incomplete' if BASE else 'retries')
        with patch.object(self.notifier, 'send', return_value=False):
            self.engine._flush()
        old = self.outbox()[0]
        self.engine.run_cycle([])
        self.order((2, CVE, 'new match'), (3, 'watchlist', 'healthy'))
        self.assertEqual(self.outbox()[0], old)
        self.clock.now += timedelta(minutes=1)
        self.engine.run_cycle([])
        self.order((2, CVE, 'new match'), (3, 'watchlist', 'healthy'), (1, 'watchlist', 'unhealthy'))
        self.assertEqual(self.notices()[-1]['body'], json.loads(old['body_json']))
        self.assertEqual(self.notices()[-1]['body']['detail'],
                         'watch list reload rejected' if BASE else RETRIES)

    def CLI(self, *args):
        out, err = StringIO(), StringIO()
        with (patch.object(cli, 'load_config', return_value=self.config),
              patch.object(cli, 'datetime', wraps=datetime) as fake_datetime,
              redirect_stdout(out), redirect_stderr(err)):
            fake_datetime.now.return_value = self.clock()
            code = cli.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def check_local(self, detail):
        self.assertEqual((self.health()[0]['state'], self.health()[0]['detail']), ('unhealthy', detail))
        code, output, _ = self.CLI('status', '--json')
        self.assertEqual(code, 0)
        watch = json.loads(output)['sources']['watchlist']
        self.assertEqual((watch['state'], watch['detail']), ('unhealthy', detail))
        _, output, _ = self.CLI('status')
        self.assertIn(f'watchlist: unhealthy; {detail}', output)

    def test_T_A2c_surviving_rejection_detail(self):
        for fault in (False, True):
            with self.subTest(fault=fault):
                self.fresh()
                self.work()
                self.path.write_text('[invented broken')
                self.scheduler._reload()
                stamp = self.store.get_meta('watchlist_rejected')
                detail = 'Invented historical rematch detail'
                self.store.set_meta('last_error:watchlist', detail)
                if fault:
                    self.fault_retention()
                    self.failed_cycle()
                    self.db.execute('DROP TRIGGER invented_owner_fault')
                self.engine.run_cycle([])
                self.assertEqual(self.store.get_meta('watchlist_rejected'), stamp)
                self.assertIsNotNone(stamp)
                for table in ('retry_queue', 'dead_letters'):
                    self.assertEqual(self.rows(f'SELECT * FROM {table}'), [])
                self.check_local(f'{REJECTED}; last error: {detail}')
                self.assertEqual([n['body']['state'] for n in self.notices()
                                  if n['record_id'] == 'watchlist'], ['unhealthy'])

    def test_watch_dead_letter_keeps_local_detail_and_safe_body(self):
        for rejected in (False, True):
            with self.subTest(rejected=rejected):
                self.fresh()
                self.work()
                self.work(B, attempts=3)
                if rejected and not BASE:
                    self.path.write_text('[invented broken')
                    self.scheduler._reload()
                rematch = self.engine._rematch_record
                sentinel = 'Invented record detail sentinel'
                detail = f'; last error: ValueError: {sentinel}'

                def broken(record, record_id, **kwargs):
                    if record_id == B:
                        raise ValueError(sentinel)
                    return rematch(record, record_id, **kwargs)

                reason = 'rejected+retries' if rejected else 'retries'
                with patch.object(self.engine, '_rematch_record', side_effect=broken):
                    self.engine.run_cycle([])
                    self.assertEqual(self.rows('SELECT attempts FROM retry_queue'), [{'attempts': 4}])
                    pending = 'Incomplete ingest; retry pending'
                    self.check_local(pending + ('; ' + REJECTED if rejected and not BASE else '') + detail)
                    self.engine.run_cycle([])
                    self.assertEqual(self.rows('SELECT * FROM retry_queue'), [])
                    self.assertEqual(self.rows('SELECT attempts FROM dead_letters'), [{'attempts': 5}])
                    dead = f'Dead-letter records: {B}; failed after 5 attempts' + detail
                    self.check_local(dead)
                    self.engine.run_cycle([])
                    self.check_local(dead)
                notice, = [n for n in self.notices() if n['record_id'] == 'watchlist']
                if not BASE:
                    expected = BOTH if rejected else RETRIES
                    self.assertEqual((notice['body']['reason'], notice['body']['detail'],
                                      render(Notification(**notice))[1]), (reason, expected, expected))
                if not rejected:
                    self.clock.now += timedelta(days=1)
                    self.engine.run_cycle(self.unchanged('cvelist', 'kev', 'epss'))
                    self.assertEqual([n['reasons'] for n in self.notices() if n['record_id'] == 'watchlist'],
                                     [['unhealthy'], ['healthy']])

    def reject(self):
        self.path.write_text('[invented broken')
        self.scheduler.tick()
        return self.store.get_meta('watchlist_rejected')

    def write_edit(self):
        self.path.write_text(WATCH_TEXT.replace('8.2.90', '8.2.91'))

    def seed_edit_match(self):
        self.store.put_record(CVE, example_record(), NOW.isoformat())
        self.db.execute('INSERT INTO kev VALUES (?,?)',
                        (CVE, json.dumps({'cveID': CVE, 'dateAdded': '2099-01-06'})))

    def test_identity_cache_failure_retries_the_unapplied_edit(self):
        from cornicen.applicability import watch_identities

        self.fresh()
        self.seed_edit_match()  # A fictional KEV record makes the match due on the next tick.
        self.write_edit()
        failures = []

        def fail_once(watch, aliases):
            if watch.version == '8.2.91' and not failures:
                failures.append(watch.version)
                raise ValueError('Invented identity cache failure')
            return watch_identities(watch, aliases)

        def committed_version():
            return json.loads(self.observer.get_meta('applied_watches'))[0]['version']

        with patch('cornicen.engine.applicability.watch_identities', side_effect=fail_once):
            with self.assertRaisesRegex(ValueError, 'Invented identity cache failure') as caught:
                self.scheduler.tick()
            self.scheduler._failed_cycle(caught.exception)
            in_memory = self.engine.watches[0].version
            self.assertEqual(failures, ['8.2.91'])
            self.assertEqual(committed_version(), '8.2.90')
            self.order((1, 'engine', 'unhealthy'))
            self.scheduler.tick()

        matches = [(n['key'], n['reasons']) for n in self.notices() if n['record_id'] == CVE]
        self.assertEqual((in_memory, committed_version(), matches),
                         ('8.2.90', '8.2.91', [('2', ['new match'])]))

    def test_failed_alias_reload_rematches_unchanged_watches_on_next_tick(self):
        self.fresh()
        alternate = 'fictional-alternate'
        record = example_record(version=WATCH_VERSION)
        record['containers']['cna']['affected'][0]['product'] = alternate
        self.store.put_record(CVE, record, self.clock().isoformat())
        self.db.execute('INSERT INTO kev VALUES (?,?)',
                        (CVE, json.dumps({'cveID': CVE, 'dateAdded': '2099-01-06'})))
        old_watches = self.engine.watches
        old_cache = self.engine._watch_identities
        old_version = self.engine._identity_version
        path = self.root / 'invented-aliases.toml'
        path.write_text('version = "invented-alias-version"\n[[alias]]\n'
                        f'identities = ["invented-vendor:{alternate}", "invented-vendor:{WATCH}"]\n')
        self.engine.aliases = AliasMap.load(builtin=False, extra=path)
        self.path.write_text(WATCH_TEXT + '# Invented equivalent rewrite\n')
        self.assertEqual(load_document(self.path)[0], old_watches)
        self.assertNotEqual(self.scheduler._stamp(), self.scheduler.watch_stamp)

        build = self.engine._cache_watch_identities
        fault = ValueError('Invented first cache build failure')

        def fail_first_build():
            if cache.call_count == 1:
                raise fault
            build()

        with patch.object(self.engine, '_cache_watch_identities', side_effect=fail_first_build) as cache:
            with self.assertRaises(ValueError) as caught:
                self.scheduler.tick()
        self.assertIs(caught.exception, fault)
        restored = self.engine.watches, self.engine._watch_identities, self.engine._identity_version
        self.scheduler._failed_cycle(caught.exception)
        self.scheduler.tick()
        self.order((1, 'engine', 'unhealthy'), (2, CVE, 'new match'), (3, 'engine', 'healthy'))
        self.assertIs(restored[0], old_watches)
        self.assertIs(restored[1], old_cache)
        self.assertIs(restored[2], old_version)
        cache.assert_called_once_with()

    def test_reload_retry_drains_in_same_tick(self):
        self.fresh()
        self.seed_edit_match()
        self.reject()
        sent = self.outbox()[0]
        since = self.health()[0]['since']
        self.clock.now += timedelta(minutes=1)
        self.write_edit()
        rematch, cycle = self.engine._rematch_record, self.engine.run_cycle
        attempts = []

        def intermittent(*args, **kwargs):
            attempts.append(args[1])
            if len(attempts) == 1:
                raise ValueError('Invented transient rematch')
            return rematch(*args, **kwargs)

        def inspect(*args, **kwargs):
            self.assertIsNone(self.observer.get_meta('watchlist_rejected'))
            self.assertEqual(self.health()[0]['state'], 'unhealthy')
            self.assertEqual(self.health()[0]['since'], since)
            self.assertEqual(self.rows('SELECT record_id FROM retry_queue'), [{'record_id': CVE}])
            self.assertEqual(self.outbox()[0], sent)
            if not BASE:
                row = self.outbox()[1]
                self.assertEqual((row['id'], row['sent_at'], row['pair_key']),
                                 (2, None, '|watchlist|health|2'))
                self.assertEqual(json.loads(row['body_json'])['since'], '2099-01-06T07:00Z')
            return cycle(*args, **kwargs)

        with (patch.object(self.engine, '_rematch_record', side_effect=intermittent),
              patch.object(self.engine, 'run_cycle', side_effect=inspect)):
            self.scheduler.tick()
        self.assertEqual(attempts, [CVE, CVE])
        self.assertEqual(self.rows('SELECT * FROM retry_queue'), [])
        self.assertEqual(self.outbox()[0], sent)
        if BASE:
            self.order((1, 'watchlist', 'unhealthy'), (2, CVE, 'new match'), (3, 'watchlist', 'healthy'))
        else:
            self.order((1, 'watchlist', 'unhealthy'), (2, 'watchlist', 'unhealthy'),
                       (3, CVE, 'new match'), (4, 'watchlist', 'healthy'))
            self.assertEqual(self.notices()[1]['body']['detail'], RETRIES)
        before = self.snapshot()
        self.engine.run_cycle([])
        self.assertEqual(self.snapshot(), before)

    def test_startup_requires_current_document_proof_to_clear_rejection(self):
        for variant in ('direct', 'direct reload', 'plain', 'same', 'bound', 'bad load',
                        'bad bind', 'stale', 'mismatched path', 'mismatched inputs', 'commit'):
            with self.subTest(variant=variant):
                self.fresh()
                self.seed_edit_match()
                stamp = self.reject()
                before = self.snapshot()
                if variant == 'direct':
                    candidate = Engine(self.store, self.engine.watches, AliasMap(),
                                       self.config, self.clock, self.notifier)
                    self.assertEqual(self.snapshot(), before)
                    self.assertEqual((candidate._pending_report.events,
                                      candidate._pending_report.health_changes), ([], []))
                    continue
                if variant == 'direct reload':
                    self.write_edit()
                    self.engine.reload_watches(load_document(self.path)[0])
                    self.assertEqual(self.observer.get_meta('watchlist_rejected'), stamp)
                    if not BASE:
                        self.assertEqual(self.health()[0]['state'], 'unhealthy')
                        self.assertEqual([r['pair_key'] for r in self.outbox()],
                                         ['|watchlist|health|1', f'{WATCH}|{CVE}'])
                    continue
                if variant == 'same':
                    self.path.write_text(WATCH_TEXT)
                elif variant != 'bad load':
                    self.write_edit()
                if variant in ('bound', 'bad bind'):
                    overlay = self.root / 'invented-versions.toml'
                    version = '8.2.91' if variant == 'bound' else 'invented-incompatible'
                    overlay.write_text(f'[[installed]]\nwatch="{WATCH}"\nversion="{version}"\n'
                                       'confirmed=2099-01-06T07:00:00Z\n')
                    self.config = replace(self.config, versions_path=overlay)
                built = []

                def initialize(*args, **kwargs):
                    if variant == 'stale':
                        self.path.write_text('[invented file changed after validation')
                    if not BASE and variant in ('mismatched path', 'mismatched inputs'):
                        proof = kwargs['validated_document']
                        fields = (dict(path=self.root / 'invented-different.toml')
                                  if variant == 'mismatched path' else dict(watches=()))
                        kwargs['validated_document'] = replace(proof, **fields)
                    if variant == 'commit':
                        connection = args[0].connection
                        connection.execute('PRAGMA foreign_keys=ON')
                        connection.execute('CREATE TABLE invented_parent(id PRIMARY KEY)')
                        connection.execute('CREATE TABLE invented_child(id REFERENCES invented_parent '
                                           'DEFERRABLE INITIALLY DEFERRED)')
                    candidate = Engine.__new__(Engine)
                    built.append(candidate)
                    return self.init_candidate(candidate, *args, **kwargs)

                save = Engine._save_watches

                def defer(engine):
                    save(engine)
                    engine.db.execute('INSERT INTO invented_child VALUES (81990)')
                    self.assertEqual(self.observer.get_meta('watchlist_rejected'), stamp)

                hook = defer if variant == 'commit' else save
                with (patch.object(cli, 'Engine', side_effect=initialize),
                      patch.object(cli.Scheduler, 'run', return_value=0) as run,
                      patch.object(cli, '_notifier', return_value=self.notifier),
                      patch.object(Engine, '_save_watches', hook)):
                    code, output, error = self.CLI('run')
                if variant in ('bad load', 'bad bind', 'commit'):
                    self.assertNotEqual(code, 0, (output, error))
                    run.assert_not_called()
                    self.assertEqual(self.observer.get_meta('watchlist_rejected'), stamp)
                    after = self.snapshot()
                    self.assertEqual({table: after[table] for table in before}, before)
                    if variant == 'commit':
                        self.assertEqual((built[0]._pending_report.events,
                                          built[0]._pending_report.health_changes), ([], []))
                    else:
                        self.assertEqual(built, [])
                else:
                    self.assertEqual(code, 0, (output, error))
                    run.assert_called_once()
                    self.assertEqual(self.notices()[0]['key'], '1')
                    if variant in ('stale', 'mismatched path', 'mismatched inputs'):
                        self.assertEqual(self.observer.get_meta('watchlist_rejected'), stamp)
                        self.assertEqual(self.health()[0]['state'], 'unhealthy')
                        self.assertEqual([n['pair_key'] for n in self.outbox()],
                                         ['|watchlist|health|1', f'{WATCH}|{CVE}'])
                    else:
                        self.assertIsNone(self.observer.get_meta('watchlist_rejected'))
                        match = [] if variant == 'same' else [f'{WATCH}|{CVE}']
                        self.assertEqual([n['pair_key'] for n in self.outbox()],
                                         ['|watchlist|health|1', *match, '|watchlist|health|2'])
                        self.assertEqual(self.health()[0]['state'], 'healthy')
                        self.assertEqual(built[0]._pending_report.health_changes, [('watchlist', 'healthy')])

    @staticmethod
    def init_candidate(candidate, *args, **kwargs):
        candidate.__init__(*args, **kwargs)
        return candidate

    def test_cycle_tail_owners_and_delivery_are_unchanged(self):
        acceptance = f'\n[[accept]]\ncve="{B}"\nwatch="{WATCH}"\nreason="Invented exclusion"\nuntil=2099-01-05\n'
        targets = {
            'baseline': "INSERT ON events WHEN NEW.record_id='baseline'",
            'lapse': "INSERT ON events WHEN NEW.type='acceptance lapsed'",
            'refresh': "UPDATE OF dirty ON outbox WHEN NEW.dirty=0",
            'ack': "UPDATE OF sent_at ON outbox WHEN NEW.sent_at IS NOT NULL",
        }
        for variant in (*targets, 'refusal', 'control'):
            with self.subTest(variant=variant):
                self.fresh()
                self.work(B)
                self.engine.run_cycle([])
                self.db.execute("DELETE FROM meta WHERE k='baseline_complete'")
                self.path.write_text(WATCH_TEXT + acceptance)
                self.engine.accepts = load_document(self.path)[1]
                self.work()
                before = self.snapshot()
                if variant in targets:
                    self.fault(targets[variant])
                    with self.assertRaisesRegex(sqlite3.IntegrityError, 'Invented owner fault'):
                        self.engine.run_cycle([])
                else:
                    if variant == 'refusal':
                        with patch.object(self.notifier, 'send', return_value=False):
                            self.engine.run_cycle([])
                    else:
                        self.engine.run_cycle([])
                self.assertEqual(self.rows('SELECT * FROM retry_queue'), [])
                self.assertEqual(self.snapshot()['cursors'], before['cursors'])
                self.assertEqual(self.store.get_meta('baseline_complete'),
                                 None if variant == 'baseline' else '1')
                events = self.snapshot()['events']
                self.assertEqual(sum(r['record_id'] == 'baseline' for r in events),
                                 int(variant != 'baseline'))
                self.assertEqual([r['record_id'] for r in events if r['type'] == 'acceptance lapsed'],
                                 [] if variant in ('baseline', 'lapse') else [B])
                watch_match = [r for r in self.outbox() if r['pair_key'] == f'{WATCH}|{CVE}'][0]
                self.assertEqual(watch_match['attempts'], int(variant in ('refusal', 'control')))
                self.assertEqual(watch_match['sent_at'], NOW.isoformat() if variant == 'control' else None)
                if variant == 'refusal':
                    self.assertEqual(watch_match['next_attempt_at'], '2099-01-06T07:01:00+00:00')
                delivered = [n for n in self.notices() if n['record_id'] == CVE]
                self.assertEqual(len(delivered), int(variant in ('ack', 'control')))
                if delivered:
                    self.assertEqual(delivered[0]['key'], str(watch_match['id']))

    def test_apply_failure_raw_notice_and_persistence_delta(self):
        for prior_rejection in (False, True):
            with self.subTest(prior_rejection=prior_rejection):
                self.fresh()
                self.seed_edit_match()
                if prior_rejection:
                    self.reject()
                self.write_edit()
                self.clock.now += timedelta(minutes=1)
                before, raw = self.snapshot(), self.notices()
                save = self.engine._save_watches

                def fail_late():
                    save()
                    self.assertEqual(self.snapshot(), before)
                    self.assertEqual([r['record_id'] for r in self.rows(
                        'SELECT record_id FROM pairs', observer=False)], [CVE])
                    raise ValueError('Invented late apply fault')

                with patch.object(self.engine, '_save_watches', side_effect=fail_late):
                    with self.assertRaisesRegex(ValueError, 'Invented late apply fault') as failure:
                        self.scheduler.tick()
                self.assertEqual(self.snapshot(), before)
                self.scheduler._failed_cycle(failure.exception)

                component = 'watchlist' if BASE else 'engine'
                self.assertEqual(json.loads(self.logs[-1]), {
                    'time': self.clock().isoformat(), 'component': component, 'error': 'ValueError',
                    'message': '[redacted]' if BASE
                    else 'watch list apply failed (ValueError)',
                })
                detail = ('ValueError: Invented late apply fault' if BASE
                          else 'watch list apply failed (ValueError)')
                if BASE and prior_rejection:
                    self.assertEqual(self.notices(), raw)
                    before['health'][0]['detail'] = detail
                    self.assertEqual(self.snapshot(), before)
                    continue

                event_id = len(raw) + 1
                stamp = self.clock().isoformat()
                body = {'record_id': component, 'state': 'unhealthy',
                        'detail': 'watch list reload rejected' if BASE else 'processing cycle failed',
                        'reason': 'rejected' if BASE else 'failed', 'since': '2099-01-06T07:01Z',
                        'error': 'ValueError'}
                raw.append({'key': str(event_id), 'watch_id': '', 'record_id': component,
                            'reasons': ['unhealthy'], 'urgency': 'health', 'body': body})
                self.assertEqual(self.notices(), raw)
                before['health'].append({'source': component, 'state': 'unhealthy',
                                         'since': stamp, 'detail': detail})
                before['events'].append({'key': f'|{component}|unhealthy|1', 'watch_id': '',
                                         'record_id': component, 'type': 'unhealthy',
                                         'episode': 1, 'created_at': stamp})
                before['meta'].append({'k': 'health_episode:' + component, 'v': '1'})
                before['outbox'].append({
                    'id': event_id, 'pair_key': f'|{component}|health|1', 'urgency': 'health',
                    'reasons_json': '["unhealthy"]', 'body_json': json.dumps(body),
                    'due_at': stamp, 'attempts': 1, 'next_attempt_at': None,
                    'sent_at': stamp, 'enqueued_at': stamp, 'dirty': 0,
                })
                before['sqlite_sequence'] = [{'name': 'outbox', 'seq': event_id}]
                for table in ('health', 'events', 'meta', 'outbox'):
                    before[table].sort(key=repr)
                self.assertEqual(self.snapshot(), before)
