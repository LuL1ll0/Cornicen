"""Advice body extraction, parity, and failure isolation."""

from contextlib import redirect_stderr, redirect_stdout
from dataclasses import asdict, replace
from datetime import datetime, timedelta, timezone
import io
import json
from logging import StreamHandler, getLogger
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from cornicen.applicability import Result, State
from cornicen.config import Config
from cornicen.engine import Engine
from cornicen.identity import AliasMap
from cornicen.model import FetchStatus, IngestResult, Notification, Origin
from cornicen.notify.file import FileNotifier
from cornicen.notify.ntfy import NtfyNotifier
from cornicen.scheduler import Scheduler
from cornicen.store import Store
from cornicen.versions import Scheme
from cornicen.watchlist import Watch
from tools.gen_vocabulary import generate

NOW = datetime(2099, 1, 3, 7, tzinfo=timezone.utc)
CVE = 'CVE-2099-9301'
URL = 'https://vendor.example/adv?page=2'
VENDOR = 'example'
PRODUCT = 'fictional-media'
VERSION = '4.0.0-example'
WATCH = Watch('media', 'Fictional media', ((VENDOR, PRODUCT),), (), VERSION, Scheme.SEMVER, False)
RESULT = Result(State.AFFECTED, False, 'Invented evidence', 'high')


def record(*, cve=CVE, **fields):
    return {'cveMetadata': {'cveId': cve, 'state': 'PUBLISHED', 'dateUpdated': NOW.isoformat()},
            'containers': {'cna': {'title': 'Invented title',
                'affected': [{'vendor': VENDOR, 'product': PRODUCT,
                              'versions': [{'version': WATCH.version, 'status': 'affected'}]}],
                **fields}}}


FIXTURES = Path(__file__).parent / 'fixtures' / 'advice'
LINK = {'url': URL, 'tag': 'vendor-advisory'}


def reference(url=URL, tags=None):
    return {'url': url, 'tags': ['vendor-advisory'] if tags is None else tags}


def prose(value, lang='en'):
    return {'lang': lang, 'value': value}


def ntfy_capture():
    posts = []
    notifier = NtfyNotifier(lambda url, data, headers: posts.append((data.decode(), headers)) or 200,
                            'https://notify.example', 'media', None)
    return notifier, posts


class Capture:
    def __init__(self, notifier=None):
        self.items = []
        self.notifier = notifier

    def send(self, n):
        self.items.append(n)
        return self.notifier is None or self.notifier.send(n)


class AdviceCase(unittest.TestCase):
    def setUp(self):
        self.now = NOW
        self.store = Store(':memory:')
        self.addCleanup(self.store.connection.close)
        self.store.migrate()
        self.store.set_meta('baseline_complete', '1')
        self.db = self.store.connection
        self.capture = Capture()
        self.engine = Engine(
            self.store, (WATCH,), AliasMap.load(False),
            Config(':memory:', Path('unused'), None, 'https://notify.example', 'media', None),
            lambda: self.now, self.capture)

    def ingest(self, raw):
        return self.engine.run_cycle([IngestResult(
            'cvelist', FetchStatus.COMPLETE, Origin.DELTA, None, self.now, (raw,))])

    def seed(self, raw, *, full=False):
        key = raw['cveMetadata']['cveId']
        if full:
            self.db.execute('INSERT OR REPLACE INTO records VALUES (?,?,?)',
                            (key, json.dumps(raw), self.now.isoformat()))
            self.store.dirty_record(key)
        else:
            self.store.put_record(key, raw, self.now.isoformat())

    def body(self, **fields):
        self.seed(record(**fields), full=True)
        return self.engine._body(WATCH, CVE, RESULT)

    def pair_rows(self):
        return self.db.execute("SELECT * FROM outbox WHERE pair_key LIKE 'media|%' ORDER BY id").fetchall()

    def delivered(self):
        return [Notification(**item) for n in self.capture.items
                for item in n.body.get('items', [asdict(n)]) if item['record_id'] == CVE]

    def due(self):
        self.now += timedelta(hours=2)
        return self.engine.run_cycle([])

    def assert_clean_diagnostics(self, *tokens):
        metadata = self.db.execute('SELECT * FROM meta').fetchall()
        retries = self.db.execute('SELECT * FROM retry_queue').fetchall()
        health = self.db.execute('SELECT * FROM health').fetchall()
        from cornicen import cli
        output = io.StringIO()
        with redirect_stdout(output):
            cli.status_json(self.store, self.now, self.engine.config)
        for token in tokens:
            for value in (metadata, retries, health):
                self.assertNotIn(token, repr(list(map(tuple, value))))
            self.assertNotIn(token, output.getvalue())


class AdviceBodyTests(AdviceCase):
    def test_a6_cleaning_and_json_byte_cap(self):
        body = self.body(solutions=[
            prose('\u202e\t'), prose('Install release 2')],
            workarounds=[prose('  A\x00B\x85C\u202eD\u2028E\u2029F\ud800G\u200dH  ')])
        self.assertEqual(body['advice']['solution'], {'text': 'Install release 2', 'clipped': False})
        self.assertEqual(body['advice']['workaround'], {'text': 'A B C D E F G H', 'clipped': False})
        json.dumps(body, ensure_ascii=False).encode('utf-8')
        for text, expected, clipped in (
            ('a' * 1022, 'a' * 1022, False),
            ('a' * 1023, 'a' * 1022, True),
            ('\\' * 512, '\\' * 511, True),
            ('a' * 1010 + '😀', 'a' * 1010 + '😀', False),
            ('a' * 1010 + '😀é', 'a' * 1010 + '😀', True),
            ('a' * 1011 + '😀', 'a' * 1011, True),
        ):
            with self.subTest(length=len(text), clipped=clipped):
                value = self.body(solutions=[prose(text)])['advice']['solution']
                self.assertEqual(value, {'text': expected, 'clipped': clipped})
                self.assertLessEqual(len(json.dumps(value['text'], ensure_ascii=True)), 1024)
        self.ingest(record(solutions=[prose('\u202e\t'), prose('Install release 2')]))
        self.due()
        only, = self.delivered()
        self.assertEqual(only.body['advice']['solution']['text'], 'Install release 2')

    def test_a7_provider(self):
        for name in ('example\nOther', 'a' * 33, 'fictional*cna', 'fictional_cna-1'):
            with self.subTest(name=name):
                body = self.body(providerMetadata={'shortName': name}, references=[reference()])
                self.assertEqual(body['advice']['source'],
                                 name if name == 'fictional_cna-1' else 'CNA')

    def test_a11_stored_shapes_and_file_delivery(self):
        with TemporaryDirectory(dir='.') as directory:
            file = Path(directory) / 'alerts.jsonl'
            notifier = FileNotifier(file)
            cases = (
                ({'references': [{**reference(), 'extra': 'unused'}, reference(URL + 'x')]},
                 {'source': 'CNA', 'link': LINK}),
                ({'references': [reference('http://vendor.example')], 'solutions': [prose('Update version')]},
                 {'source': 'CNA', 'solution': {'text': 'Update version', 'clipped': False}}),
                ({'references': [reference(2)], 'solutions': [prose('\ud800')]}, None),
            )
            for fields, expected in cases:
                with self.subTest(fields=fields):
                    body = self.body(**fields)
                    self.assertTrue(notifier.send(Notification('1', WATCH.id, CVE, ('new match',), 'urgent', body)))
                    self.assertEqual(json.loads(file.read_bytes().splitlines()[-1])['body'].get('advice'), expected)
                    self.assertEqual('advice' in body, expected is not None)

    def test_a11_fail_closed_at_each_boundary(self):
        from cornicen import advice

        notifier, posts = ntfy_capture()
        self.capture.notifier = notifier
        faults = [(point, token) for point in ('select', 'clean_and_cap', 'line')
                  for token in ('fictional-private-marker', 'Update version')]
        for index, (point, token) in enumerate(faults):
            with self.subTest(point=point):
                cve = f'CVE-2099-{9310 + index}'
                raw = record(cve=cve, references=[reference()], solutions=[prose('Update version')])
                self.seed(raw)
                self.assertEqual(self.engine._record(cve)['containers']['cna']['references'], [reference()])
                capture = io.StringIO()
                heartbeat = []
                feeds = {name: SimpleNamespace(poll=lambda now: ()) for name in Scheduler.intervals}
                scheduler = Scheduler(self.engine, feeds, clock=lambda: self.now,
                                      output=heartbeat.append)
                handler = StreamHandler(capture)
                logger = getLogger()
                logger.addHandler(handler)
                try:
                    with patch.object(advice, point, side_effect=ValueError(token)) as fault, \
                            redirect_stderr(capture), redirect_stdout(capture):
                        self.engine._evaluate(raw, cve)
                        self.now += timedelta(days=1)
                        scheduler.tick()
                        self.assertGreater(fault.call_count, 0)
                        self.assert_clean_diagnostics(token)
                finally:
                    logger.removeHandler(handler)
                self.assertNotIn(token, capture.getvalue())
                self.assertIn('health_details', json.loads(heartbeat[-1]))
                self.assertNotIn(token, '\n'.join(heartbeat))
                match = [message for message, _ in posts if cve in message]
                self.assertEqual(len(match), 1)
                self.assertIn('Why: new match', match[0])
                self.assertNotIn('Advisory (', match[0])

    def test_a11_line_failure_preserves_other_digest_member(self):
        from cornicen import advice

        second = 'CVE-2099-9302'
        items = []
        for cve in (CVE, second):
            self.seed(record(cve=cve, references=[reference()]))
            body = self.engine._body(WATCH, cve, RESULT)
            items.append(asdict(Notification(cve, WATCH.id, cve, ('new match',), 'normal', body)))
        digest = Notification('invented-digest', '', 'digest', ('digest',), 'normal', {'items': items})
        legacy = replace(digest, body={
            'items': [dict(item, body={k: v for k, v in item['body'].items() if k != 'advice'})
                      for item in items],
        })
        notifier, posts = ntfy_capture()
        self.assertTrue(notifier.send(legacy))
        original = advice.line

        def fail_first(item, shape, escape):
            if item.record_id == CVE:
                raise ValueError('Invented private marker')
            return original(item, shape, escape)

        with patch.object(advice, 'line', side_effect=fail_first):
            self.assertTrue(notifier.send(digest))
        self.assertEqual(posts[1][0], posts[0][0] + f'\n\nAdvisory (CNA) for {second}: {URL}')

    def test_a16_delivery_title_and_link_from_one_middle_read(self):
        old = record(title='First revision', references=[reference(URL + '1')])
        middle = record(title='Middle revision', references=[reference(URL + '2')])
        end = record(title='Final revision', references=[reference(URL + '3')])
        self.ingest(old)
        row, = self.pair_rows()
        self.now += timedelta(hours=2)
        original = self.engine._record
        observed = []

        def swap(key):
            result = original(key)
            observed.append(result['containers']['cna']['title'])
            if len(observed) <= 2:
                self.seed((middle, end)[len(observed) - 1])
            return result

        with patch.object(self.engine, '_record', side_effect=swap):
            current, = self.engine._delivery_rows([row])
        self.assertEqual(observed, ['First revision', 'Middle revision'])
        self.assertEqual(original(CVE)['containers']['cna']['title'], 'Final revision')
        body = json.loads(current['body_json'])
        self.assertEqual(body['cve_title'], 'Middle revision')
        self.assertEqual(body['advice']['link'], {**LINK, 'url': URL + '2'})

    def test_a17b_exact_link_from_full_and_projected_rows(self):
        for full in (True, False):
            with self.subTest(full=full):
                self.now = NOW
                raw = record(references=[reference()], description='Invented extra field')
                self.seed(raw, full=full)
                self.assertEqual('description' in self.engine._record(CVE)['containers']['cna'], full)
                self.engine._evaluate(raw, CVE)
                row, = self.pair_rows()
                self.assertEqual(json.loads(row['body_json'])['advice']['link'], LINK)
                self.due()
                only, = self.delivered()
                self.assertEqual(only.body['advice']['link'], LINK)
                self.db.execute('DELETE FROM pairs')
                self.db.execute('DELETE FROM events')
                self.db.execute('DELETE FROM outbox')
                self.capture.items.clear()

    def test_a14_vocabulary_matches_base_capture(self):
        self.assertEqual(generate().encode(), (FIXTURES / 'vocabulary.txt').read_bytes())
