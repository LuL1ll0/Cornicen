"""Advice is gated at queue, refresh, and delivery boundaries."""

from dataclasses import asdict, replace
from datetime import timedelta
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from cornicen.accept import Accept
from cornicen.model import FetchStatus, IngestResult, Origin
from cornicen.notify.file import FileNotifier
from cornicen.outbox import Outbox
from tests.replay.harness import load_timeline
from tests.test_advice_body import AdviceCase, CVE, LINK, RESULT, WATCH, record, reference

ADVICE = {'source': 'CNA', 'link': LINK}


class AdviceGateTests(AdviceCase):
    def check_row(self, row, reasons, has_advice):
        self.assertCountEqual(json.loads(row['reasons_json']), reasons)
        self.check_body(json.loads(row['body_json']), has_advice)

    def check_body(self, body, has_advice):
        if has_advice:
            self.assertEqual(body['advice'], ADVICE)
            self.assertEqual(json.dumps(body).count('"advice"'), 1)
        else:
            self.assertNotIn('advice', body)

    def check_stale_advice(self, row, reasons, *, keep_legacy=False):
        legacy = json.loads(row['body_json'])
        stale = dict(legacy, advice=ADVICE)

        def seed_stale():
            self.db.execute('UPDATE outbox SET body_json=? WHERE id=?',
                            (json.dumps(stale), row['id']))

        def stored():
            return self.db.execute('SELECT * FROM outbox WHERE id=?', (row['id'],)).fetchone()

        self.assertLessEqual(row['due_at'], self.now.isoformat())
        seed_stale()
        delivered, = self.engine._delivery_rows([row])
        self.check_row(delivered, reasons, False)
        self.assertEqual(json.loads(stored()['body_json']), stale)
        self.engine._refresh_pending(row['id'])
        refreshed = stored()
        self.check_row(refreshed, reasons, False)
        if keep_legacy:
            for current in (delivered, refreshed):
                self.assertEqual(json.loads(current['body_json']), legacy)
                for key in ('due_at', 'next_attempt_at', 'attempts', 'urgency', 'reasons_json'):
                    self.assertEqual(current[key], row[key])

        # Let the regular flush send a row that still needs cleanup.
        seed_stale()

    def use_file(self):
        directory = TemporaryDirectory(dir='.')
        self.addCleanup(directory.cleanup)
        file = Path(directory.name) / 'alerts.jsonl'
        self.capture.notifier = FileNotifier(file)
        return file

    def check_delivery(self, file, reasons, has_advice):
        delivered = self.delivered()[-1]
        self.assertCountEqual(delivered.reasons, reasons)
        self.check_body(delivered.body, has_advice)
        entries = [json.loads(line) for line in file.read_bytes().splitlines()]
        member = [item for n in entries for item in n['body'].get('items', [n])
                  if item['record_id'] == CVE][-1]
        self.assertCountEqual(member['reasons'], reasons)
        self.check_body(member['body'], has_advice)

    def schedule(self, kind, *, episode=1):
        body = self.engine._body(WATCH, CVE, RESULT)
        body['episode'] = episode
        self.engine._event(WATCH.id, CVE, kind, episode, body)

    def test_b1_match_and_real_lapse_coalesce(self):
        file = self.use_file()
        self.ingest(record(references=[reference()]))
        row, = self.pair_rows()
        self.check_row(row, ('new match',), True)
        self.engine.accepts = (Accept(CVE, WATCH.id, 'Invented temporary acceptance',
                                      self.now.date() - timedelta(days=1), False, None, 1),)
        self.engine._acceptance_lapses()
        row, = self.pair_rows()
        self.check_row(row, ('new match', 'acceptance lapsed'), True)
        self.due()
        self.check_delivery(file, ('new match', 'acceptance lapsed'), True)

    def test_b1_kev_added(self):
        file = self.use_file()
        self.ingest(record(references=[reference()]))
        self.due()
        self.check_delivery(file, ('new match',), True)
        self.store.set_meta('kev_initialized', '1')
        self.engine.run_cycle([IngestResult('kev', FetchStatus.COMPLETE, Origin.CATALOG,
            'invented', self.now, kev={CVE: {'cveID': CVE, 'vendorProject': 'example',
                                            'product': 'fictional-media'}})])
        self.check_row(self.pair_rows()[-1], ('KEV added',), True)
        self.check_delivery(file, ('KEV added',), True)

    def test_b1_lapse_only_and_epss_only(self):
        file = self.use_file()
        self.ingest(record(references=[reference()]))
        self.due()
        self.engine.accepts = (Accept(CVE, WATCH.id, 'Invented temporary acceptance',
                                      self.now.date() - timedelta(days=1), False, None, 1),)
        self.engine._acceptance_lapses()
        lapse_row = self.pair_rows()[-1]
        raw_candidate = dict(json.loads(lapse_row['body_json']), advice=ADVICE)
        self.store.queue(lapse_row['pair_key'], 'normal', ['acceptance lapsed'],
                         raw_candidate, lapse_row['due_at'])
        self.check_row(self.pair_rows()[-1], ('acceptance lapsed',), False)
        self.now += timedelta(days=1)
        self.engine._flush()
        self.check_delivery(file, ('acceptance lapsed',), False)
        self.schedule('epss_crossed')
        self.check_row(self.pair_rows()[-1], ('epss_crossed',), False)
        self.engine._flush()
        self.check_delivery(file, ('epss_crossed',), False)

    def test_b1_combined_correction_overrides_new_match(self):
        self.ingest(record(references=[reference()]))
        row, = self.pair_rows()
        candidate = self.engine._body(WATCH, CVE, RESULT)
        # Inject the candidate explicitly so this assertion checks the queue
        # boundary independently of the body builder.
        candidate['advice'] = ADVICE
        self.store.queue(row['pair_key'], 'normal', ['correction'], candidate, row['due_at'])
        self.check_row(self.pair_rows()[0], ('new match', 'correction'), False)
        with TemporaryDirectory(dir='.') as directory:
            file = Path(directory) / 'alerts.jsonl'
            self.capture.notifier = FileNotifier(file)
            self.due()
            self.check_delivery(file, ('new match', 'correction'), False)

    def test_b1_baseline_health_and_release_notices(self):
        file = self.use_file()
        release_watch = replace(WATCH, latest_release='example/fictional-media')
        self.engine.watches = (release_watch,)
        self.engine._event('', 'baseline', 'baseline', 1,
                           {'record_id': 'baseline', 'advice': ADVICE}, immediate=True)
        self.engine._event('', 'cvelist', 'unhealthy', 1,
                           {'record_id': 'cvelist', 'advice': ADVICE}, immediate=True)
        release = {'record_id': 'release:invented', 'watch_id': WATCH.id, 'version': WATCH.version,
                   'repository': release_watch.latest_release, 'tag': '5.0.0-example',
                   'release_behind': True, 'advice': ADVICE}
        self.engine._event(WATCH.id, release['record_id'], 'release_behind', 1, release)
        rows = self.db.execute('SELECT * FROM outbox ORDER BY id').fetchall()
        reasons = ('baseline', 'unhealthy', 'release_behind')
        self.assertEqual(len(rows), len(reasons))
        for reason, row in zip(reasons, rows):
            self.check_row(row, (reason,), False)
        self.now += timedelta(hours=2)
        self.check_stale_advice(rows[0], ('baseline',), keep_legacy=True)
        self.check_stale_advice(rows[-1], ('release_behind',))
        self.engine._flush()
        captured = [item for n in self.capture.items for item in n.body.get('items', [asdict(n)])]
        written = [item for line in file.read_bytes().splitlines() for n in [json.loads(line)]
                   for item in n['body'].get('items', [n])]
        for entries in (captured, written):
            self.assertCountEqual([item['reasons'][0] for item in entries], reasons)
            for entry in entries:
                self.check_body(entry['body'], False)

    def test_b1_rejection_and_kev_resolution_corrections(self):
        file = self.use_file()
        # Reuse the replay's published/rejected transition without altering
        # its inputs or oracles. The records here use invented identifiers.
        timeline = load_timeline('rejected_after_notify')
        published, rejected = [entry['ingest']['records'][0]
                               for entry in timeline if entry.get('ingest', {}).get('records')]
        for staged in (published, rejected):
            staged['cveMetadata']['cveId'] = CVE
            staged['containers']['cna'].update(record(references=[reference()])['containers']['cna'])
        self.ingest(published)
        self.due()
        original_queue = self.store.queue
        corrections = []

        def inspect_queue(pair_key, urgency, reasons, body, *args, **kwargs):
            if reasons == ['correction']:
                self.assertEqual(self.engine._record(CVE)['containers']['cna']['references'], [reference()])
                corrections.append(pair_key)
            return original_queue(pair_key, urgency, reasons, body, *args, **kwargs)

        with patch.object(self.store, 'queue', side_effect=inspect_queue):
            rejected['cveMetadata']['dateUpdated'] = self.now.isoformat()
            self.ingest(rejected)
            correction = self.pair_rows()[-1]
            self.check_row(correction, ('correction',), False)
            self.now += timedelta(days=1)
            self.db.execute('UPDATE outbox SET next_attempt_at=?,attempts=1 WHERE id=?',
                            (self.now.isoformat(), correction['id']))
            self.check_stale_advice(self.pair_rows()[-1], ('correction',), keep_legacy=True)
            self.engine._flush()
            self.check_delivery(file, ('correction',), False)

            self.db.execute('DELETE FROM pairs')
            self.store.set_meta('kev_only:' + CVE, '1')
            raw = record(references=[reference()])
            self.seed(raw)
            self.engine._evaluate(raw, CVE)
            pair = self.db.execute('SELECT episode FROM pairs').fetchone()
            self.db.execute("UPDATE pairs SET state='unknown',exploited=1,notified=1")
            self.db.execute("DELETE FROM outbox WHERE sent_at IS NULL")
            # Resolve a previously notified KEV-only unknown to affected, not
            # a clearing transition. The resolution event has its own key.
            self.engine._apply_record(raw)
            self.assertIsNotNone(self.db.execute('SELECT 1 FROM events WHERE key=?',
                (f'{WATCH.id}|{CVE}|correction|{pair[0]}|resolution',)).fetchone())
            self.check_row(self.pair_rows()[-1], ('correction',), False)
            self.now += timedelta(days=1)
            self.engine._flush()
            self.check_delivery(file, ('correction',), False)
        self.assertEqual(corrections, [f'{WATCH.id}|{CVE}|correction'] * 2)

    def test_b1_detachment_uses_effective_reasons_on_both_paths(self):
        from cornicen import advice
        self.ingest(record(references=[reference()]))
        self.schedule('epss_crossed')
        row, = self.pair_rows()
        self.assertIn('epss_crossed', json.loads(row['reasons_json']))
        self.engine.config = replace(self.engine.config, epss_crossing=False)
        for persist in (False, True):
            with self.subTest(persist=persist), patch.object(advice, 'apply', wraps=advice.apply) as gate:
                current = self.engine._revalidate(row, persist=persist)
                self.assertEqual(list(gate.call_args.args[1]), ['new match'])
                self.check_body(json.loads(current['body_json']), True)

    def test_b1_standalone_strips_only_at_delivery_without_rescheduling(self):
        file = self.use_file()
        due = self.now + timedelta(minutes=2)
        retry = due + timedelta(minutes=2)
        legacy = {'record_id': CVE, 'detail': 'Invented standalone alert'}
        row_id = self.store.queue('standalone', 'urgent', ['new match'], legacy, due.isoformat())
        self.db.execute('UPDATE outbox SET body_json=?,next_attempt_at=? WHERE id=?',
                        (json.dumps(dict(legacy, advice=ADVICE)), retry.isoformat(), row_id))
        outbox = Outbox(self.store, self.capture, lambda: self.now)

        def row():
            return self.db.execute('SELECT * FROM outbox WHERE id=?', (row_id,)).fetchone()

        self.now = due
        self.assertEqual(outbox.flush(), 0)
        self.assertEqual((row()['due_at'], row()['next_attempt_at'], row()['attempts']),
                         (due.isoformat(), retry.isoformat(), 0))
        self.now = retry
        self.assertEqual(outbox.flush(), 1)
        self.assertEqual(self.delivered()[0].body, legacy)
        expected = asdict(self.capture.items[0])
        expected['body'] = legacy
        self.assertEqual(file.read_bytes(), (json.dumps(expected, ensure_ascii=False) + '\n').encode())
        self.assertEqual((row()['due_at'], row()['next_attempt_at'], row()['attempts']),
                         (due.isoformat(), retry.isoformat(), 1))
