import json
import unittest
from dataclasses import asdict, replace
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from cornicen import applicability
from cornicen.accept import Accept
from cornicen.config import Config
from cornicen.engine import Engine
from cornicen.feedvalidate import validate_advisory
from cornicen.identity import AliasMap
from cornicen.model import FetchStatus, IngestResult, Notification, Origin
from cornicen.render import render
from cornicen.sources.kev import KevSource
from cornicen.store import Store
from cornicen.watchlist import load_watchlist_text
from tests.replay.harness import FakeClock
from tests.test_f3a import advisory

CVE = 'CVE-2099-89101'
OTHER = 'CVE-2099-89102'
WATCH = 'fictional-media'
PRODUCT = 'fictional-maker:fictional-media'
VERSION = '8.2.90'
SOURCE = 'fictional_feed'
ADVISORY = 'FIX-2099-89101'
LOCAL = f'advisory:{SOURCE}:{ADVISORY}:main'
A, U, N = 'affected', 'unknown', 'not_affected'
MATCH, KEV, LAPSE, CORRECTION = 'new match', 'KEV added', 'acceptance lapsed', 'correction'
SUFFIX = ' — can no longer tell; treat as affected until checked'
RELEASED_BODY = (
    '{"severity": 0, "watch_id": "fictional-media", "record_id": "CVE-2099-89101", '
    '"name": "Fictional Media", "product": "fictional-media", "version": "8.2.90", "eol": false, '
    '"state": "affected", "evidence": "CNA affected fictional-media: 8.2.90", '
    '"confidence": "high", "kev": null, "ssvc": {}, "epss": null, "epss_threshold": 0.1, '
    '"cve_title": null, "cna_cvss_score": null, "episode": 1}'
)


def body(row):
    return json.loads(row['body_json'])


def reasons(row):
    return tuple(json.loads(row['reasons_json']))


def item_text(item):
    return render(Notification(**item))[1]


class WaitingAlertTests(unittest.TestCase):
    def start(self):
        self.store = Store(':memory:')
        self.addCleanup(self.store.connection.close)
        self.store.migrate()
        self.store.set_meta('baseline_complete', '1')
        self.db = self.store.connection
        self.clock = FakeClock(datetime(2099, 1, 1, 7, tzinfo=timezone.utc))
        self.watch, = load_watchlist_text(f'''
            [[watch]]
            id = "{WATCH}"
            name = "Fictional Media"
            match = ["{PRODUCT}"]
            version = "{VERSION}"
            scheme = "semver"
        ''')
        self.sent = []
        self.config = Config(':memory:', Path('unused'), None, '', 'fixture', None)
        self.engine = self.make_engine(self.watch)

    def make_engine(self, watch, accepts=()):
        engine = Engine(self.store, (watch,), AliasMap(), self.config, self.clock, self, accepts)
        engine._health_verdicts = {}
        return engine

    def send(self, notice):
        self.sent.append(notice)
        return True

    def ingest(self, result):
        with self.store.transaction():
            self.engine._ingest(result)
        self.assertEqual(self.db.execute('SELECT count(*) FROM retry_queue').fetchone()[0], 0)

    def cna(self, state, *, bound=None, identity=CVE, parent=False):
        maker, product = PRODUCT.split(':')
        entry = dict(vendor=maker, product=product)
        if parent:
            entry.update(version=VERSION, defaultStatus=A)
        else:
            version = dict(version=VERSION, status='unaffected' if state == N else state)
            if bound:
                version.update(version='8.2.80', lessThan=bound, versionType='semver')
            entry['versions'] = [version]
            if state == N:
                entry['defaultStatus'] = 'unaffected'
        record = dict(cveMetadata=dict(cveId=identity, state='PUBLISHED'),
                      containers=dict(cna=dict(affected=[entry])))
        self.ingest(IngestResult('cvelist', FetchStatus.COMPLETE, Origin.DELTA, 'fictional-delta',
                                 self.clock(), records=(record,)))

    def vendor(self, state, *, cves=(CVE,), split=False):
        status = {A: 'known_affected', U: 'under_investigation', N: 'known_not_affected'}[state]
        raw = advisory(status, cves=cves, range=dict(introduced='8.2.80', limit='8.2.99'))
        raw.update(id=ADVISORY, title='Fictional Media advisory',
                   url='https://fictional-maker.invalid/advisory',
                   updated=self.clock().isoformat(), published='2099-01-01T07:00:00Z')
        raw['products'][0]['name'] = PRODUCT
        if split:
            raw['products'].append(dict(id='q', name='fictional-maker:fictional-spare'))
            raw['evidence'].append(dict(raw['evidence'][0], product_id='q'))
            raw['associations'] = [dict(cve=cves[0], product_id='p'), dict(cve=cves[1], product_id='q')]
        result = validate_advisory(raw, source=SOURCE, observed_at=self.clock().isoformat())
        self.assertIsNotNone(result.data, result)
        self.engine.commit_advisory(result.data, False)

    def catalog(self, listed):
        entries = [dict(cveID='CVE-2099-89103', vendorProject='fictional-maker', product='fictional-spare')]
        if listed:
            entries.append(dict(cveID=CVE, vendorProject='fictional-maker', product=WATCH,
                                dateAdded=self.clock().date().isoformat(),
                                requiredAction='Fictional catalog action'))
        raw = dict(catalogVersion='fictional-catalog', dateReleased=self.clock().isoformat(),
                   count=len(entries), vulnerabilities=entries)
        response = SimpleNamespace(status=200, body=json.dumps(raw), headers={})
        result, = KevSource(SimpleNamespace(get=lambda *args, **kwargs: response)).poll(self.clock())
        self.assertIs(result.status, FetchStatus.COMPLETE)
        return result

    def list_kev(self, listed=True):
        self.ingest(self.catalog(listed))

    def accept(self, mode='date'):
        version = mode == 'version'
        expiry = date(2099, 2, 1) if not version else None
        self.engine.accepts = (Accept(CVE, WATCH, 'Fictional decision', expiry, version,
                                      VERSION if version else None, 1),)

    def flush(self):
        self.engine._flush()

    def digest(self):
        self.clock.now += timedelta(days=1)
        self.flush()

    def at_due(self, row):
        self.clock.now = max(self.clock(), datetime.fromisoformat(row['due_at']),
                             datetime.fromisoformat(row['next_attempt_at'] or row['due_at']))

    def pending(self, identity=CVE):
        return self.db.execute("""SELECT * FROM outbox WHERE sent_at IS NULL
            AND json_extract(body_json, '$.watch_id')=? AND json_extract(body_json, '$.record_id')=?
            ORDER BY id""", (WATCH, identity)).fetchall()

    def row(self, identity=CVE):
        rows = self.pending(identity)
        self.assertEqual(len(rows), 1, 'expected one waiting alert')
        return rows[0]

    def pair(self):
        return self.db.execute('SELECT * FROM pairs WHERE watch_id=? AND record_id=?', (WATCH, CVE)).fetchone()

    def keys(self):
        return [tuple(row) for row in self.db.execute(
            'SELECT type, episode FROM events WHERE watch_id=? AND record_id=? ORDER BY rowid', (WATCH, CVE))]

    def items(self):
        return [item for notice in self.sent for item in notice.body.get('items', [vars(notice)])
                if item['record_id'] == CVE and item['watch_id'] == WATCH]

    def sent_reasons(self):
        return [tuple(item['reasons']) for item in self.items()]

    def assert_marked(self, evidence, *, why=(MATCH,), urgency='normal'):
        self.assertEqual(self.sent_reasons(), [why])
        item, = self.items()
        self.assertEqual(item['urgency'], urgency)
        self.assertEqual(item['body']['state'], U)
        self.assertEqual(item['body'].get('unclear'), {'evidence': evidence})
        self.assertIn(f'Was affected: {evidence}{SUFFIX}', item_text(item))
        self.assertEqual(self.pair()['notified'], 1)
        return item

    def test_t1_waiting_alert_quotes_last_refreshed_affected_range(self):
        for vendor in (False, True):
            for update in ('none', 'refreshed', 'unrefreshed'):
                with self.subTest(vendor=vendor, update=update):
                    self.start()
                    if vendor:
                        self.vendor(U)
                    self.cna(A, bound='8.2.95')
                    self.flush()
                    initial = self.row()
                    evidence = body(initial)['evidence']
                    if update != 'none':
                        self.cna(A, bound='8.2.99')
                        self.assertNotEqual(self.pair()['evidence'], evidence)
                        if update == 'refreshed':
                            self.flush()
                            evidence = self.pair()['evidence']
                            self.assertEqual(body(self.row())['evidence'], evidence)
                    self.cna(U)
                    self.digest()
                    item = self.assert_marked(evidence)
                    self.assertEqual(item['key'], str(initial['id']))
                    self.assertEqual(self.keys(), [(MATCH, 1)])

    def test_t2_recovery_clears_mark_and_next_unknown_uses_new_range(self):
        for again in (False, True):
            with self.subTest(unknown_again=again):
                self.start()
                self.cna(A, bound='8.2.95')
                self.flush()
                evidence = body(self.row())['evidence']
                self.cna(U)
                self.flush()
                self.assertEqual(body(self.row()).get('unclear'), {'evidence': evidence})
                self.cna(A, bound='8.2.99')
                self.flush()
                recovered = body(self.row())
                self.assertNotIn('unclear', recovered)
                self.assertNotEqual(recovered['evidence'], evidence)
                if again:
                    self.cna(U)
                self.digest()
                if again:
                    self.assert_marked(recovered['evidence'])
                else:
                    self.assertEqual(self.sent_reasons(), [(MATCH,)])
                    self.assertNotIn('unclear', self.items()[0]['body'])
                    self.assertNotIn('Was affected:', item_text(self.items()[0]))

    def test_t3_unknown_keeps_row_and_key_until_clear(self):
        self.start()
        self.cna(A)
        self.flush()
        initial = self.row()
        self.cna(U)
        self.flush()
        self.assertEqual(self.row()['id'], initial['id'])
        self.assertEqual(self.keys(), [(MATCH, 1)])
        self.cna(N)
        self.digest()
        self.assertEqual((self.pending(), self.keys(), self.sent_reasons()), ([], [], []))

    def test_t4_watch_list_reload_sends_marked(self):
        self.start()
        self.cna(A)
        self.flush()
        evidence = body(self.row())['evidence']
        self.engine.reload_watches((replace(self.watch, version='8.3.90'),))
        self.assertEqual(self.pair()['state'], U)
        self.digest()
        self.assert_marked(evidence)

    def test_t5_marked_delivery_allows_only_a_later_correction(self):
        for route in ('plain', 'vendor'):
            for state in (A, N):
                with self.subTest(route=route, state=state):
                    self.start()
                    put = self.cna if route == 'plain' else self.vendor
                    put(A)
                    self.flush()
                    evidence = body(self.row())['evidence']
                    put(U)
                    self.digest()
                    self.assert_marked(evidence)
                    put(state)
                    self.digest()
                    self.digest()
                    expected = [(MATCH,), (CORRECTION,)] if state == N else [(MATCH,)]
                    self.assertEqual(self.sent_reasons(), expected)

    def test_t6_acceptance_holds_then_releases_marked_alert(self):
        for mode in ('date', 'version', 'remove', 'withdrawal'):
            with self.subTest(mode=mode):
                self.start()
                self.list_kev(False)
                self.accept(mode)
                self.cna(A)
                self.flush()
                evidence = body(self.row())['evidence']
                if mode == 'withdrawal':
                    self.list_kev()
                self.cna(U)
                if mode == 'withdrawal':
                    self.list_kev(False)
                self.digest()
                row = self.row()
                self.assertTrue(body(row)['accepted']['held'])
                self.assertEqual(body(row).get('unclear'), {'evidence': evidence})
                self.assertEqual(reasons(row), (MATCH,))
                self.assertEqual(self.sent_reasons(), [])
                if mode == 'withdrawal':
                    self.assertEqual(row['urgency'], 'normal')
                    self.assertEqual(self.keys(), [(MATCH, 1), (KEV, 1)])
                    continue
                if mode == 'date':
                    self.clock.now = self.clock().replace(month=2, day=2)
                elif mode == 'version':
                    self.engine.reload_watches((replace(self.watch, version='8.2.91'),))
                else:
                    self.engine.accepts = ()
                self.engine.run_cycle((), release_checks=False)
                self.digest()
                item = self.assert_marked(evidence, why=(MATCH, LAPSE) if mode == 'remove' else (MATCH,))
                self.assertEqual(item['body']['acceptance_lapsed']['why'],
                                 {'date': 'date passed', 'version': 'version changed', 'remove': 'entry removed'}[mode])
                self.assertIn('Acceptance lapsed', item_text(item))

    def test_t7_repeated_refreshes_legacy_body_and_kev_merges_keep_evidence(self):
        for stage in ('legacy_affected', 'legacy_unknown', 'repeated', 'before_refresh', 'listed_refresh',
                      'failed_urgent'):
            with self.subTest(stage=stage):
                self.start()
                self.list_kev(False)
                self.cna(A)
                self.flush()
                initial = self.row()
                evidence = body(initial)['evidence']
                if stage == 'legacy_affected':
                    self.db.execute('UPDATE outbox SET body_json=? WHERE id=?', (RELEASED_BODY, initial['id']))
                self.cna(U)
                if stage == 'legacy_unknown':
                    self.assertEqual(self.pair()['state'], U)
                    self.db.execute('UPDATE outbox SET body_json=? WHERE id=?', (RELEASED_BODY, initial['id']))
                if stage == 'repeated':
                    for version in (VERSION, '8.2.91', '8.2.92'):
                        self.engine.reload_watches((replace(self.watch, version=version),))
                        self.flush()
                        self.assertEqual(body(self.row()).get('unclear'), {'evidence': evidence})
                if stage in ('repeated', 'before_refresh', 'listed_refresh', 'failed_urgent'):
                    self.list_kev()
                    if stage == 'listed_refresh':
                        refreshed = self.engine._refresh_pending(initial['id'])
                        self.assertEqual(body(refreshed).get('unclear'), {'evidence': evidence})
                    elif stage == 'failed_urgent':
                        attempts = []
                        self.engine.notifier = SimpleNamespace(send=lambda notice: attempts.append(notice) or False)
                        self.flush()
                        self.assertEqual(len(attempts), 1)
                        self.assertEqual(self.row()['attempts'], 1)
                        self.engine.notifier = self
                    self.list_kev(False)
                    self.flush()
                self.digest()
                self.assert_marked(evidence)
                self.assertEqual(self.items()[0]['key'], str(initial['id']))

    def test_t8_final_refresh_marks_both_routes_without_writing(self):
        for route in ('plain', 'vendor'):
            with self.subTest(route=route):
                self.start()
                put = self.cna if route == 'plain' else self.vendor
                put(A)
                self.flush()
                initial = self.row()
                deliver = self.engine._delivery_rows

                def transition(rows):
                    self.assertFalse(self.row()['dirty'])
                    put(U)
                    before = self.db.total_changes
                    ready = deliver(rows)
                    self.assertEqual(self.db.total_changes, before)
                    self.assertEqual(self.row()['body_json'], initial['body_json'])
                    self.assertEqual(len(ready), 1)
                    return ready

                with patch.object(self.engine, '_delivery_rows', transition):
                    self.digest()
                self.assert_marked(body(initial)['evidence'])
                stored = self.db.execute('SELECT * FROM outbox WHERE id=?', (initial['id'],)).fetchone()
                self.assertEqual(stored['body_json'], initial['body_json'])
                self.assertIsNotNone(stored['sent_at'])

    def test_final_refresh_returns_stripped_crossing_with_live_kev(self):
        self.start()
        self.store.set_meta('baseline_complete', '')
        ingest = self.ingest
        with patch.object(self, 'ingest', lambda result: ingest(replace(result, origin=Origin.SNAPSHOT))):
            self.cna(A)
        self.assertEqual(self.pending(), [])
        self.store.set_meta('baseline_complete', '1')
        self.list_kev(False)
        self.list_kev()
        self.flush()
        self.assertEqual(self.sent_reasons(), [(KEV,)])
        self.list_kev(False)
        self.engine.config = replace(self.engine.config, epss_crossing=True)
        def epss(score):
            self.ingest(IngestResult('epss', FetchStatus.COMPLETE, Origin.SCORES,
                                     'fictional-scores', self.clock(), epss={CVE: (score, .91)},
                                     epss_date=self.clock().date()))

        epss(.02)
        self.cna(U)
        self.cna(A)
        epss(.23)
        delivery = self.engine._delivery_rows

        def change_after_persisting_refresh(rows):
            initial = self.row()
            self.assertEqual(reasons(initial), (MATCH, 'epss_crossed'))
            self.assertEqual(body(initial)['state'], A)
            self.assertFalse(initial['dirty'])
            self.cna(U)
            self.list_kev()
            before = self.db.total_changes
            ready, = delivery(rows)
            self.assertEqual(self.db.total_changes, before)
            self.assertEqual(ready['urgency'], 'urgent')
            self.assertTrue(body(ready)['kev'])
            self.assertEqual(body(ready)['unclear'], {'evidence': body(initial)['evidence']})
            self.assertEqual(reasons(ready), (MATCH,))
            return [ready]

        with patch.object(self.engine, '_delivery_rows', change_after_persisting_refresh):
            self.flush()
        self.assertEqual(self.sent_reasons(), [(KEV,), (MATCH,)])
        self.assertNotIn('EPSS threshold crossed', item_text(self.items()[-1]))

    def test_date_lapse_after_interrupted_withdrawal_has_no_lapse_reason(self):
        self.start()
        self.list_kev(False)
        self.accept()
        self.cna(A)
        self.flush()
        evidence = body(self.row())['evidence']
        self.assertTrue(body(self.row())['accepted']['held'])
        self.list_kev()
        self.cna(U)
        self.clock.now = self.clock().replace(month=2, day=2)
        evaluate = self.engine._evaluate_kev

        def interrupt(record, identity):
            if identity == CVE:
                raise ValueError('Fictional catalog evaluation interruption')
            return evaluate(record, identity)

        with patch.object(self.engine, '_evaluate_kev', interrupt):
            self.engine.run_cycle((self.catalog(False),), release_checks=False)
            self.assertEqual(self.pair()['exploited'], 1)
            self.assertIsNone(self.engine._json_row('kev', 'cve', CVE))
            self.digest()
        item, = self.items()
        self.assertEqual(item['body']['acceptance_lapsed']['why'], 'date passed')
        self.assertEqual(item['body']['unclear'], {'evidence': evidence})
        self.assertEqual((self.sent_reasons(), self.keys()),
                         ([(MATCH,)], [(MATCH, 1), (KEV, 1)]))

    def test_followup_merge_writes_no_mark_without_new_match(self):
        self.start()
        self.list_kev(False)
        self.cna(A)
        self.digest()
        self.list_kev()
        first = self.row()
        self.assertEqual(reasons(first), (KEV,))
        self.assertEqual(body(first)['state'], A)
        self.cna(U)
        self.accept()
        self.clock.now = self.clock().replace(month=2, day=2)
        self.engine._acceptance_lapses()
        merged = self.row()
        self.assertEqual(merged['id'], first['id'])
        self.assertEqual(reasons(merged), (KEV, LAPSE))
        self.assertEqual(body(merged)['state'], U)
        self.assertNotIn('unclear', body(merged))
        self.flush()
        self.assertEqual(self.sent_reasons(), [(MATCH,), (KEV, LAPSE)])
        self.assertNotIn('unclear', self.items()[-1]['body'])

    def test_was_affected_evidence_strips_control_and_format_characters(self):
        value = dict(name='Fictional Media', product=WATCH, version=VERSION,
                     state=U, evidence='fictional current evidence',
                     unclear={'evidence': 'fictional\n prior\u200b evidence'})
        item = Notification('fictional-row', WATCH, CVE, (MATCH,), 'normal', value)
        _, text, _, _ = render(item)
        self.assertIn('Match: fictional current evidence — unknown\n'
                      'Was affected: fictional prior evidence' + SUFFIX + '\n', text)

    def test_was_affected_evidence_stays_on_one_line_and_keeps_private_use_text(self):
        cases = (('8.2.90-fictional\ue000preview', '8.2.90-fictional\ue000preview'),
                 ('fictional\u2028prior', 'fictional prior'),
                 ('fictional\u2029prior', 'fictional prior'))
        for stored, shown in cases:
            with self.subTest(stored=stored):
                value = dict(name='Fictional Media', product=WATCH, version=VERSION,
                             state=U, evidence='fictional current evidence',
                             unclear={'evidence': stored})
                _, text, _, _ = render(Notification('fictional-row', WATCH, CVE, (MATCH,), 'normal', value))
                self.assertIn('Match: fictional current evidence — unknown\n'
                              'Was affected: ' + shown + SUFFIX + '\n', text)

    def test_t9_marked_alert_and_fourth_digest_item_render_in_full(self):
        items, blocks = [], []
        for i in range(1, 6):
            identity = f'CVE-2099-8920{i}'
            value = dict(name='Fictional Media', product=WATCH, version=VERSION,
                         evidence='fictional current evidence', state=U)
            mark = ''
            if i == 4:
                value['unclear'] = {'evidence': 'fictional previous evidence'}
                mark = f'Was affected: fictional previous evidence{SUFFIX}\n'
            item = Notification(f'fictional-row-{i}', WATCH, identity, (MATCH,), 'normal', value)
            items.append(asdict(item))
            title = f'Cornicen: {identity} — Fictional Media ({WATCH} {VERSION})'
            full = ('Why: new match\nKEV: not listed\nSSVC: not assessed\nEPSS: not yet scored\n'
                    f'Match: fictional current evidence — unknown\n{mark}'
                    f'https://www.cve.org/CVERecord?id={identity}\n'
                    'CVE title: unknown\nCNA CVSS score: unknown')
            if i == 4:
                with self.subTest(render='standalone'):
                    self.assertEqual(render(item)[1].encode(), full.encode())
            blocks.append(title + '\n' + full if i < 5 else
                          f'{identity} — EPSS: not yet scored · unknown · KEV not listed')
        digest = Notification('fictional-digest', WATCH, CVE, ('digest',), 'normal', {'items': items})
        title, actual, _, _ = render(digest)
        expected = (f'5 items on 1 watches: 5 new matches\n\nFictional Media ({WATCH} {VERSION}): 5 items\n'
                    + '\n'.join(blocks))
        self.assertEqual(title, 'Cornicen digest: 5 items')
        self.assertEqual(actual.encode(), expected.encode())
        missing = Notification(**items[3])
        missing.body['unclear'] = {}
        self.assertIn('Was affected: evidence unknown' + SUFFIX, render(missing)[1])

    def test_t10_scope_pins(self):
        for route in ('plain', 'vendor'):
            for scenario in ('delivered', 'kev_only', 'transient', 'direct_clear', 'never', KEV, LAPSE):
                with self.subTest(route=route, scenario=scenario):
                    self.start()
                    put = self.cna if route == 'plain' else self.vendor
                    self.list_kev(False)
                    put(U if scenario in ('kev_only', 'transient', 'never') else A)
                    if scenario == 'never':
                        self.assertEqual((self.pending(), self.keys()), ([], []))
                    elif scenario in ('kev_only', 'transient'):
                        self.list_kev()
                        self.assertEqual(body(self.row())['state'], U)
                        if scenario == 'transient':
                            put(A)
                            self.assertEqual(self.pair()['state'], A)
                            self.assertEqual(body(self.row())['state'], U)
                            put(U)
                        self.list_kev(False)
                    elif scenario == 'direct_clear':
                        self.flush()
                        self.assertEqual(reasons(self.row()), (MATCH,))
                        put(N)
                    else:
                        self.digest()
                        if scenario == KEV:
                            self.list_kev()
                            self.list_kev(False)
                        elif scenario == LAPSE:
                            self.accept()
                            self.clock.now = self.clock().replace(month=2, day=2)
                            self.engine._acceptance_lapses()
                        if scenario != 'delivered':
                            self.assertEqual(reasons(self.row()), (scenario,))
                        put(U)
                    self.digest()
                    self.assertEqual(self.pending(), [])
                    delivered = scenario in ('delivered', KEV, LAPSE)
                    self.assertEqual(self.sent_reasons(), [(MATCH,)] if delivered else [])
                    if not delivered:
                        self.assertEqual(self.keys(), [])

        with self.subTest(scenario='released bytes'):
            self.start()
            self.cna(A)
            self.flush()
            self.assertEqual(self.row()['body_json'].encode(), RELEASED_BODY.encode())

        with self.subTest(scenario='sibling-only'):
            self.start()
            self.vendor(A, cves=(CVE, OTHER), split=True)
            self.flush()
            self.assertEqual(body(self.row())['state'], A)
            self.vendor(A, cves=(OTHER, CVE), split=True)
            self.assertEqual(self.pair()['state'], U)
            self.digest()
            self.assertEqual((self.pending(), self.keys(), self.sent_reasons()), ([], [], []))

        with self.subTest(scenario='older vendor correction'):
            self.start()
            self.vendor(A)
            self.digest()
            self.vendor(N)
            self.vendor(A)
            self.assertEqual([reasons(row) for row in self.pending()], [(CORRECTION,), (MATCH,)])
            self.vendor(U)
            self.digest()
            self.assertEqual((self.pending(), self.sent_reasons()), ([], [(MATCH,)]))
            self.assertEqual(self.keys(), [(MATCH, 1), (CORRECTION, 1)])

        with self.subTest(scenario='link chooses already unknown row'):
            self.start()
            self.list_kev(False)
            self.vendor(A, cves=())
            self.flush()
            self.assertEqual(body(self.row(LOCAL))['state'], A)
            self.cna(U)
            self.list_kev()
            self.vendor(U)
            self.assertEqual(self.pending(LOCAL), [])
            self.assertEqual(body(self.row())['state'], U)
            self.list_kev(False)
            self.digest()
            self.assertEqual((self.pending(), self.sent_reasons()), ([], []))

    def test_t10_kev_paths_that_now_send_marked(self):
        for already_affected in (True, False):
            with self.subTest(already_affected=already_affected):
                self.start()
                self.list_kev(False)
                self.cna(A if already_affected else U)
                if already_affected:
                    self.flush()
                    initial = self.row()
                    evidence = body(initial)['evidence']
                    self.cna(U)
                    self.flush()
                    self.list_kev()
                    self.flush()
                    item = self.assert_marked(evidence, why=(MATCH, KEV), urgency='urgent')
                    self.assertTrue(item['body']['kev'])
                else:
                    self.list_kev()
                    initial = self.row()
                    self.assertEqual(body(initial)['state'], U)
                    self.cna(A)
                    refreshed = self.engine._refresh_pending(initial['id'])
                    self.assertEqual(body(refreshed)['state'], A)
                    evidence = body(refreshed)['evidence']
                    self.cna(U)
                    self.list_kev(False)
                    self.flush()
                    self.digest()
                    item = self.assert_marked(evidence)
                self.assertEqual(item['key'], str(initial['id']))

    def restart(self, watch=None):
        self.store.set_meta('applied_matching_revision', '1')
        self.engine = self.make_engine(watch or self.watch, self.engine.accepts)
        self.assertEqual(self.store.get_meta('applied_matching_revision'),
                         str(applicability.MATCHING_REVISION))

    def test_t11_rule_upgrade_and_concurrent_watch_edit_send_marked(self):
        for own_edit in (False, True):
            with self.subTest(own_edit=own_edit):
                self.start()
                with patch.object(applicability, '_check_types', return_value=None):
                    self.cna(A, parent=not own_edit)
                self.flush()
                evidence = body(self.row())['evidence']
                self.restart(replace(self.watch, version='8.3.90') if own_edit else None)
                self.assertEqual(self.pair()['state'], U)
                self.assertEqual(self.keys(), [(MATCH, 1)])
                self.digest()
                self.assert_marked(evidence)

    def test_t11_same_malformed_record_arriving_as_an_edit_sends_marked(self):
        self.start()
        self.cna(A)
        self.flush()
        evidence = body(self.row())['evidence']
        self.cna(A, parent=True)
        self.assertEqual(self.pair()['state'], U)
        self.digest()
        self.assert_marked(evidence)

    def test_t11_upgrade_preserves_delivered_alert_correction_and_kev_followup(self):
        for scenario in ('delivered', CORRECTION, KEV):
            with self.subTest(scenario=scenario):
                self.start()
                self.list_kev(False)
                with patch.object(applicability, '_check_types', return_value=None):
                    self.cna(A, parent=True)
                    self.digest()
                    if scenario == CORRECTION:
                        self.cna(N)
                    elif scenario == KEV:
                        self.list_kev()
                        self.list_kev(False)
                        self.flush()
                before = [dict(row) for row in self.pending()]
                self.assertEqual([reasons(row) for row in before],
                                 [] if scenario == 'delivered' else [(scenario,)])
                keys = self.keys()
                self.restart()
                self.assertEqual(self.pair()['state'], N if scenario == CORRECTION else U)
                self.assertEqual(self.pair()['notified'], int(scenario != CORRECTION))
                self.assertIsNone(self.store.get_meta(f'matching_revision_retry:{CVE}'))
                after = [dict(row) for row in self.pending()]
                if scenario == KEV:
                    self.assertEqual(after[0]['dirty'], 1)
                    before[0]['dirty'] = 1
                self.assertEqual(after, before)
                self.assertEqual(self.keys(), keys)
                self.assertEqual(self.sent_reasons(), [(MATCH,)])

    def test_t11_upgrade_rematches_a_cleared_pair_and_keeps_its_correction(self):
        self.start()
        self.list_kev(False)
        self.cna(A)
        self.digest()
        self.cna(N)
        old_evidence = self.pair()['evidence']
        correction = dict(self.row())
        keys = self.keys()
        record = self.engine._record(CVE)
        entry, = record['containers']['cna']['affected']
        entry['versions'] = [dict(version='8.2.80', lessThan='8.2.95',
                                  versionType='semver', status='unaffected')]
        self.store.put_record(CVE, record, self.clock().isoformat())
        self.assertEqual(self.pair()['evidence'], old_evidence)
        self.restart()
        self.assertEqual((self.pair()['state'], self.pair()['notified']), (N, 0))
        self.assertIn('8.2.95', self.pair()['evidence'])
        self.assertEqual(self.row()['id'], correction['id'])
        self.assertEqual(self.row()['body_json'], correction['body_json'])
        self.assertEqual(self.keys(), keys)

    def test_t12_refresh_strips_only_stale_kev_and_keeps_detached_key(self):
        for route in ('plain', 'vendor'):
            for phase in ('persisting', 'send-time'):
                for listed in (False, True):
                    with self.subTest(route=route, phase=phase, listed=listed):
                        self.start()
                        put = self.cna if route == 'plain' else self.vendor
                        self.list_kev(False)
                        put(A)
                        self.flush()
                        initial = self.row()
                        evidence = body(initial)['evidence']
                        self.list_kev()
                        if not listed:
                            self.list_kev(False)
                        if phase == 'persisting':
                            put(U)
                            row = self.engine._refresh_pending(initial['id'])
                            self.assertIsNotNone(row, 'expected a refreshed alert')
                            self.assertEqual(reasons(row), (MATCH, KEV) if listed else (MATCH,))
                            self.assertEqual([entry['reason'] for entry in self.store.event_ownership(row['id'])],
                                             [KEV, MATCH] if listed else [MATCH])
                            self.digest()
                        else:
                            self.engine._refresh_pending(initial['id'])
                            deliver = self.engine._delivery_rows

                            def transition(rows):
                                self.assertEqual(reasons(self.row()), (MATCH, KEV))
                                put(U)
                                before = self.db.total_changes
                                ready = deliver(rows)
                                self.assertEqual(self.db.total_changes, before)
                                self.assertEqual(len(ready), 1)
                                self.assertEqual(reasons(ready[0]), (MATCH, KEV) if listed else (MATCH,))
                                return ready

                            with patch.object(self.engine, '_delivery_rows', transition):
                                self.digest()
                        item = self.assert_marked(evidence, why=(MATCH, KEV) if listed else (MATCH,),
                                                  urgency='urgent' if listed else 'normal')
                        self.assertEqual(bool(item['body']['kev']), listed)
                        self.assertEqual(self.keys(), [(MATCH, 1), (KEV, 1)])

    def test_t12_interrupted_plain_evaluation_uses_current_catalog(self):
        for listed in (False, True):
            with self.subTest(listed=listed):
                self.start()
                self.list_kev(False)
                self.accept()
                self.cna(A)
                self.flush()
                evidence = body(self.row())['evidence']
                self.list_kev()
                if listed:
                    self.list_kev(False)
                self.cna(U)
                evaluate = self.engine._evaluate_kev

                def interrupt(record, identity):
                    if identity == CVE:
                        raise ValueError('Fictional catalog evaluation interruption')
                    return evaluate(record, identity)

                with patch.object(self.engine, '_evaluate_kev', interrupt):
                    self.engine.run_cycle((self.catalog(listed),), release_checks=False)
                    self.assertIsNotNone(self.db.execute(
                        "SELECT 1 FROM retry_queue WHERE source='kev' AND record_id=?", (CVE,)).fetchone())
                    self.assertEqual(bool(self.pair()['exploited']), not listed)
                    self.digest()
                if listed:
                    item = self.assert_marked(evidence, why=(MATCH, KEV), urgency='urgent')
                    self.assertTrue(item['body']['kev'])
                else:
                    self.assertEqual(self.sent_reasons(), [])
                    row = self.row()
                    self.assertEqual(reasons(row), (MATCH,))
                    self.assertTrue(body(row)['accepted']['held'])

    def test_t12_affected_merge_replaces_older_evidence(self):
        self.start()
        self.list_kev(False)
        self.cna(A, bound='8.2.95')
        self.flush()
        old = body(self.row())['evidence']
        self.cna(U)
        self.flush()
        self.assertEqual(body(self.row()).get('unclear'), {'evidence': old})
        self.cna(A, bound='8.2.99')
        self.list_kev()
        merged = body(self.row())
        self.assertNotIn('unclear', merged)
        self.assertNotEqual(merged['evidence'], old)
        self.assertEqual(merged['state'], A)
        self.cna(U)
        self.list_kev(False)
        self.flush()
        self.digest()
        self.assert_marked(merged['evidence'])

    def test_t12_retry_quotes_persisted_evidence_after_read_only_recovery(self):
        self.start()
        self.cna(A, bound='8.2.95')
        self.flush()
        evidence = body(self.row())['evidence']
        self.cna(U)
        self.flush()
        initial = self.row()
        self.assertEqual(body(initial).get('unclear'), {'evidence': evidence})
        attempts = []
        self.engine.notifier = SimpleNamespace(send=lambda notice: attempts.append(notice) or False)
        deliver = self.engine._delivery_rows

        def recover(rows):
            self.cna(A, bound='8.2.99')
            before = self.db.total_changes
            ready = deliver(rows)
            self.assertEqual(self.db.total_changes, before)
            current = body(ready[0])
            self.assertEqual(current['state'], A)
            self.assertNotEqual(current['evidence'], evidence)
            self.assertNotIn('unclear', current)
            return ready

        with patch.object(self.engine, '_delivery_rows', recover):
            self.digest()
        self.assertEqual(len(attempts), 1)
        self.assertNotIn('Was affected:', render(attempts[0])[1])
        failed = self.row()
        self.assertEqual(failed['attempts'], 1)
        self.assertEqual(body(failed).get('unclear'), {'evidence': evidence})
        self.cna(U)
        self.engine.notifier = self
        self.at_due(failed)
        self.flush()
        self.assert_marked(evidence)
