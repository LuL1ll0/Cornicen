"""CVE List coverage: what closes a day, what stays owed, and where a restart resumes."""

from datetime import datetime, timedelta
from io import BytesIO
import json
from zipfile import ZipFile

from cornicen.config import Config
from cornicen.engine import Engine
from cornicen.identity import AliasMap
from cornicen.model import FetchStatus, Origin
from cornicen.sources.cvelist import LISTING_RESULT_CAP, RELEASES_URL
from cornicen.watchlist import load_watchlist_text
from tests.findings_support import StoreCase, wire
from tests.replay.harness import RecordingNotifier
from tests.source_helpers import archive, release

CAPPED = (wire({'message': 'Only the first 1000 results are available'}), 422, {})
PAGE_TWO = RELEASES_URL + '?page=2'
# Split so the parity scan of this folder does not read it as a fixture watch.
WATCH = '[[' + '''watch]]
id = "widget"
name = "Example Widget"
match = ["example:widget"]
version = "1.0"
scheme = "dotted"
'''


def at(value):
    return datetime.fromisoformat(value + 'Z')


def end_of_day(day, asset=None):
    tag = f'cve_2026-11-{day:02d}_at_end_of_day'
    return {'tag_name': tag, 'assets': [asset or {
        'name': f'2026-11-{day:02d}_delta_CVEs_at_end_of_day.zip',
        'browser_download_url': 'https://github.com/' + tag + '/delta'}]}


def delta_url(item):
    return item['assets'][-1]['browser_download_url']


def snapshot_url(item):
    return item['assets'][0]['browser_download_url']


def delta(*numbers, broken=False):
    output = BytesIO()
    with ZipFile(output, 'w') as zipped:
        for number in numbers:
            cve = f'CVE-2026-{number}'
            zipped.writestr(f'deltaCves/{cve}.json', json.dumps({
                'cveMetadata': {'cveId': cve, 'state': 'PUBLISHED'},
                'containers': {'cna': {'affected': [{'vendor': 'example', 'product': 'widget', 'versions': [
                    {'version': '1.0', 'status': 'affected'}]}]}}}))
        if broken:
            zipped.writestr('deltaCves/CVE-2026-19999.json', '{broken')
    return output.getvalue()


def at_cap(*releases):
    return wire(list(releases)), 200, {'Link': f'<{PAGE_TWO}>; rel="next"'}


class CoverageCase(StoreCase):
    def start(self, now, cursor_release, when, routes, watches=()):
        self.now = at(now)
        if cursor_release is not None:
            self.cve_cursor(cursor_release['tag_name'], at(when))
        self.source, self.opener = self.cvelist(routes)
        self.engine = self.open_engine(watches)

    def open_engine(self, watches=()):
        config = Config(self.directory / 'state.db', self.directory / 'unused.toml',
                        None, 'https://notify.invalid', 'test', None)
        clock = lambda: self.now
        return Engine(self.store, watches, AliasMap.load(False), config, clock, RecordingNotifier(clock))

    def cycle(self, now=None):
        if now is not None:
            self.now = at(now)
        results = self.cve_poll(self.source)
        self.engine.run_cycle(results)
        return [(r.origin, r.status, r.cursor) for r in results]

    def cursor(self):
        return self.store.connection.execute("SELECT value FROM cursors WHERE source='cvelist'").fetchone()[0]

    def fetch_owed(self):
        return self.store.connection.execute(
            "SELECT 1 FROM retry_queue WHERE source='cvelist' AND record_id='@fetch'").fetchone() is not None

    def requested(self, url):
        return sum(request.full_url == url for request in self.opener.requests)


class ClosingTests(CoverageCase):
    def test_direct_end_of_day_tag_does_not_certify_an_hourly_asset(self):
        previous, today = release(2, 22), release(3, 3)
        hourly = release(2, 23)['assets'][1]
        eod = end_of_day(2, hourly)
        self.start('2026-11-03T03:15:00', previous, '2026-11-02T22:00:00', {
            RELEASES_URL: wire([today, previous]),
            RELEASES_URL + '/tags/' + eod['tag_name']: wire(eod),
            hourly['browser_download_url']: archive(),
            delta_url(today): archive(count=2),
        })
        self.assertNotIn(eod['tag_name'], [cursor for _, _, cursor in self.cycle()])
        self.assertNotEqual(self.cursor(), eod['tag_name'])

    def test_listed_end_of_day_tag_does_not_certify_an_hourly_asset(self):
        previous, later, today = release(2, 21), release(2, 22), release(3, 3)
        eod = end_of_day(2, release(2, 23)['assets'][1])
        self.start('2026-11-03T03:15:00', previous, '2026-11-02T21:00:00', {
            RELEASES_URL: wire([today, eod, later, previous]),
            delta_url(later): archive(), delta_url(eod): archive(), delta_url(today): archive(count=2),
        })
        self.assertNotIn(eod['tag_name'], [cursor for _, _, cursor in self.cycle()])
        self.assertNotEqual(self.cursor(), eod['tag_name'])

    def test_listed_hourly_end_of_day_tag_at_the_cap_needs_a_snapshot(self):
        previous, later, today = release(2, 21), release(2, 22), release(3, 3)
        eod = end_of_day(2, release(2, 23)['assets'][1])
        self.start('2026-11-03T03:15:00', previous, '2026-11-02T21:00:00', {
            RELEASES_URL: at_cap(today, eod, later, previous), PAGE_TWO: CAPPED,
            delta_url(later): archive(), delta_url(eod): archive(), delta_url(today): archive(count=2),
            snapshot_url(today): archive(snapshot=True),
        })
        self.assertEqual(self.cycle(), [(Origin.SNAPSHOT, FetchStatus.COMPLETE, today['tag_name']),
                                        (Origin.DELTA, FetchStatus.COMPLETE, today['tag_name'])])

    def test_hourly_end_of_day_tag_in_grace_does_not_let_the_poll_reach_today(self):
        previous, last_hour, today = release(2, 22), release(2, 23), release(3, 0)
        eod = end_of_day(2, previous['assets'][1])
        self.start('2026-11-03T00:30:00', previous, '2026-11-02T22:00:00', {
            RELEASES_URL: wire([today, last_hour, previous]),
            RELEASES_URL + '/tags/' + eod['tag_name']: wire(eod),
            delta_url(last_hour): archive(count=2), delta_url(today): archive(),
        })
        self.assertEqual(self.cycle(), [(Origin.DELTA, FetchStatus.COMPLETE, last_hour['tag_name'])])

    def test_real_end_of_day_file_still_closes_the_day_directly_or_listed(self):
        previous, today, eod = release(2, 22), release(3, 3), end_of_day(2)
        for listed in (False, True):
            with self.subTest(listed=listed):
                self.store.connection.execute('DELETE FROM cursors')
                self.start('2026-11-03T03:15:00', previous, '2026-11-02T22:00:00', {
                    RELEASES_URL: wire([today, *([eod] if listed else []), previous]),
                    RELEASES_URL + '/tags/' + eod['tag_name']: wire(eod),
                    delta_url(eod): archive(), delta_url(today): archive(count=2),
                })
                self.assertEqual([r.cursor for r in self.cve_poll(self.source)],
                                 [eod['tag_name'], today['tag_name']])

    def test_closed_day_is_looked_up_even_when_the_listing_lags(self):
        previous, missing = end_of_day(1), end_of_day(2)
        self.start('2026-11-03T03:30:00', previous, '2026-11-01T23:59:59', {
            RELEASES_URL: wire([previous]),
            RELEASES_URL + '/tags/' + missing['tag_name']: wire(missing), delta_url(missing): archive(),
        })
        self.assertEqual(self.cycle(), [(Origin.DELTA, FetchStatus.COMPLETE, missing['tag_name'])])

    def test_a_thousand_entries_without_a_next_link_are_capped_not_exhausted(self):
        previous, last_hour, today = release(3, 22), release(3, 23), release(4, 3)
        filler = [{'draft': True}] * (LISTING_RESULT_CAP - 3)
        self.start('2026-11-04T03:15:00', previous, '2026-11-03T22:00:00', {
            RELEASES_URL: wire([today, last_hour, previous, *filler]),
            delta_url(last_hour): archive(), delta_url(today): archive(),
            snapshot_url(today): archive(snapshot=True),
        })
        self.assertEqual(self.cycle(), [(Origin.SNAPSHOT, FetchStatus.COMPLETE, today['tag_name']),
                                        (Origin.DELTA, FetchStatus.COMPLETE, today['tag_name'])])

    def test_snapshot_closes_a_day_whose_last_file_failed_at_the_cap(self):
        previous, fallback, failed, today = release(3, 21), release(3, 22), release(3, 23), release(4, 2)
        self.start('2026-11-03T23:45:00', previous, '2026-11-03T21:00:00', {
            RELEASES_URL: at_cap(failed, fallback, previous), PAGE_TWO: CAPPED,
            delta_url(failed): (b'', 503, {}), delta_url(fallback): archive(), delta_url(today): archive(),
            snapshot_url(today): archive(snapshot=True),
        })
        self.assertEqual([status for _, status, _ in self.cycle()], [FetchStatus.FAILED])
        self.assertEqual((self.cursor(), self.fetch_owed()), (previous['tag_name'], True))
        self.opener.routes[RELEASES_URL] = at_cap(today, fallback, previous)
        self.assertEqual(self.cycle('2026-11-04T02:30:00'),
                         [(Origin.SNAPSHOT, FetchStatus.COMPLETE, today['tag_name']),
                          (Origin.DELTA, FetchStatus.COMPLETE, today['tag_name'])])
        self.assertEqual((self.cursor(), self.fetch_owed()), (today['tag_name'], False))


class OwedTests(CoverageCase):
    def test_empty_file_after_a_damaged_one_that_held_a_record_is_refused(self):
        previous, latest = release(3, 10), release(3, 12)
        self.start('2026-11-03T12:30:00', previous, '2026-11-03T10:00:00', {
            RELEASES_URL: wire([latest, previous]), delta_url(latest): delta(10000, broken=True)})
        self.assertEqual([status for _, status, _ in self.cycle()], [FetchStatus.PARTIAL])
        self.assertIsNotNone(self.engine._record('CVE-2026-10000'))

        self.opener.routes[delta_url(latest)] = delta()
        self.assertNotIn(FetchStatus.COMPLETE, [status for _, status, _ in self.cycle('2026-11-03T13:00:00')])
        self.assertEqual((self.cursor(), self.fetch_owed()), (previous['tag_name'], True))

        self.opener.routes[delta_url(latest)] = delta(10000, 19999)
        self.assertEqual([status for _, status, _ in self.cycle('2026-11-03T13:30:00')], [FetchStatus.COMPLETE])
        self.assertEqual((self.cursor(), self.fetch_owed()), (latest['tag_name'], False))

    def test_empty_end_of_day_file_is_refused_after_a_damaged_next_day_marked_later(self):
        last_hour, today, eod = release(3, 23), release(4, 2), end_of_day(3)
        self.start('2026-11-03T23:30:00', release(3, 22), '2026-11-03T22:00:00', {
            RELEASES_URL: wire([last_hour]), delta_url(last_hour): delta(10000),
            delta_url(today): delta(10001, broken=True), delta_url(eod): delta()})
        self.assertEqual([status for _, status, _ in self.cycle()], [FetchStatus.COMPLETE])
        self.opener.routes[RELEASES_URL] = wire([today, last_hour])
        self.assertEqual([status for _, status, _ in self.cycle('2026-11-04T02:30:00')], [FetchStatus.PARTIAL])

        self.opener.routes.update({RELEASES_URL: wire([last_hour]),
                                   RELEASES_URL + '/tags/' + eod['tag_name']: wire(eod)})
        self.assertEqual([status for _, status, _ in self.cycle('2026-11-04T02:40:00')], [FetchStatus.PARTIAL])
        self.assertEqual((self.cursor(), self.fetch_owed()), (last_hour['tag_name'], True))

        self.opener.routes[delta_url(eod)] = delta(10000, 10002)
        self.assertEqual([status for _, status, _ in self.cycle('2026-11-04T02:50:00')], [FetchStatus.COMPLETE])
        self.assertEqual(self.cursor(), eod['tag_name'])

    def test_empty_file_on_the_next_day_is_not_refused_by_yesterdays_records(self):
        previous, latest = release(3, 23), release(4, 1)
        eod = end_of_day(3)
        self.start('2026-11-04T01:30:00', release(3, 10), '2026-11-03T10:00:00', {
            RELEASES_URL: wire([latest, eod, previous]), delta_url(eod): delta(10000), delta_url(latest): delta()})
        self.assertEqual([status for _, status, _ in self.cycle()], [FetchStatus.COMPLETE] * 2)
        self.assertEqual(self.cursor(), latest['tag_name'])

    def test_failed_delta_after_a_catch_up_snapshot_does_not_fetch_the_snapshot_again(self):
        previous, today = release(18, 23), release(20, 2)
        self.store.set_meta('cvelist_snapshot_complete', '1')
        self.store.set_meta('cvelist_snapshot_cutoff', '2026-11-02T00:00:00+00:00')
        self.start('2026-11-20T03:00:00', previous, '2026-11-18T23:00:00', {
            RELEASES_URL: wire([today, previous]), snapshot_url(today): archive(snapshot=True),
            delta_url(today): (b'', 503, {})})
        self.assertEqual([(origin, status) for origin, status, _ in self.cycle()],
                         [(Origin.SNAPSHOT, FetchStatus.COMPLETE), (Origin.DELTA, FetchStatus.FAILED)])
        self.assertTrue(self.fetch_owed())
        self.assertEqual([(origin, status) for origin, status, _ in self.cycle('2026-11-20T03:10:00')],
                         [(Origin.DELTA, FetchStatus.FAILED)])
        self.assertEqual(self.requested(snapshot_url(today)), 1)
        self.opener.routes[delta_url(today)] = archive()
        self.assertEqual(self.cycle('2026-11-20T03:20:00'),
                         [(Origin.DELTA, FetchStatus.COMPLETE, today['tag_name'])])
        self.assertEqual((self.cursor(), self.fetch_owed(), self.requested(snapshot_url(today))),
                         (today['tag_name'], False, 1))

    def test_midnight_tag_whose_delta_failed_beside_a_snapshot_is_still_owed(self):
        today = release(20, 0)
        today['assets'][1]['name'] = '2026-11-20_delta_CVEs_at_0100Z.zip'
        for label, previous in (('bootstrap', None), ('catch-up', release(18, 23))):
            with self.subTest(label):
                self.store.connection.execute('DELETE FROM cursors')
                self.store.connection.execute('DELETE FROM retry_queue')
                self.store.connection.execute("DELETE FROM meta WHERE k LIKE '%cve%'")
                if previous:
                    self.store.set_meta('cvelist_snapshot_complete', '1')
                    self.store.set_meta('cvelist_snapshot_cutoff', '2026-11-02T00:00:00+00:00')
                self.start('2026-11-20T01:10:00', previous, '2026-11-18T23:00:00', {
                    RELEASES_URL: wire([today, *([previous] if previous else [])]),
                    snapshot_url(today): archive(snapshot=True), delta_url(today): (b'', 503, {})})
                if previous:
                    self.now = at('2026-11-20T03:10:00')
                self.assertEqual([(origin, status) for origin, status, _ in self.cycle()],
                                 [(Origin.SNAPSHOT, FetchStatus.COMPLETE), (Origin.DELTA, FetchStatus.FAILED)])
                self.opener.routes[delta_url(today)] = archive()
                self.now += timedelta(minutes=10)
                self.assertEqual(self.cycle(), [(Origin.DELTA, FetchStatus.COMPLETE, today['tag_name'])])
                self.assertEqual((self.cursor(), self.fetch_owed(), self.requested(snapshot_url(today))),
                                 (today['tag_name'], False, 1))

    def test_failed_snapshot_stays_owed_when_a_capped_listing_drops_the_release(self):
        previous, today = end_of_day(2), release(4, 2)
        self.start('2026-11-04T03:00:00', previous, '2026-11-02T23:59:59', {
            RELEASES_URL: at_cap(today, previous), PAGE_TWO: CAPPED,
            snapshot_url(today): (b'', 503, {}), delta_url(today): archive()})
        self.cycle()
        self.assertTrue(self.fetch_owed())
        self.opener.routes[RELEASES_URL] = at_cap(previous)
        self.assertNotIn(FetchStatus.COMPLETE, [status for _, status, _ in self.cycle('2026-11-04T03:05:00')])
        self.assertEqual((self.cursor(), self.fetch_owed()), (previous['tag_name'], True))
        self.opener.routes.update({RELEASES_URL: at_cap(today, previous),
                                   snapshot_url(today): archive(snapshot=True)})
        self.cycle('2026-11-04T03:35:00')
        self.assertEqual((self.cursor(), self.fetch_owed()), (today['tag_name'], False))


class Crash(BaseException):
    pass


class IngestCrashTests(CoverageCase):
    """Stop the process on either side of each ingest commit, reopen, and finish."""

    def setUp(self):
        super().setUp()
        self.root, self.runs = self.directory, 0

    def scenarios(self):
        previous, latest = release(2, 10), release(3, 2)
        eod = end_of_day(2)
        yield 'two days', ('2026-11-03T03:15:00', previous, '2026-11-02T10:00:00', {
            RELEASES_URL: wire([latest, eod, previous]),
            delta_url(eod): delta(10000, 10001), delta_url(latest): delta(10002)}), {}, 2
        yield 'damaged second day', ('2026-11-03T03:15:00', previous, '2026-11-02T10:00:00', {
            RELEASES_URL: wire([latest, eod, previous]),
            delta_url(eod): delta(10000), delta_url(latest): delta(10002, broken=True)}), {}, 2
        stale, today = release(18, 23), release(20, 2)
        yield 'catch-up snapshot', ('2026-11-20T03:00:00', stale, '2026-11-18T23:00:00', {
            RELEASES_URL: wire([today, stale]), snapshot_url(today): archive(snapshot=True),
            delta_url(today): delta(10002)}), {
                'cvelist_snapshot_complete': '1', 'cvelist_snapshot_cutoff': '2026-11-02T00:00:00+00:00'}, 2

    def state(self):
        rows = lambda query: [tuple(row) for row in self.store.connection.execute(query)]
        return dict(
            cursors=rows('SELECT * FROM cursors'), records=rows('SELECT id FROM records ORDER BY id'),
            retries=rows('SELECT source,record_id FROM retry_queue ORDER BY 1,2'),
            pairs=rows('SELECT watch_id,record_id,state,episode,baseline FROM pairs ORDER BY 1,2'),
            events=rows('SELECT key FROM events ORDER BY 1'),
            outbox=rows('SELECT pair_key,reasons_json FROM outbox ORDER BY 1,2'),
            meta=rows("SELECT k,v FROM meta WHERE k LIKE 'cvelist%' OR k LIKE 'pending_ingest:%' ORDER BY 1"))

    def begin(self, scenario, meta):
        self.runs += 1
        self.directory = self.root / f'run-{self.runs}'
        self.directory.mkdir()
        self.store = self.open_store()
        for key, value in {**meta, 'baseline_complete': '1'}.items():
            self.store.set_meta(key, value)
        self.start(*scenario, watches=load_watchlist_text(WATCH))

    def crash(self, commit, after):
        ingest, transaction, seen = self.engine._ingest, self.store.transaction, 0

        def stopping(result):
            nonlocal seen
            ingest(result)
            seen += 1
            if seen == commit:
                if not after:
                    raise Crash
                self.store.transaction = dead

        def dead():
            raise Crash
        self.engine._ingest = stopping
        with self.assertRaises(Crash):
            self.cycle()
        self.store.transaction = transaction
        self.assertFalse(self.store.connection.in_transaction)
        self.store.connection.close()

    def test_restart_around_each_ingest_commit_matches_an_uninterrupted_run(self):
        for label, scenario, meta, commits in self.scenarios():
            routes = scenario[3]
            self.begin(scenario, meta)
            self.assertEqual(len(self.cycle()), commits)
            self.now += timedelta(minutes=10)
            self.cycle()
            expected = self.state()
            self.assertTrue(expected['events'])
            self.begin(scenario, meta)
            committed = self.state()
            for commit in range(1, commits + 1):
                for after in (False, True):
                    with self.subTest(label, commit=commit, after=after):
                        self.begin(scenario, meta)
                        self.crash(commit, after)
                        self.store = self.open_store()
                        if after:
                            self.assertNotEqual(self.state(), committed)
                            committed = self.state()
                        else:
                            self.assertEqual(self.state(), committed, 'part of an uncommitted result survived')
                        self.source, self.opener = self.cvelist(routes)
                        self.engine = self.open_engine(load_watchlist_text(WATCH))
                        self.cycle()
                        self.now += timedelta(minutes=10)
                        self.cycle()
                        self.assertEqual(self.state(), expected)
                        if label == 'catch-up snapshot' and (commit, after) != (1, False):
                            self.assertEqual(self.requested(snapshot_url(release(20, 2))), 0,
                                             'the committed snapshot was downloaded again')
