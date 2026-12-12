"""Regressions for source findings that stay within one function."""

from datetime import date, datetime, timedelta
import gzip
from io import BytesIO
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlencode, urlsplit
import xml.etree.ElementTree as ET
import zipfile

from cornicen.adapterstore import AdapterStore, stamp
from cornicen.csaf import normalise as csaf_normalise
from cornicen.feedvalidate import validate_resource
from cornicen.model import FetchStatus
from cornicen.sources import cvelist_gap as gap
from cornicen.sources.cvelist import RELEASES_URL
from cornicen.sources.epss import EpssSource, URL as EPSS_URL
from cornicen.sources.github_advisories import GitHubAdvisories, GitHubState
from cornicen.sources.msrc_csaf import DIRECTORY
from cornicen.sources.synology_rss import SynologyRss, SynologyState, URL as SYNOLOGY_URL
from tests import test_cvelist_gap as gapfix
from tests.findings_osv_support import DebianCase, archive as osv_archive, record as osv_record
from tests.findings_support import FIXTURES, NOW, StoreCase, wire
from tests.source_helpers import Opener, archive, release


class ListingLinkTests(StoreCase):
    def listing(self, link, *, page_two, first=RELEASES_URL, redirect=None):
        self.now = datetime.fromisoformat('2026-11-03T05:30:00Z')
        previous, last_hour, today = release(2, 22), release(2, 23), release(3, 5)
        self.cve_cursor(previous['tag_name'], datetime.fromisoformat('2026-11-02T22:00:00Z'))
        routes = {
            first: (wire([today, previous]), 200, {'Link': link}),
            page_two: wire([last_hour]),
            last_hour['assets'][1]['browser_download_url']: archive(count=2),
            today['assets'][1]['browser_download_url']: archive(),
        }
        if redirect:
            routes.update(redirect)
        source, opener = self.cvelist(routes)
        results = [(r.status, r.cursor) for r in self.cve_poll(source)]
        self.assertEqual(results, [(FetchStatus.COMPLETE, last_hour['tag_name']),
                                   (FetchStatus.COMPLETE, today['tag_name'])],
                         [r.full_url for r in opener.requests])

    def test_next_relation_after_another_parameter_does_not_hide_yesterdays_final_delta(self):
        page_two = RELEASES_URL + '?page=2'
        self.listing(f'<{page_two}>; type="application/json"; rel=next', page_two=page_two)

    def test_next_relation_survives_other_links_and_a_relation_list(self):
        page_two = RELEASES_URL + '?page=2'
        self.listing(f'<{RELEASES_URL}?page=9>; rel="last", <{page_two}>; title="a, b; c"; REL="x next"',
                     page_two=page_two)

    def test_relative_next_link_uses_the_address_that_served_the_page(self):
        canonical = 'https://api.github.com/repositories/1/releases'
        self.listing('<?page=2>; rel="next"', page_two=canonical + '?page=2', first=canonical,
                     redirect={RELEASES_URL: (b'', 301, {'Location': canonical}),
                               RELEASES_URL + '?page=2': wire([])})


class DamagedDeltaTests(StoreCase):
    def poll_delta(self, body):
        previous, latest = release(3, 10), release(3, 12)
        self.store.connection.execute('DELETE FROM cursors')
        self.cve_cursor(previous['tag_name'], self.now.replace(hour=10))
        source, _ = self.cvelist({RELEASES_URL: wire([latest, previous]),
                                  latest['assets'][1]['browser_download_url']: body})
        result, = self.cve_poll(source)
        return result

    def test_truncated_archive_is_partial(self):
        body = archive()
        for cut in (1, 10, 21):
            with self.subTest(cut=cut):
                result = self.poll_delta(body[:-cut])
                self.assertEqual(result.status, FetchStatus.PARTIAL, result.errors)

    def test_archive_missing_part_of_its_comment_is_partial(self):
        output = BytesIO(archive())
        with zipfile.ZipFile(output, 'a') as zipped:
            zipped.comment = b'complete archive comment'
        self.assertEqual(self.poll_delta(output.getvalue()).status, FetchStatus.COMPLETE)
        result = self.poll_delta(output.getvalue()[:-5])
        self.assertEqual(result.status, FetchStatus.PARTIAL, (result.cursor, result.errors))

    def test_zip64_archive_missing_part_of_its_comment_is_partial(self):
        output = BytesIO()
        with zipfile.ZipFile(BytesIO(archive())) as original, patch.object(zipfile, 'ZIP64_LIMIT', 1):
            with zipfile.ZipFile(output, 'w') as zipped:
                name, = original.namelist()
                zipped.writestr(name, original.read(name))
                zipped.comment = b'ZIP64 delta comment'
        self.assertEqual(self.poll_delta(output.getvalue()).status, FetchStatus.COMPLETE)
        self.assertEqual(self.poll_delta(output.getvalue()[:-1]).status, FetchStatus.PARTIAL)


class GapMidnightTests(unittest.TestCase):
    setUp = gapfix.GapTests.setUp
    set_rate = gapfix.GapTests.set_rate
    cursor = gapfix.GapTests.cursor
    tick = gapfix.GapTests.tick
    day = gapfix.GapTests.day

    def midnight_tip(self):
        """A commit exactly at the next midnight, and the day's own tip behind it."""
        self.cursor()
        self.fake.usual()
        tip_url = gapfix.listing(tip=True)
        query = parse_qs(urlsplit(tip_url).query)
        midnight = query['until'][0]
        previous_tip = self.fake.routes[tip_url]
        self.fake.routes[tip_url] = [gapfix.commit('1' * 40, midnight, gapfix.TIP)]
        last_second = datetime.fromisoformat(midnight) - timedelta(seconds=1)
        query['until'] = [last_second.isoformat().replace('+00:00', 'Z')]
        self.fake.routes[gap.COMMITS + '?' + urlencode(query, doseq=True)] = previous_tip
        self.fake.routes[gap.COMMITS + '/' + gapfix.TIP] = previous_tip[0]

    def test_midnight_commit_does_not_hide_previous_days_tip(self):
        self.midnight_tip()

        self.tick()
        state = self.day()

        self.assertEqual(state['scan'], 'complete', state)
        self.assertEqual(state['counts'].get('absent'), 1)

    def test_audit_left_undecided_by_an_earlier_version_is_finished(self):
        self.midnight_tip()
        self.store.set_meta(gap.DAYS, json.dumps(
            {gapfix.D: {'scan': 'undecided', 'diagnostic': 'commit proof'}}))

        self.tick()
        state = self.day()

        self.assertEqual(state['scan'], 'complete', state)
        self.assertEqual(state['counts'].get('absent'), 1)


class EpssUtcDateTests(StoreCase):
    def poll(self, label):
        body = gzip.compress(f'#model_version:v1,score_date:{label}\n'.encode()
                             + b'cve,epss,percentile\nCVE-2026-1234,0.1,0.2\n')
        result, = EpssSource(self.http(Opener({EPSS_URL: body})), self.store).poll(self.now)
        return result

    def test_offset_timestamp_does_not_advance_the_score_date_early(self):
        self.now = datetime.fromisoformat('2026-11-03T23:00:00Z')
        result = self.poll('2026-11-04T00:30:00+02:00')
        self.assertEqual(result.status, FetchStatus.COMPLETE, result.errors)
        self.assertEqual((result.epss_date, result.cursor), (date(2026, 11, 3), '2026-11-03'))

    def test_label_whose_utc_date_cannot_be_represented_is_a_failed_result(self):
        result = self.poll('0001-01-01T00:01:00+01:00')
        self.assertEqual(result.status, FetchStatus.FAILED)

    def test_first_new_file_after_a_misdated_stored_date_is_accepted(self):
        # An earlier version stored the label's local date, one day ahead of UTC.
        self.store.connection.execute('INSERT INTO cursors VALUES (?,?,?)',
                                      ('epss', '2026-11-04', '2026-11-04T00:00:00+00:00'))
        self.now = datetime.fromisoformat('2026-11-04T23:00:00Z')
        result = self.poll('2026-11-05T00:30:00+02:00')
        self.assertEqual((result.status, result.epss_date), (FetchStatus.COMPLETE, date(2026, 11, 4)),
                         result.errors)


class Pages(Opener):
    """Serve one listing body per traversal, repeating the last."""

    def __init__(self, url, pages):
        super().__init__({})
        self.url, self.pages = url, list(pages)

    def open(self, request, timeout=None):
        self.routes[self.url] = wire(self.pages.pop(0) if len(self.pages) > 1 else self.pages[0])
        return super().open(request, timeout)


class GitHubMemberTests(StoreCase):
    def setUp(self):
        super().setUp()
        self.member, *_ = json.loads((FIXTURES / 'github' / 'advisories_sample.json').read_bytes())

    def cycle(self, *pages):
        repository = 'examplecorp/example'
        watches = [SimpleNamespace(github=[SimpleNamespace(repository=repository)])]
        url = ('https://api.github.com/repos/' + repository
               + '/security-advisories?state=published&sort=created&direction=desc&per_page=100')
        state = GitHubState(self.store)
        adapter = GitHubAdvisories(self.http(Pages(url, pages)), watches, state, lambda: self.now)
        classification = AdapterStore(self.store, self.directory).process(
            'github', adapter.poll(), stamp(self.now), required_resources=adapter.required_resources())
        accepted = [r[0] for r in self.store.connection.execute('SELECT source_id FROM advisories')]
        quarantined = self.store.connection.execute('SELECT count(*) FROM quarantine').fetchone()[0]
        return classification, accepted, quarantined

    def test_non_object_member_does_not_discard_a_valid_sibling(self):
        for bad in (None, 'text', ['\ud800'], dict(self.member, ghsa_id='example\ud800')):
            with self.subTest(bad=ascii(bad)[:40]):
                self.setUp()
                self.assertEqual(self.cycle([self.member, bad]),
                                 ('PARTIAL', [self.member['ghsa_id']], 1))

    def test_key_order_inside_a_bad_entry_does_not_make_traversals_differ(self):
        first = [self.member, [{'left': 1, 'right': 2}]]
        second = [self.member, [{'right': 2, 'left': 1}]]
        self.assertEqual(self.cycle(first, second, first), ('PARTIAL', [self.member['ghsa_id']], 1))

    def test_traversals_that_differ_only_in_a_bad_entry_are_unstable(self):
        self.assertEqual(self.cycle(*([self.member, [n]] for n in range(3))), ('PARTIAL', [], 0))

    def test_page_without_any_advisory_object_fails(self):
        self.assertEqual(self.cycle([None, 'text', 3]), ('FAILED', [], 0))


class CsafCveFieldTests(unittest.TestCase):
    def test_present_but_malformed_cve_is_not_treated_as_absent(self):
        raw = json.loads((FIXTURES / 'msrc' / 'advisory_sample.json').read_bytes())
        self.assertNotIn('mapping_error', csaf_normalise(raw, path='2026/a.json', directory_url=DIRECTORY))
        good = raw['vulnerabilities'][0]['cve']
        for value in ([good], {'id': good}, 7, None, '', 'CVE-26-1', good + '\n'):
            with self.subTest(value=value):
                raw['vulnerabilities'][0]['cve'] = value
                self.assertIn('mapping_error',
                              csaf_normalise(raw, path='2026/a.json', directory_url=DIRECTORY))

    def test_absent_cve_is_still_valid(self):
        raw = json.loads((FIXTURES / 'msrc' / 'advisory_sample.json').read_bytes())
        raw['vulnerabilities'][0].pop('cve')
        self.assertNotIn('mapping_error', csaf_normalise(raw, path='2026/a.json', directory_url=DIRECTORY))


class DebianCopyTests(DebianCase):
    def test_identical_copies_deduplicate_before_disjoint_projection_merge(self):
        a, b = osv_record(), osv_record(ecosystem='Debian:13')
        classification, members = self.cycle({
            'Debian': osv_archive([a]), 'Debian:12': osv_archive([a]), 'Debian:13': osv_archive([b]),
        })
        self.assertEqual(classification, 'COMPLETE', members)
        self.assertEqual([len(member['products']) for member in members], [2])


class MalformedMemberTests(StoreCase):
    def test_one_bad_member_is_quarantined_and_its_valid_sibling_kept(self):
        when = '2026-11-03T00:00:00Z'
        valid = dict(id='example-1', title='Example advisory', url='https://example.invalid/item',
                     products=[], evidence=[], cves=[], published=when, updated=when)
        missing = {key: value for key, value in valid.items() if key != 'id'}
        bad = {
            'null id, unencodable title': dict(valid, id=None, title='\ud800'),
            'missing id, unencodable title': dict(missing, title='\ud800'),
            'wrong type id, unencodable': dict(valid, id=['\udfff']),
            'unencodable id': dict(valid, id='\ud800'),
            'unencodable member': '\ud800',
            'not an object': None,
        }
        for label, member in bad.items():
            with self.subTest(label):
                result = validate_resource(
                    dict(status=200, path='example/feed', body=wire([member, valid])),
                    source='example', observed_at=NOW.isoformat())
                records = [record.data['source_id'] for record in result.checked_records()]
                self.assertEqual((records, result.classification, len(result.quarantine)),
                                 (['example-1'], 'PARTIAL', 1))
                # The same members as an adapter delivers them, spooled before validation.
                self.setUp()
                classification = AdapterStore(self.store, self.directory).process(
                    'example', [dict(status=200, path='example/feed', body=wire([member, valid]))], stamp(NOW))
                accepted = [r[0] for r in self.store.connection.execute('SELECT source_id FROM advisories')]
                quarantined = self.store.connection.execute('SELECT count(*) FROM quarantine').fetchone()[0]
                self.assertEqual((classification, accepted, quarantined), ('PARTIAL', ['example-1'], 1))


class SynologyDuplicateFieldTests(StoreCase):
    def check(self, key):
        rss = ET.fromstring((FIXTURES / 'synology' / 'feed_sample.xml').read_bytes())
        first, second, *_ = rss.findall('./channel/item')
        ET.SubElement(first, key).text = second.findtext(key)
        bad_id = first.findtext('guid').rsplit('/', 1)[-1]
        good_id = second.findtext('guid').rsplit('/', 1)[-1]
        adapter = SynologyRss(self.http(Opener({SYNOLOGY_URL: ET.tostring(rss, encoding='utf-8')})),
                              SynologyState(self.store), lambda: self.now)
        classification = AdapterStore(self.store, self.directory).process(
            'synology', adapter.poll(), stamp(self.now), required_resources=adapter.required_resources())
        accepted = {r[0] for r in self.store.connection.execute('SELECT source_id FROM advisories')}
        quarantined = self.store.connection.execute('SELECT count(*) FROM quarantine').fetchone()[0]
        self.assertEqual((classification, quarantined, bad_id in accepted, good_id in accepted),
                         ('PARTIAL', 1, False, True))

    def test_conflicting_pubdates_quarantine_only_that_item(self):
        self.check('pubDate')

    def test_conflicting_titles_quarantine_only_that_item(self):
        self.check('title')

    def test_conflicting_links_quarantine_only_that_item(self):
        self.check('link')

    def test_conflicting_descriptions_quarantine_only_that_item(self):
        self.check('description')

    def test_conflicting_guids_quarantine_only_that_item(self):
        self.check('guid')
