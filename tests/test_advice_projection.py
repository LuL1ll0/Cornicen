"""CNA projection selection and matching-only gap comparisons."""

from copy import deepcopy
from datetime import timedelta
import json

from cornicen import validate
from cornicen.sources.cvelist_gap import _compare
from cornicen.store import project_record
from tests.source_helpers import expected_projection
from tests.test_advice_body import AdviceCase, CVE, LINK, URL, prose, record, reference
from tests.test_fix_g import real_records


def selection_cases():
    patch = reference('https://vendor.example/adv?page=21', ['patch'])
    later_patch = reference('https://vendor.example/adv?page=22', ['patch'])
    bad_vendor = [reference(URL, 'vendor-advisory'), reference(URL, ['not-vendor-advisory'])]
    bad_patch = [reference(URL, 'not-a-patch'), reference(URL, ['not-a-patch'])]
    yield (record(solutions=[prose('Alternative', 'fr'), [], prose('Bad', 1), prose(1),
                             prose(''), prose('\u202e\t'), prose('Install release 2', 'EN-gb'),
                             prose('Later')],
                  workarounds=[prose('   '), prose('First fallback', 'fr'), prose('Second', 'es')],
                  references=bad_vendor + bad_patch + [reference('http://vendor.example', ['patch']),
                                                      patch, later_patch]),
           {'solutions': [prose('Install release 2', 'EN-gb')],
            'workarounds': [prose('First fallback', 'fr')], 'references': [patch]})
    yield (record(references=[patch, reference('https://vendor.example:0/'),
                             reference(URL, ['patch', 'vendor-advisory'])]),
           {'references': [reference()]})
    empty = record(solutions=[prose('\u202e'), prose(4)], workarounds='not a list',
                   references=bad_vendor + bad_patch + [reference(12)])
    empty['containers']['adp'] = [{'solutions': [prose('Ignored ADP prose')]}]
    yield empty, {}


class AdviceProjectionTests(AdviceCase):
    def test_a1_selection_priority_and_absence(self):
        for raw, expected in selection_cases():
            with self.subTest(expected=expected):
                projected = project_record(raw)
                cna = projected['containers']['cna']
                self.assertEqual({k: v for k, v in cna.items()
                                  if k in ('solutions', 'workarounds', 'references')}, expected)
                self.assertNotIn('solutions', projected['containers'].get('adp', [{}])[0])

    def test_a2_projection_idempotence_and_validation(self):
        for raw in [r for group in real_records() for r in group] + [r for r, _ in selection_cases()]:
            with self.subTest(cve=raw['cveMetadata']['cveId']):
                projected = project_record(raw)
                self.assertEqual(project_record(projected), projected)
                self.assertEqual(validate.record(projected), [])

    def test_a3_projection_copies_raw_strings(self):
        raw_prose = prose(' \tFirst\u202e   second \u200d\n', 'EN-x-example')
        raw_url = 'https://VeNdOr.example/%2f?a=b&c=d#fragment'
        raw = record(solutions=[{**raw_prose, 'extra': 'ignored'}],
                     workarounds=[raw_prose], references=[reference(raw_url)])
        cna = project_record(raw)['containers']['cna']
        self.assertEqual(cna['solutions'], [raw_prose])
        self.assertEqual(cna['workarounds'], [raw_prose])
        self.assertEqual(cna['references'], [reference(raw_url)])
        for key, value in raw_prose.items():
            self.assertEqual(cna['solutions'][0][key].encode(), value.encode())

    def test_a4_url_rule_in_projection_and_full_body(self):
        kept = (URL, 'https://vendor.example/a*b_c~d', 'https://vendor.example/p#frag',
                'https://vendor.example:65535/a%2Fb?x=1&y=@/?#q?', 'https://vendor.example/' + 'a' * 489)
        rejected = ('http://vendor.example/a', 'javascript:example', 'https://u:p@vendor.example/',
                    'https://vendor.example:bogus/', 'https://vendor.example:0/',
                    'https://vendor.example:65536/', 'https://vendor.example/a%zz',
                    'https://vendor.example/a#b#c', 'https://vendor.example/a<bad>"',
                    'https://vendor.example/a\\b', 'https://vendor.example/a`b',
                    ' https://vendor.example/a', 'https://vendor.example/a\tb',
                    'https://-vendor.example/adv', 'https://' + 'a' * 64 + '.example/adv',
                    'https://vendor/a', 'https://[::1]/', 'https://véndor.example/a',
                    'https://vendor.example/' + 'a' * 490, 'HTTPS://vendor.example/a',
                    'HTTPS://vendor.example/adv?page=2', 'Https://vendor.example/adv',
                    *('https://vendor.example/a' + c for c in '{}|^[]'))
        for allowed, urls in ((True, kept), (False, rejected)):
            for url in urls:
                with self.subTest(url=url, allowed=allowed):
                    refs = [reference(url)]
                    raw = record(references=refs)
                    cna = project_record(raw)['containers']['cna']
                    self.assertEqual(cna, expected_projection(raw)['containers']['cna'])
                    body = self.body(references=refs)
                    if allowed:
                        self.assertEqual(cna['references'], refs)
                        self.assertEqual(body['advice']['link'], {**LINK, 'url': url})
                    else:
                        self.assertNotIn('references', cna)
                        self.assertNotIn('advice', body)

    def test_a5_malformed_advice_does_not_break_ingest(self):
        for fields in ({'solutions': {}, 'workarounds': [2], 'references': {}},
                       {'references': [None, reference(42)], 'solutions': [False]}):
            with self.subTest(fields=fields):
                raw = record(**fields)
                cna = project_record(raw)['containers']['cna']
                self.assertTrue(set(fields).isdisjoint(cna))
                self.ingest(raw)
                self.assertIsNotNone(self.engine._record(CVE))
                self.assertEqual(self.db.execute('SELECT count(*) FROM retry_queue').fetchone()[0], 0)

    def test_a10a_equal_time_title_or_affected_difference_is_undecided(self):
        raw = record()
        self.seed(raw)
        for change in ({'title': 'Changed title'}, {'affected': []}):
            with self.subTest(change=change):
                tip = deepcopy(raw)
                tip['containers']['cna'].update(change)
                self.assertEqual(_compare(self.store, CVE, json.dumps(tip)), 'undecided')

    def test_a10b_equal_time_advice_only_difference_is_covered_both_ways(self):
        raw = record()
        revised = record(solutions=[prose('Update version')], workarounds=[prose('Pause module')],
                         references=[reference()])
        for stored, tip in ((raw, revised), (revised, raw)):
            with self.subTest(stored=stored):
                self.seed(stored)
                self.assertEqual(_compare(self.store, CVE, json.dumps(tip)), 'covered')

    def test_a15_mixed_store_gains_advice_on_ingest(self):
        self.ingest(record())
        row, = self.pair_rows()
        self.assertNotIn('advice', json.loads(row['body_json']))
        self.assertEqual(self.db.execute('SELECT count(*) FROM retry_queue').fetchone()[0], 0)
        self.now += timedelta(minutes=10)
        raw = record(references=[reference()])
        raw['cveMetadata']['dateUpdated'] = self.now.isoformat()
        self.ingest(raw)
        self.due()
        only, = self.delivered()
        self.assertEqual(only.body['advice']['link'], LINK)
