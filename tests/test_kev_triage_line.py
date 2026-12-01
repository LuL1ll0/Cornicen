"""Pin the KEV forensic triage line against unchanged v0.12.0 output."""

from collections import Counter
from copy import deepcopy
from datetime import timedelta
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from cornicen.model import FetchStatus, Notification
from cornicen.notify.file import FileNotifier
from cornicen.public_text import public_text
from cornicen.sources.kev import KevSource
from tests import test_kev_action_line
from tests.test_kev_action_line import (
    ACTION, KEV_LINE, action_line, escape_wire, match, ntfy_capture,
    posted_webhook, rendered, webhook_bytes,
)
from tools.gen_vocabulary import FIXED_PROTOCOL_LITERALS, generate


ROOT = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).parent / 'fixtures'
BASE = json.loads((FIXTURES / 'kev_triage' / 'notifications.json').read_bytes())
VOCABULARY = json.loads((FIXTURES / 'kev_triage' / 'vocabulary.json').read_bytes())
FIELD = 'forensicTriage'
LABEL = b'CISA forensic triage: '
ELIGIBLE = {
    'new': ('new match',),
    'added': ('KEV added',),
    'lapsed-with-match': ('new match', 'acceptance lapsed'),
}
INELIGIBLE = {
    'correction': ('correction',),
    'match-correction': ('new match', 'correction'),
    'added-correction': ('KEV added', 'correction'),
    'lapse': ('acceptance lapsed',),
    'renderer-only-epss': ('epss_crossed',),
}
SHAPES = ('alert', 'single', 'grouped')


class AlwaysEqual(str):
    def __eq__(self, other):
        return True


class EqualToYes:
    def __eq__(self, other):
        return other == 'Yes'


class RaisesOnEquality:
    def __eq__(self, other):
        raise AssertionError('non-string values must not be compared')


def kev_members(n):
    if 'items' in n.body:
        return [item['body']['kev'] for item in n.body['items'] if 'kev' in item['body']]
    return [n.body['kev']]


def case(name):
    spec = BASE['cases'][name]
    if 'input_base' in spec:
        n, _ = case(spec['input_base'])
        for kev in kev_members(n):
            kev[FIELD] = deepcopy(spec[FIELD])
    else:
        values = deepcopy(spec['input'])
        values['reasons'] = tuple(values['reasons'])
        for item in values['body'].get('items', []):
            item['reasons'] = tuple(item['reasons'])
        n = Notification(**values)
    return n, BASE['captures'][spec['capture']]


def line(value):
    return LABEL + value.encode('ascii') + b'\n'


def insert_line(body, value, *, count=1):
    assert body.count(KEV_LINE) == count
    return body.replace(KEV_LINE, KEV_LINE + line(value))


def base_render(capture):
    return capture['title'].encode('utf-8'), capture['render'].encode('utf-8')


class KevTriageLineTests(unittest.TestCase):
    def assert_unchanged(self, n, capture):
        self.assertEqual(rendered(n), base_render(capture))
        self.assertNotIn(LABEL, rendered(n)[1])
        self.assertEqual(self.posted_ntfy(n), (capture['ntfy'].encode('utf-8'),
                                              capture['ntfy_headers']))
        for adapter in ('slack', 'discord'):
            self.assertEqual(posted_webhook(self, adapter, n), capture[adapter].encode('utf-8'))

    def posted_ntfy(self, n):
        notifier, posts = ntfy_capture()
        self.assertTrue(notifier.send(n))
        self.assertEqual(len(posts), 1)
        return posts[0]

    def test_line_on_eligible_reasons(self):
        for name, reasons in ELIGIBLE.items():
            for value in ('Yes', 'No'):
                with self.subTest(reasons=reasons, value=value):
                    n, capture = case(f'eligible/{name}/{value}/action')
                    self.assertEqual(n.reasons, reasons)
                    self.assertEqual(n.body['kev'][FIELD], value)
                    title, base = base_render(capture)
                    expected = insert_line(base, value)
                    self.assertEqual(rendered(n), (title, expected))
                    self.assertIn(KEV_LINE + line(value) + action_line(ACTION), rendered(n)[1])

    def test_no_line_on_ineligible_reasons(self):
        # The engine strips epss_crossed when KEV is present. This input probes only the renderer.
        for name, reasons in INELIGIBLE.items():
            for shape in SHAPES:
                with self.subTest(case=name, shape=shape):
                    n, capture = case(f'ineligible/{name}/{shape}')
                    self.assertEqual([kev[FIELD] for kev in kev_members(n)],
                                     ['Yes'] * len(kev_members(n)))
                    self.assertTrue(all(kev['requiredAction'] == ACTION for kev in kev_members(n)))
                    member_reasons = ([item['reasons'] for item in n.body['items']
                                       if 'kev' in item['body']] if 'items' in n.body else [n.reasons])
                    self.assertEqual(member_reasons, [reasons] * len(kev_members(n)))
                    self.assert_unchanged(n, capture)

    def test_allow_list(self):
        for key in BASE['cases']:
            if key.startswith('allow-list/'):
                with self.subTest(case=key):
                    self.assert_unchanged(*case(key))
        for shape in SHAPES:
            for value in (AlwaysEqual('not Yes'), EqualToYes(), RaisesOnEquality(),
                          AlwaysEqual('Yes'), AlwaysEqual('No')):
                with self.subTest(shape=shape, value=value):
                    n, capture = case(f'allow-list/missing/{shape}')
                    for kev in kev_members(n):
                        kev[FIELD] = value
                    self.assert_unchanged(n, capture)

    def test_order_and_coexistence(self):
        for name in ELIGIBLE:
            for value in ('Yes', 'No'):
                with self.subTest(case=name, value=value):
                    n, capture = case(f'eligible/{name}/{value}/no-action')
                    self.assertNotIn('requiredAction', n.body['kev'])
                    title, base = base_render(capture)
                    self.assertEqual(rendered(n), (title, insert_line(base, value)))
                    self.assertIn(KEV_LINE + line(value) + b'SSVC:', rendered(n)[1])
        self.assert_unchanged(*case('allow-list/missing/alert'))

    def test_digest_members(self):
        n, capture = case('digest/single')
        title, base = base_render(capture)
        self.assertEqual(rendered(n), (title, insert_line(base, 'Yes')))

        n, capture = case('digest/grouped')
        title, base = base_render(capture)
        self.assertEqual(rendered(n), (title, insert_line(base, 'Yes', count=2)))
        before, after = base, rendered(n)[1]
        ids = [f'CVE-2099-{9000 + rank}' for rank in range(1, 6)]
        starts = [f'🚨 Cornicen: {record} —'.encode('utf-8') for record in ids[:4]]
        starts.append(f'{ids[4]} —'.encode('utf-8'))
        self.assertEqual([item['record_id'] for item in n.body['items']], ids)
        self.assertEqual([item['body'].get('kev', {}).get(FIELD) for item in n.body['items']],
                         ['Yes', None, None, 'Yes', 'Yes'])
        self.assertIn('acceptance lapsed', n.body['items'][3]['reasons'])
        for rank, start in enumerate(starts, 1):
            with self.subTest(rank=rank, record=ids[rank - 1]):
                stop = starts[rank] if rank < len(starts) else None
                old = before[before.index(start):before.index(stop) if stop else None]
                new = after[after.index(start):after.index(stop) if stop else None]
                self.assertTrue(old)
                self.assertEqual(new, insert_line(old, 'Yes') if rank in (1, 4) else old)
        self.assertEqual(after[after.index(starts[-1]):],
                         'CVE-2099-9005 — EPSS 0.0% · affected · KEV listed'.encode('utf-8'))
        self.assert_unchanged(*case('digest/compact-only'))

    def test_ntfy_footer_transitions(self):
        long, short = [footer.encode('utf-8') for footer in BASE['footers']]
        self.assertEqual((len(long), len(short)), (160, 135))
        for size, old_footer, new_footer in ((3935, long, short), (3936, long, b''),
                                              (4071, b'', long)):
            with self.subTest(base_size=size):
                n, capture = case(f'ntfy/{size}')
                title, before = base_render(capture)
                after = insert_line(before, 'Yes')
                self.assertEqual(len(before), size)
                self.assertEqual(len(after), size + 26)
                self.assertEqual(len(line('Yes')), 26)
                without = deepcopy(n)
                kev_members(without)[0].pop(FIELD)
                old_post = self.posted_ntfy(without)
                self.assertEqual(old_post, (capture['ntfy'].encode('utf-8'),
                                            capture['ntfy_headers']))
                self.assertEqual(old_post[0], before + old_footer)

                posted, headers = self.posted_ntfy(n)
                self.assertEqual(rendered(n), (title, after))
                self.assertIn(line('Yes'), posted)
                self.assertEqual((posted, headers), (after + new_footer, old_post[1]))

    def test_webhook_escaping_and_clipping(self):
        for adapter, field, encoding, escaped, delta in (
            ('slack', 'text', 'utf-8', 'Invented A&amp;B &lt;relay&gt;', 26),
            ('discord', 'content', 'utf-16-le', r'Invented A&B \<relay\>', 52),
        ):
            for crossing in ('unclipped', 'crossing'):
                with self.subTest(adapter=adapter, case=crossing):
                    n, capture = case(f'webhook/{adapter}/{crossing}')
                    title, before = base_render(capture)
                    after = insert_line(before, 'Yes')
                    without = deepcopy(n)
                    kev_members(without)[0].pop(FIELD)
                    baseline = posted_webhook(self, adapter, without)
                    self.assertEqual(baseline, capture[adapter].encode('utf-8'))

                    old_field = json.loads(baseline)[field]
                    new_field = escape_wire(adapter, (title + b'\n' + after).decode('utf-8'))
                    self.assertEqual(old_field, escape_wire(adapter, (title + b'\n' + before).decode()))
                    self.assertTrue(old_field.endswith('CNA CVSS score: unknown'))
                    self.assertEqual(len(new_field.encode(encoding)), len(old_field.encode(encoding)) + delta)
                    self.assertIn(escaped, new_field)
                    expected = new_field
                    if crossing == 'crossing':
                        self.assertEqual(len(old_field.encode(encoding)), 4000)
                        self.assertEqual(len(new_field.encode(encoding)), 4000 + delta)
                        marker = '\n[truncated]'
                        cut = 4000 - len(marker.encode(encoding))
                        expected = new_field.encode(encoding)[:cut].decode(encoding) + marker
                    else:
                        self.assertLess(len(new_field.encode(encoding)), 4000)

                    posted = posted_webhook(self, adapter, n)
                    delivered = json.loads(posted)[field]
                    self.assertEqual(posted, webhook_bytes(adapter, expected))
                    self.assertIn(line('Yes').decode(), delivered)
                    self.assertIn(escaped, delivered)
                    self.assertEqual(rendered(n), (title, after))
                    second = '🚨 Cornicen: CVE-2099-9002 —'.encode('utf-8')
                    actual = rendered(n)[1]
                    self.assertEqual(before[before.index(second):], actual[actual.index(second):])
                    if crossing == 'crossing':
                        self.assertEqual(delivered, expected)
                        self.assertEqual(len(delivered.encode(encoding)), 4000)
                        self.assertIn('CVE-2099-9002', delivered)
                        self.assertTrue(delivered.endswith('\n[truncated]'))
                        self.assertFalse(delivered.endswith('CNA CVSS score: unknown'))

    def test_file_notifier_raw(self):
        with TemporaryDirectory(dir='.') as directory:
            path = Path(directory) / 'alerts.jsonl'
            notifier = FileNotifier(path)
            for raw in ('Yes', ' Yes\n', ['Yes']):
                n = match()
                n.body['kev'][FIELD] = raw
                self.assertTrue(notifier.send(n))
            records = [json.loads(record) for record in path.read_bytes().splitlines()]
            self.assertEqual([record['body']['kev'][FIELD] for record in records],
                             ['Yes', ' Yes\n', ['Yes']])

    def test_vocabulary_exemption(self):
        additions = {LABEL.decode('ascii'), FIELD}
        self.assertEqual(generate(ROOT), VOCABULARY['generated'])
        self.assertEqual(FIXED_PROTOCOL_LITERALS['render.py'],
                         set(VOCABULARY['render_exemptions']) | additions)
        check = subprocess.run([sys.executable, 'tools/gen_vocabulary.py', '--check'], cwd=ROOT)
        self.assertEqual(check.returncode, 0)
        for text, expected in VOCABULARY['public_text'].items():
            self.assertEqual(public_text(text), expected)

        extra_source = '\n'.join(f'PROBE_{idx} = {value!r}'
                                 for idx, value in enumerate(sorted(additions)))
        for module in ('render.py', 'other.py'):
            with self.subTest(module=module), TemporaryDirectory(dir='.') as directory:
                path = Path(directory) / 'src' / 'cornicen' / module
                path.parent.mkdir(parents=True)
                path.write_text(extra_source + "\nUNRELATED = 'fableprobe'\n", encoding='utf-8')
                words = generate(Path(directory))
                self.assertIn("    'fableprobe',\n", words)
                for word in ('forensic', 'forensictriage', 'triage'):
                    self.assertEqual(f"    '{word}',\n" in words, module == 'other.py')


class KevTriageEngineTests(unittest.TestCase):
    def test_engine_urgent_match(self):
        for desired, kev_only in (('Yes', False), ('No', False), ('Yes', True)):
            with self.subTest(value=desired, kev_only=kev_only):
                self.check_urgent_match(desired, kev_only)

    def check_urgent_match(self, desired, kev_only):
        test_kev_action_line.KevActionEngineTests.setUp(self)
        catalog = json.loads((FIXTURES / 'raw' / 'kev_sample.json').read_bytes())
        rows = catalog['vulnerabilities']
        self.assertEqual(Counter(row[FIELD] for row in rows), {'Yes': 15, 'No': 10})
        for rank, row in enumerate(rows, 1):
            row['cveID'] = f'CVE-2099-{9200 + rank}'
        target = next(row for row in rows if row[FIELD] == desired)
        target.update(vendorProject=self.vendor, product=self.product)
        self.cve = target['cveID']
        payload = None

        class CatalogHttp:
            def get(self, *_args, **_kwargs):
                return SimpleNamespace(status=200, body=payload, headers={})

        source = KevSource(CatalogHttp())

        def ingest(entries, version):
            nonlocal payload
            payload = json.dumps({**catalog, 'catalogVersion': version, 'count': len(entries),
                                  'dateReleased': self.now.isoformat(), 'vulnerabilities': entries}).encode()
            result, = source.poll(self.now)
            self.assertIs(result.status, FetchStatus.COMPLETE)
            self.assertEqual(len(result.kev), len(entries))
            if len(entries) == 25:
                self.assertEqual(Counter(row[FIELD] for row in result.kev.values()),
                                 {'Yes': 15, 'No': 10})
            self.engine.run_cycle([result])

        initial = [row for row in rows if row is not target] if kev_only else rows
        ingest(initial, '2099.01.03')
        self.assertEqual(test_kev_action_line.KevActionEngineTests.alerts(self), [])
        if kev_only:
            self.now += timedelta(days=1)
            ingest(rows, '2099.01.04')
        else:
            test_kev_action_line.KevActionEngineTests.ingest_record(self)

        matches = test_kev_action_line.KevActionEngineTests.alerts(self)
        self.assertEqual(len(matches), 1)
        body, headers = matches[0]
        self.assertEqual(headers['Priority'], '5')
        self.assertTrue(headers['Title'].startswith(f'🚨 Cornicen: {self.cve} —'))
        reason = 'new match · KEV added' if kev_only else 'new match'
        self.assertIn(f'Why: {reason}\n'.encode(), body)
        if kev_only:
            self.assertIn(b'CNA version applicability unknown', body)
        else:
            self.assertIn(self.version.encode(), body)
            self.assertIn(b'\xe2\x80\x94 affected\n', body)
        kev = f'KEV: listed {target["dateAdded"]}, CISA due {target["dueDate"]}'
        if target['knownRansomwareCampaignUse'] == 'Known':
            kev += ' · known ransomware use'
        self.assertIn(kev.encode() + b'\n' + line(desired) + b'CISA required action: ', body)
