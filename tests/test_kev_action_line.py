"""Pin KEV action rendering against the unchanged v0.11.0 output."""

from dataclasses import asdict
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from cornicen.config import Config, SecretToken
from cornicen.engine import Engine
from cornicen.identity import AliasMap
from cornicen.model import FetchStatus, IngestResult, Notification, Origin
from cornicen.notify.file import FileNotifier
from cornicen.notify.ntfy import NtfyNotifier
from cornicen.notify.webhook import WebhookNotifier
from cornicen.public_text import public_text
from cornicen.render import render
from cornicen.store import Store
from cornicen.versions import Scheme
from cornicen.watchlist import Watch
from tools.gen_vocabulary import generate

ACTION = 'Apply mitigations per vendor instructions.'
LABEL = 'CISA required action: '
FOOTER = {'total': 1, 'watches': 1, 'why': ((1, 'no version data'),), 'list': [{
    'name': 'Fable sensor', 'product': 'Fiction:Sensor', 'version': '8.2.1', 'count': 1,
    'why': ((1, 'no version data'),), 'ids': ('CVE-2099-9040',), 'more': 0,
}]}


def match(rank=1, *, case='action', reasons=('new match',), changes=None):
    record = f'CVE-2099-{9000 + rank}'
    body = {'name': 'Fable relay', 'product': 'Fiction:Relay', 'version': '9.8.7',
            'state': 'affected', 'evidence': 'invented affected range',
            'cve_title': 'Invented relay issue', 'epss': {'score': .5 - rank / 10,
                                                           'pct': .8, 'date': '2099-01-02'}}
    if case != 'no-kev':
        body['kev'] = {'dateAdded': '2099-01-02', 'dueDate': '2099-01-23'}
        if case != 'no-key':
            body['kev']['requiredAction'] = ACTION
    if case == 'no-reason':
        reasons = ('epss_crossed',)
    if 'acceptance lapsed' in reasons or rank == 4:
        body['acceptance_lapsed'] = {'why': 'expired', 'reason': 'invented exception'}
    body.update(changes or {})
    return Notification(f'fixture-{rank}', 'relay', record, reasons, 'urgent', body)


def digest(items, footer=None):
    body = {'items': [asdict(item) for item in items]}
    if footer is not None:
        body['applicability'] = footer
    return Notification('fixture-digest', '', 'digest', (), 'normal', body)


def notification(shape, case, footer=None):
    if shape == 'alert':
        reasons = {'correction': ('correction',), 'lapse': ('acceptance lapsed',),
                   'mixed-correction': ('new match', 'correction')}
        return match(case=case, reasons=reasons.get(case, ('new match',)))
    if shape == 'single':
        return digest([match(case=case)], footer)
    if shape == 'two':
        return digest([match(), match(2, case='no-kev')], footer)
    return digest([match(rank, case=case if rank in (1, 4, 5) else 'no-kev',
                         reasons=('new match', 'acceptance lapsed') if rank == 4 else ('new match',))
                   for rank in range(1, 6)], footer)


CASES = {
    'alert': ('action', 'no-kev', 'no-key', 'no-reason', 'correction', 'lapse', 'mixed-correction'),
    'single': ('action', 'no-kev', 'no-key', 'no-reason'),
    'grouped': ('action', 'no-kev', 'no-key', 'no-reason'),
    'two': ('action',),
}

FIXTURES = Path(__file__).parent / 'fixtures' / 'kev_action'
GOLDEN = json.loads((FIXTURES / 'render.json').read_bytes())
NTFY_FOOTERS = json.loads((FIXTURES / 'ntfy_footers.json').read_bytes())
KEV_LINE = b'KEV: listed 2099-01-02, CISA due 2099-01-23\n'


def golden(shape, case):
    return tuple(part.encode('utf-8') for part in GOLDEN[f'{shape}/{case}'])


def rendered(n):
    title, body, _, _ = render(n)
    return title.encode('utf-8'), body.encode('utf-8')


def action_line(text):
    return (LABEL + text + '\n').encode('utf-8')


def expected_action(body, action, *, count=1):
    assert body.count(KEV_LINE) == count
    return body.replace(KEV_LINE, KEV_LINE + action_line(action))


def ntfy_capture():
    posts = []
    notifier = NtfyNotifier(lambda url, body, headers: posts.append((body, headers)) or 204,
                           'https://notify.invalid', 'relay', None)
    return notifier, posts


def posted_webhook(test, shape, n):
    posts = []
    notifier = WebhookNotifier(lambda url, body, headers: posts.append(body) or 204,
                               SecretToken('https://hook.invalid/relay'), SecretToken('invented-secret'),
                               shape, clock=lambda: 42)
    test.assertTrue(notifier.send(n))
    posted, = posts
    return posted


def escape_wire(shape, text):
    if shape == 'slack':
        return text.translate(str.maketrans({'&': '&amp;', '<': '&lt;', '>': '&gt;'}))
    return text.translate(str.maketrans({char: '\\' + char for char in '\\`*_{}[]()<>~|'}))


def webhook_bytes(shape, text):
    fields = ({'text': text} if shape == 'slack'
              else {'content': text, 'allowed_mentions': {'parse': []}})
    return json.dumps(fields, ensure_ascii=False, separators=(',', ':')).encode('utf-8')


def padded(body, rank, size):
    record = f'CVE-2099-{9000 + rank}'.encode()
    anchor = b'https://www.cve.org/CVERecord?id=' + record
    assert body.count(anchor) == 1
    return body.replace(anchor, b'Fix: ' + b'x' * size + b'\n' + anchor)


class KevActionLineTests(unittest.TestCase):
    def assertGolden(self, shape, case, n, *, actions=0):
        title, body = golden(shape, case)
        if actions:
            body = expected_action(body, ACTION, count=actions)
        self.assertEqual(rendered(n), (title, body))

    def test_line_on_match(self):
        for reason in ('new match', 'KEV added'):
            with self.subTest(reason=reason):
                title, body = golden('alert', 'action')
                body = body.replace(b'Why: new match\n', f'Why: {reason}\n'.encode())
                self.assertEqual(rendered(match(reasons=(reason,))),
                                 (title, expected_action(body, ACTION)))

    def test_coalesced_match_and_lapse(self):
        reasons = ('new match', 'acceptance lapsed')
        title, body = golden('alert', 'lapse')
        body = body.replace(b'Why: acceptance lapsed\n',
                            'Why: new match · acceptance lapsed\n'.encode())
        self.assertEqual(rendered(match(reasons=reasons)), (title, expected_action(body, ACTION)))

    def test_no_line_on_correction_or_lapse(self):
        for case in ('correction', 'lapse', 'mixed-correction'):
            with self.subTest(case=case):
                n = notification('alert', case)
                self.assertEqual(n.body['kev']['requiredAction'], ACTION)
                self.assertGolden('alert', case, n)

    def test_no_line_on_epss_even_with_kev(self):
        n = notification('alert', 'no-reason')
        self.assertEqual(n.reasons, ('epss_crossed',))
        self.assertEqual(n.body['kev']['requiredAction'], ACTION)
        self.assertGolden('alert', 'no-reason', n)

    def test_hostile_text(self):
        for raw, cleaned in [('a\nb', 'a b'), ('a\u2028b', 'a b'), ('a\u202eb', 'a b'),
                             ('a\x07b', 'a b'), ('x' * 10000, 'x' * 160), ('🦊' * 160, '🦊' * 160)]:
            with self.subTest(length=len(raw), prefix=repr(raw[:4])):
                n = match()
                n.body['kev']['requiredAction'] = raw
                title, body = golden('alert', 'action')
                self.assertEqual(rendered(n), (title, expected_action(body, cleaned)))

    def test_bad_values(self):
        self.assertGolden('alert', 'no-key', match(case='no-key'))
        for bad in (None, 5, ['x'], '   ', '\u202e\x07\x00'):
            with self.subTest(bad=bad):
                n = match()
                n.body['kev']['requiredAction'] = bad
                self.assertGolden('alert', 'no-key', n)

    def test_unchanged_bytes(self):
        for shape in ('alert', 'single', 'grouped'):
            for case in ('no-kev', 'no-key', 'no-reason'):
                with self.subTest(shape=shape, case=case):
                    self.assertGolden(shape, case, notification(shape, case))

    def test_digest_renderer_action_at_full_member_ranks(self):
        self.assertGolden('single', 'action', notification('single', 'action'), actions=1)
        n = notification('grouped', 'action')
        title, baseline = golden('grouped', 'action')
        actual_title, actual = rendered(n)
        self.assertEqual(actual_title, title)
        self.assertEqual(actual, expected_action(baseline, ACTION, count=2))
        # Verify unchanged members without depending on the digest envelope or its footer.
        member_starts = [f'🚨 Cornicen: CVE-2099-{9000 + rank} —'.encode()
                         for rank in (1, 2, 3, 4)]
        member_starts.append('CVE-2099-9005 —'.encode())
        for rank, start in enumerate(member_starts, 1):
            with self.subTest(rank=rank):
                end = member_starts[rank] if rank < len(member_starts) else None
                before = baseline[baseline.index(start):baseline.index(end) if end else None]
                after = actual[actual.index(start):actual.index(end) if end else None]
                if rank in (1, 4, 5):
                    self.assertEqual(n.body['items'][rank - 1]['body']['kev']['requiredAction'], ACTION)
                self.assertEqual(after, expected_action(before, ACTION) if rank in (1, 4) else before)

    def test_exact_golden_comparison_rejects_other_deltas(self):
        title, base = golden('alert', 'action')
        _, actual = rendered(match())
        good = expected_action(base, ACTION)
        self.assertEqual(actual, good)
        line = action_line(ACTION)
        for name, bad in {
            'missing': base,
            'wrong': good.replace(line, action_line('Invented replacement.')),
            'duplicate': good.replace(line, line + line),
            'misplaced': good.replace(line, b'') + b'\n' + line.rstrip(b'\n'),
            'unrelated-byte': good.replace(b'Why: ', b'why: '),
        }.items():
            with self.subTest(name=name), self.assertRaises(AssertionError):
                self.assertEqual((title, bad), (title, actual))

    def test_digest_wire_bytes_with_and_without_footer(self):
        for shape in ('single', 'grouped'):
            for case in CASES[shape]:
                for has_footer in (False, True):
                    with self.subTest(shape=shape, case=case, footer=has_footer):
                        n = notification(shape, case, FOOTER if has_footer else None)
                        title, body = golden(shape, case)
                        if case == 'action':
                            body = expected_action(body, ACTION, count=1 if shape == 'single' else 2)
                        if has_footer:
                            body += NTFY_FOOTERS[f'{shape}/{case}'].encode()
                        notifier, posts = ntfy_capture()
                        self.assertTrue(notifier.send(n))
                        (posted, headers), = posts
                        self.assertEqual(posted, body)
                        self.assertEqual(headers['Title'].encode(), title)
                        for adapter in ('slack', 'discord'):
                            text = escape_wire(adapter, (title + b'\n' + body).decode())
                            self.assertEqual(posted_webhook(self, adapter, n), webhook_bytes(adapter, text))

    def test_footer_behaviour(self):
        action = 'a' * 160
        _, base = golden('grouped', 'no-key')
        footer = NTFY_FOOTERS['grouped/no-key'].encode()
        delta = len(action_line(action)) * 2
        for size, keep_footer in ((4096, False), (4097, True)):
            with self.subTest(body_size=size):
                padding = size - len(base) - delta - len(b'Fix: \n')
                before = padded(base, 1, padding)
                after = expected_action(before, action, count=2)
                self.assertLessEqual(len(before + footer), 4096)
                self.assertEqual(len(after), size)
                self.assertGreater(len(after + footer), 4096)
                notifier, posts = ntfy_capture()
                for case, count, expected in (
                    ('no-key', padding, before + footer),
                    ('action', padding, after + (footer if keep_footer else b'')),
                    # Same-sized body from an existing field exercises the old long-body path.
                    ('no-key', padding + delta, padded(base, 1, padding + delta)
                     + (footer if keep_footer else b'')),
                ):
                    n = notification('grouped', case, FOOTER)
                    n.body['items'][0]['body']['fix'] = 'x' * count
                    if case == 'action':
                        for index in (0, 3, 4):
                            n.body['items'][index]['body']['kev']['requiredAction'] = action
                    self.assertTrue(notifier.send(n))
                    posted, _ = posts[-1]
                    self.assertEqual(posted, expected)
                    self.assertEqual(posted.count(action_line(action)), 2 if case == 'action' else 0)

    def test_webhook_escaping(self):
        action = 'Use A&B <relay>'
        n = match(changes={'cve_title': action})
        n.body['kev']['requiredAction'] = action
        title, base = golden('alert', 'action')
        body = expected_action(base.replace(b'Invented relay issue', action.encode()), action)
        for adapter, escaped in (('slack', 'Use A&amp;B &lt;relay&gt;'),
                                 ('discord', r'Use A&B \<relay\>')):
            with self.subTest(adapter=adapter):
                expected = escape_wire(adapter, (title + b'\n' + body).decode())
                self.assertIn(LABEL + escaped + '\n', expected)
                self.assertIn('CVE title: ' + escaped + '\n', expected)
                self.assertEqual(posted_webhook(self, adapter, n), webhook_bytes(adapter, expected))

    def test_webhook_clipping_displaces_later_member_text(self):
        title, base = golden('two', 'action')
        action = '🦊' * 160
        for adapter, field, encoding in (('slack', 'text', 'utf-8'),
                                         ('discord', 'content', 'utf-16-le')):
            with self.subTest(adapter=adapter):
                def formatted(body):
                    return escape_wire(adapter, (title + b'\n' + body).decode())

                marker = '\n[truncated]'
                padding = (3900 - len(formatted(padded(base, 2, 0)).encode(encoding))) // len('x'.encode(encoding))
                # Align the cut to ASCII while leaving enough room for a visible second member.
                before = padded(base, 2, padding)
                after = expected_action(before, action)
                no_action = notification('two', 'action')
                first, second = no_action.body['items']
                first['body']['kev'].pop('requiredAction')
                second['body']['fix'] = 'x' * padding
                before_wire = formatted(before)
                self.assertLess(len(before_wire.encode(encoding)), 4000)
                self.assertTrue(before_wire.endswith('CNA CVSS score: unknown'))
                self.assertEqual(posted_webhook(self, adapter, no_action), webhook_bytes(adapter, before_wire))

                first['body']['kev']['requiredAction'] = action
                self.assertEqual(rendered(no_action), (title, after))
                after_wire = formatted(after).encode(encoding)
                prefix = after_wire[:4000 - len(marker.encode(encoding))]
                expected = prefix.decode(encoding) + marker
                self.assertIn(LABEL + action + '\n', expected)
                self.assertIn('CVE-2099-9002', expected)
                self.assertNotIn('id=CVE-2099-9002', expected)
                posted = posted_webhook(self, adapter, no_action)
                self.assertEqual(posted, webhook_bytes(adapter, expected))
                self.assertEqual(len(json.loads(posted)[field].encode(encoding)), 4000)

    def test_file_notifier_preserves_raw_action(self):
        n = match()
        raw = 'Invented instruction\n' + '🦊' * 161
        n.body['kev']['requiredAction'] = raw
        with TemporaryDirectory(dir='.') as directory:
            path = Path(directory) / 'alerts.jsonl'
            self.assertTrue(FileNotifier(path).send(n))
            line, = path.read_bytes().split(b'\n')[:-1]
            payload = json.loads(line)
            self.assertEqual(payload['body']['kev']['requiredAction'], raw)
            self.assertEqual(payload, {**asdict(n), 'reasons': list(n.reasons)})

    def test_vocabulary_exempts_only_the_render_protocol(self):
        render_source = Path(__file__).resolve().parents[1] / 'src' / 'cornicen' / 'render.py'
        with TemporaryDirectory(dir='.') as directory:
            probe = Path(directory) / 'src' / 'cornicen' / 'render.py'
            probe.parent.mkdir(parents=True)
            probe.write_text(render_source.read_text(encoding='utf-8')
                             + "\nPROBE = 'fableprobe'\n", encoding='utf-8')
            words = generate(Path(directory))
            self.assertIn("    'fableprobe',\n", words)
            self.assertNotIn("    'requiredaction',\n", words)
            self.assertNotIn("    'action',\n", words)
            probe.with_name('other.py').write_text("PROBE = 'requiredAction'\n", encoding='utf-8')
            self.assertIn("    'requiredaction',\n", generate(Path(directory)))
        self.assertEqual(public_text('requiredAction'), '[redacted]')
        self.assertEqual(public_text('CISA required action'), 'CISA required [redacted]')


class KevActionEngineTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2099, 1, 3, 7, tzinfo=timezone.utc)
        self.notifier, self.posts = ntfy_capture()
        self.store = Store(':memory:')
        self.addCleanup(self.store.connection.close)
        self.store.migrate()
        self.store.set_meta('baseline_complete', '1')
        item = match()
        self.cve = item.record_id
        self.kev = item.body['kev']
        self.vendor, self.product = item.body['product'].casefold().split(':')
        self.version = item.body['version']
        watch = Watch(item.watch_id, item.body['name'], ((self.vendor, self.product),),
                      (), self.version, Scheme.SEMVER, False)
        config = Config(':memory:', Path('unused'), None, 'https://notify.invalid', 'relay', None)
        self.engine = Engine(self.store, (watch,), AliasMap.load(False), config,
                             lambda: self.now, self.notifier)

    def ingest_record(self):
        record = {'cveMetadata': {'cveId': self.cve, 'state': 'PUBLISHED'},
                  'containers': {'cna': {'affected': [{'vendor': self.vendor, 'product': self.product,
                      'versions': [{'version': self.version, 'status': 'affected'}]}]}}}
        self.engine.run_cycle([IngestResult('cvelist', FetchStatus.COMPLETE, Origin.DELTA,
                                           None, self.now, (record,))])

    def scores(self, score):
        self.engine.run_cycle([IngestResult('epss', FetchStatus.COMPLETE, Origin.SCORES,
            self.now.date().isoformat(), self.now, epss={self.cve: (score, .9)},
            epss_date=self.now.date())])

    def alerts(self):
        return [(body, headers) for body, headers in self.posts
                if headers['Title'].startswith(('🚨 Cornicen: CVE-', 'Cornicen digest:'))]

    def test_engine_urgent_match_to_ntfy(self):
        row = {**self.kev, 'cveID': self.cve, 'vendorProject': self.vendor, 'product': self.product}
        self.engine.run_cycle([IngestResult('kev', FetchStatus.COMPLETE, Origin.CATALOG,
                                           'invented-catalog', self.now, kev={self.cve: row})])
        self.assertEqual(self.alerts(), [])
        self.ingest_record()
        (body, headers), = self.alerts()
        self.assertEqual(headers['Priority'], '5')
        self.assertIn(b'Why: new match\n' + KEV_LINE + action_line(ACTION) + b'SSVC:', body)

    def test_engine_epss_crossing_has_no_action(self):
        self.scores(.02)
        self.ingest_record()
        self.now += timedelta(hours=2)
        self.engine.run_cycle([])
        self.assertEqual(len(self.alerts()), 1)
        self.posts.clear()
        self.scores(.2)
        (body, headers), = self.alerts()
        self.assertEqual(headers['Priority'], '5')
        self.assertIn(b'EPSS threshold crossed: ' + self.cve.encode(), body)
        self.assertIn(b'Why: epss_crossed\nKEV: not listed\n', body)
        self.assertNotIn(LABEL.encode(), body)
