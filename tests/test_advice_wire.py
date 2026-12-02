"""Transport advice lines leave the legacy payload and its footer intact."""

from copy import deepcopy
from dataclasses import asdict, replace
import json
from unittest.mock import patch

from cornicen.config import SecretToken
from cornicen.model import Notification
from cornicen.notify.webhook import FORMATS, WebhookNotifier, payload
from cornicen.render import render, unknown_section_candidates
from tests.test_advice_body import (
    AdviceCase, CVE, FIXTURES, RESULT, URL, WATCH, ntfy_capture, prose, record, reference,
)

FIELDS = {'slack': 'text', 'discord': 'content', 'matrix': 'body',
          'gotify': 'message', 'json': 'body', 'homeassistant': 'body'}
BUDGETS = {'ntfy': 4096, 'slack': 4000, 'discord': 4000, 'matrix': 8000,
           'gotify': 8000, 'json': 8000, 'homeassistant': 8000}
FOOTER = {'total': 1, 'watches': 1, 'why': [['invented reason', 1]],
          'list': [{'name': 'Fictional media', 'product': 'fictional-media',
                    'version': '4.0.0-example', 'count': 1, 'why': [['invented reason', 1]],
                    'ids': ['CVE-2099-9391'], 'more': 0}]}


def match(cve=CVE, url=URL, *, source='CNA', tag='vendor-advisory', **fields):
    body = dict(record_id=cve, name=WATCH.name, product='fictional-media', version=WATCH.version,
                state='affected', **fields)
    if url is not None:
        body['advice'] = {'source': source, 'link': {'url': url, 'tag': tag}}
    return Notification(cve + (url or ''), WATCH.id, cve, ('new match',), 'normal', body)


def digest(*items, footer=None):
    content = {'items': [asdict(n) for n in items]}
    if footer is not None:
        content['applicability'] = footer
    cve = items[0].record_id if len(items) == 1 else 'digest'
    return Notification('digest', WATCH.id if len(items) == 1 else '', cve,
                        ('new match',) if len(items) == 1 else ('digest',), 'normal', content)


def linear(cve=CVE, url=URL, *, provider='CNA', kind='Advisory'):
    return f'{kind} ({provider}) for {cve}: {url}'


def escape_line(shape, line):
    if shape == 'discord':
        return line.replace('(', r'\(').replace(')', r'\)')
    if shape == 'slack':
        return line.replace('&', '&amp;')
    return line


def stripped(n):
    n = deepcopy(n)
    for item in n.body.get('items', [{'body': n.body}]):
        item['body'].pop('advice', None)
    return n


class AdviceWireTests(AdviceCase):
    def posted(self, n):
        notifier, posts = ntfy_capture()
        self.assertTrue(notifier.send(n))
        return posts[0]

    def field(self, shape, n):
        return self.posted(n)[0] if shape == 'ntfy' else payload(n, shape)[FIELDS[shape]]

    def assert_suffix(self, shape, n, suffix):
        legacy = self.field(shape, stripped(n))
        self.assertEqual(self.field(shape, n), legacy + suffix)

    def test_b2_exact_lines_id_validation_render_order_and_dedup(self):
        last = match('CVE-2099-9303', source='fictional-cna', severity=9)
        last = replace(last, watch_id='upper')
        first = match(CVE, tag='patch', epss={'score': .11, 'pct': .9})
        higher_epss = replace(match('CVE-2099-9302', epss={'score': .90, 'pct': .9}), watch_id='z-media')
        second = match(CVE, URL + 'b')
        duplicate = replace(second, key='invented-repeat')
        not_cve = match('advisory:invented')
        n = digest(second, duplicate, first, last, not_cve, higher_epss)
        lines = [linear(last.record_id, provider='fictional-cna'), linear(higher_epss.record_id),
                 linear(kind='Patch'), linear(url=URL + 'b')]
        for shape in ('ntfy', *sorted(FORMATS)):
            with self.subTest(shape=shape):
                self.assert_suffix(shape, n, '\n\n' + '\n'.join(escape_line(shape, line) for line in lines))
                self.assert_suffix(shape, not_cve, '')
                self.assert_suffix(shape, replace(first, body=dict(first.body, record_id='invalid')), '')

    def test_wire_revalidates_url_in_directly_seeded_body(self):
        n = match(url='https://vendor.example/a#b#c')
        for shape in ('ntfy', *sorted(FORMATS)):
            with self.subTest(shape=shape):
                self.assert_suffix(shape, n, '')

    def test_b3_no_usable_advice_matches_base_capture(self):
        members = []
        for pos, cve in enumerate((CVE, 'CVE-2099-9302'), 1):
            self.seed(record(cve=cve, solutions=[prose('\u202e')],
                             references=[reference('http://vendor.example', ['patch'])]))
            body = self.engine._body(WATCH, cve, RESULT)
            members.append(Notification(str(pos), WATCH.id, cve, ('new match',), 'normal', body))
        cases = {'standalone': members[0], 'digest-1': digest(members[0]), 'digest-2': digest(*members)}
        for name, n in tuple(cases.items()):
            cases[name + '-footer'] = replace(n, body=dict(n.body, applicability={'unavailable': True}))
        captured = json.loads((FIXTURES / 'no-advice.json').read_bytes())
        for name, n in cases.items():
            with self.subTest(name=name):
                actual = {'body': json.dumps(n.body), 'render': render(n), 'ntfy': self.posted(n),
                          'webhook': {shape: payload(n, shape) for shape in sorted(FORMATS)}}
                self.assertEqual(json.loads(json.dumps(actual)), captured[name])

    def test_b5_exact_budget_and_one_over_after_escaping(self):
        n = match(url=URL + '&x=y')
        for shape, budget in BUDGETS.items():
            with self.subTest(shape=shape):
                module = 'ntfy' if shape == 'ntfy' else 'webhook'
                encoding = 'utf-16-le' if shape == 'discord' else 'utf-8'
                unit = len('a'.encode(encoding))
                suffix = '\n\n' + escape_line(shape, linear(url=URL + '&x=y'))
                title = 'Fictional 📻'
                prefix = 'é 📻 & <example>'
                with patch(f'cornicen.notify.{module}.render') as renderer:
                    renderer.return_value = (title, prefix, 3, [])
                    legacy = self.field(shape, stripped(n))
                    count, rem = divmod(budget - len((legacy + suffix).encode(encoding)), unit)
                    self.assertEqual(rem, 0)
                    renderer.return_value = (title, prefix + 'a' * count, 3, [])
                    self.assert_suffix(shape, n, suffix)
                    self.assertEqual(len(self.field(shape, n).encode(encoding)), budget)
                    renderer.return_value = (title, prefix + 'a' * (count + 1), 3, [])
                    self.assert_suffix(shape, n, '')

    def test_b5_ntfy_footer_never_sacrificed_and_over_budget(self):
        n = replace(match(), body=dict(match().body, applicability=FOOTER))
        long, short = list(unknown_section_candidates(FOOTER))
        extra = '\n\n' + linear()
        footer = '\n\n' + long
        target = BUDGETS['ntfy']
        with patch('cornicen.notify.ntfy.render') as renderer:
            for size, suffix, has_footer in (
                (target - len((footer + extra).encode()), extra, True),
                (target - len((footer + extra).encode()) + 1, '', True),
                (target - len(footer.encode()), '', True),
                (target + 1, '', True),
            ):
                with self.subTest(size=size):
                    renderer.return_value = ('Invented', 'a' * size, 3, [])
                    self.assert_suffix('ntfy', n, suffix)
                    self.assertEqual(self.field('ntfy', stripped(n)).endswith(footer), has_footer)
            # The chosen long footer and the advice exceed the limit, but
            # replacing it with the short footer would make the advice fit.
            size = target - len(('\n\n' + short + extra).encode())
            renderer.return_value = ('Invented', 'a' * size, 3, [])
            self.assertTrue(self.field('ntfy', stripped(n)).endswith(footer))
            self.assert_suffix('ntfy', n, '')
            # Here even the short replacement would not make the line fit,
            # but dropping the selected footer altogether would do so.
            size = target - max(len(footer.encode()), len(extra.encode()))
            renderer.return_value = ('Invented', 'a' * size, 3, [])
            self.assertTrue(self.field('ntfy', stripped(n)).endswith(footer))
            self.assertLessEqual(size + len(extra.encode()), target)
            self.assert_suffix('ntfy', n, '')

    def test_b5_clipped_legacy_title_or_body_blocks_webhooks(self):
        n = match()
        with patch('cornicen.notify.webhook.render') as renderer:
            renderer.return_value = ('Invented', 'Invented short message', 3, [])
            for shape in sorted(FORMATS):
                with self.subTest(shape=shape, clipped=False):
                    self.assert_suffix(shape, n, '\n\n' + escape_line(shape, linear()))
            for title, text in [('é' * 129, 'Invented short message'), ('Invented', 'x' * 8001)]:
                renderer.return_value = (title, text, 3, [])
                for shape in sorted(FORMATS):
                    with self.subTest(shape=shape, title_length=len(title)):
                        self.assert_suffix(shape, n, '')
                        self.assertEqual(payload(n, shape), payload(stripped(n), shape))

    def test_b5_webhook_footer_never_sacrificed(self):
        no_footer = match()
        n = replace(no_footer, body=dict(no_footer.body, applicability=FOOTER))
        full_footer = next(unknown_section_candidates(FOOTER))
        with patch('cornicen.notify.webhook.render') as renderer:
            for shape in sorted(FORMATS):
                with self.subTest(shape=shape):
                    encoding = 'utf-16-le' if shape == 'discord' else 'utf-8'
                    budget = BUDGETS[shape]
                    renderer.return_value = ('Invented', '', 3, [])
                    legacy_size = len(self.field(shape, stripped(n)).encode(encoding))
                    count, remainder = divmod(budget - legacy_size, len('a'.encode(encoding)))
                    self.assertEqual(remainder, 0)
                    renderer.return_value = ('Invented', 'a' * count, 3, [])
                    legacy = payload(stripped(n), shape)
                    body = legacy[FIELDS[shape]]
                    self.assertTrue(body.endswith('\n\n' + escape_line(shape, full_footer)))
                    self.assertEqual(len(body.encode(encoding)), budget)
                    self.assert_suffix(shape, no_footer, '\n\n' + escape_line(shape, linear()))
                    self.assertEqual(payload(n, shape), legacy)

    def test_b5_webhook_footer_never_shortened_for_advice(self):
        no_footer = match()
        n = replace(no_footer, body=dict(no_footer.body, applicability=FOOTER))
        no_footer = stripped(no_footer)
        without_advice = stripped(n)
        full, short = unknown_section_candidates(FOOTER)
        with patch('cornicen.notify.webhook.render') as renderer:
            for shape in sorted(FORMATS):
                with self.subTest(shape=shape):
                    encoding = 'utf-16-le' if shape == 'discord' else 'utf-8'
                    budget = BUDGETS[shape]
                    full_footer = '\n\n' + escape_line(shape, full)
                    short_footer = '\n\n' + escape_line(shape, short)
                    extra = '\n\n' + escape_line(shape, linear())
                    renderer.return_value = ('Invented', '', 3, [])
                    base = self.field(shape, no_footer)
                    size = len((base + short_footer + extra).encode(encoding))
                    count, remainder = divmod(budget - size, len('a'.encode(encoding)))
                    self.assertEqual(remainder, 0)
                    renderer.return_value = ('Invented', 'a' * count, 3, [])
                    base = self.field(shape, no_footer)
                    self.assertEqual(len((base + short_footer + extra).encode(encoding)), budget)
                    self.assertGreater(len((base + full_footer + extra).encode(encoding)), budget)

                    posts = []
                    notifier = WebhookNotifier(
                        lambda url, data, headers: posts.append(data) or 200,
                        SecretToken('https://vendor.example/hook'), SecretToken('invented-secret'),
                        shape, clock=lambda: 4102444800,
                    )
                    self.assertTrue(notifier.send(without_advice))
                    legacy = json.loads(posts[0])[FIELDS[shape]]
                    self.assertEqual(legacy, base + full_footer)
                    self.assertTrue(notifier.send(n))
                    self.assertNotIn(extra, json.loads(posts[1])[FIELDS[shape]])
                    self.assertTrue(posts[1] == posts[0], 'Webhook payload bytes changed')

    def test_b5_two_links_are_atomic_and_six_full_items_stay_visible(self):
        first = match()
        second = match('CVE-2099-9302')
        both = digest(first, second)
        for shape, budget in BUDGETS.items():
            with self.subTest(shape=shape):
                module = 'ntfy' if shape == 'ntfy' else 'webhook'
                unit = 2 if shape == 'discord' else 1
                extra = '\n\n' + escape_line(shape, linear())
                with patch(f'cornicen.notify.{module}.render') as renderer:
                    renderer.return_value = ('Invented', '', 3, [])
                    measured = len(self.field(shape, stripped(both)))
                    size = budget // unit - measured - len(extra)
                    renderer.return_value = ('Invented', 'a' * size, 3, [])
                    self.assert_suffix(shape, digest(first, stripped(second)), extra)
                    self.assert_suffix(shape, both, '')
        items = [match(f'CVE-2099-{9340 + i}', evidence='Invented evidence ' + 'é' * 140, eol=True)
                 for i in range(6)]
        n = digest(*items)
        for shape in ('ntfy', 'matrix', 'json'):
            with self.subTest(shape=shape):
                old = self.field(shape, stripped(n))
                self.assertEqual(old.count('CVE title:'), 6)
                self.assertIn(items[-1].record_id, old)
                self.assertTrue(self.field(shape, n).startswith(old))

    def test_b6_markup_escaping_and_provider_fallback(self):
        for url, suppressed in [(URL + '&x=y', ()), *[
            ('https://vendor.example/a' + c + 'b', ('slack', 'discord'))
            for c in '_*~'], ('https://vendor.example/a(b', ('discord',)),
            ('https://vendor.example/a)b', ('discord',))]:
            n = match(url=url, source='fictional_cna-1')
            for shape in ('ntfy', *sorted(FORMATS)):
                with self.subTest(shape=shape, url=url):
                    provider = 'CNA' if shape in ('slack', 'discord') else 'fictional_cna-1'
                    self.assert_suffix(shape, n, '' if shape in suppressed else
                                       '\n\n' + escape_line(shape, linear(url=url, provider=provider)))
