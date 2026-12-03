from dataclasses import replace
import json
import unittest

from cornicen.model import Notification
from cornicen.public_text import public_text, public_token
from cornicen.render import render
from cornicen.store import Store
from cornicen.versions import Scheme
from cornicen.watchlist import load_document_text
from tests.test_t3a_reload import CVE, WATCH, WATCH_TEXT


class PublicTextTests(unittest.TestCase):
    def inventory(self):
        watches, _ = load_document_text(WATCH_TEXT)
        return tuple(replace(watches[0], version=value, scheme=Scheme.OPAQUE) for value in
                     ('81990', '2099-11-22T03:04:05Z', 'fictional-81992build'))

    def test_T_A4a(self):
        for value in ('81990', '2099-11-22T03:04:05Z', '81992'):
            with self.subTest(value=value):
                self.assertEqual((public_text(value, self.inventory()), public_token(value, self.inventory())),
                                 ('[redacted]', None))

    def test_T_A4a_control(self):
        text = '81993 2099-11-23T03:04:05Z'
        self.assertEqual(public_text(text, self.inventory()), text)

    def test_R1_short_catalog_ages(self):
        watches, _ = load_document_text(WATCH_TEXT)
        inventory = tuple(replace(watches[0], version=value, scheme=Scheme.OPAQUE)
                          for value in ('1.0', '8.12.819', 'invented-820build'))
        for text in ('catalog 0 days old', 'catalog 12 days old'):
            with self.subTest(text=text):
                self.assertEqual(public_text(text, inventory), text)
        for value in ('819', '820'):
            with self.subTest(value=value):
                self.assertEqual(public_text(value, inventory), '[redacted]')


class KevDateTests(unittest.TestCase):
    def setUp(self):
        self.store = Store(':memory:')
        self.addCleanup(self.store.connection.close)
        self.store.migrate()

    def queued(self, reason, kev):
        body = dict(watch_id=WATCH, record_id=CVE, name='Fictional Media', version='8.2.90',
                    state='affected', kev=dict(forensicTriage='Yes', requiredAction='Invented action', **kev))
        key = f'{WATCH}|{CVE}|{reason}'
        self.store.queue(key, 'normal', [reason], body, '2099-01-06')
        row = self.store.connection.execute('SELECT * FROM outbox WHERE pair_key=?', (key,)).fetchone()
        return Notification(key, WATCH, CVE, tuple(json.loads(row['reasons_json'])), row['urgency'],
                            json.loads(row['body_json']))

    def test_T_A6(self):
        good = {'dateAdded': '2099-01-03', 'dueDate': '2099-01-23'}
        for reason in ('new match', 'correction', 'acceptance lapsed'):
            for field in good:
                for suffix in ('\n', '\nInvented extra line', ' example', 81990, None):
                    with self.subTest(reason=reason, field=field, malformed=suffix):
                        kev = dict(good)
                        if suffix is None:
                            del kev[field]
                        else:
                            kev[field] = good[field] + suffix if isinstance(suffix, str) else suffix
                        text = render(self.queued(reason, kev))[1]
                        added = 'date unknown' if field == 'dateAdded' else good['dateAdded']
                        due = 'not stated' if field == 'dueDate' else good['dueDate']
                        self.assertIn(f'KEV: listed {added}, CISA due {due}', text.splitlines())
                        self.assertNotIn('Invented extra line', text)

    def test_T_A6_control(self):
        for reason in ('new match', 'correction', 'acceptance lapsed'):
            with self.subTest(reason=reason):
                text = render(self.queued(reason, {'dateAdded': '2099-99-99', 'dueDate': '2099-01-23'}))[1]
                lines = text.splitlines()
                index = lines.index('KEV: listed 2099-99-99, CISA due 2099-01-23')
                if reason == 'new match':
                    self.assertEqual(lines[index + 1:index + 3],
                                     ['CISA forensic triage: Yes', 'CISA required action: Invented action'])
                else:
                    self.assertNotIn('CISA forensic triage: Yes', lines)
