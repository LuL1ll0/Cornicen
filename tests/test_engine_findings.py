import json
import unittest

from cornicen.watchlist import load_document_text, WatchlistError
from tests.engine_findings_support import ACCEPT, CVE, EngineCase, record, WATCH


class AcceptSsvc(EngineCase):
    def test_ssvc_active_breaks_through_acceptance(self):
        engine = self.start(WATCH + ACCEPT)
        self.boot(engine)
        engine.run_cycle([self.cves(record(ssvc='poc'))])
        row = self.store.connection.execute(
            'SELECT body_json FROM outbox WHERE pair_key=? AND sent_at IS NULL', ('relay|' + CVE,)
        ).fetchone()
        self.assertTrue(json.loads(row['body_json'])['accepted']['held'])
        self.assertEqual(self.items(), [])

        engine.run_cycle([self.cves(record(ssvc='active'))])
        self.assertEqual(self.pair()['state'], 'affected')
        row = self.store.connection.execute(
            'SELECT body_json FROM outbox WHERE pair_key=?', ('relay|' + CVE,)
        ).fetchone()
        self.assertEqual(json.loads(row['body_json'])['ssvc']['Exploitation'], 'active')
        self.assertEqual([item['urgency'] for item in self.items()], ['urgent'])


class AcceptValidation(unittest.TestCase):
    def test_accept_rejects_non_ascii_cve_digits(self):
        _, accepts = load_document_text(WATCH + ACCEPT.replace(CVE, CVE.lower()))
        self.assertEqual(accepts[0].cve, CVE)
        with self.assertRaises(WatchlistError):
            load_document_text(WATCH + ACCEPT.replace(CVE, 'CVE-2026-９００１'))
