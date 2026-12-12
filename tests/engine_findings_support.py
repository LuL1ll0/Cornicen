from datetime import datetime, timezone
from pathlib import Path
import unittest

from cornicen.config import Config
from cornicen.engine import Engine
from cornicen.identity import AliasMap
from cornicen.model import FetchStatus, IngestResult, Origin
from cornicen.store import Store
from cornicen.watchlist import load_document_text


CVE = 'CVE-2026-9001'
OTHER = 'CVE-2026-9002'
WATCH = '\n'.join((
    '[[watch]]',
    'id = "relay"',
    'name = "Example relay"',
    'match = ["example:relay"]',
    'version = "1.2.3"',
    'scheme = "semver"',
    '',
))
ACCEPT = f'''[[accept]]
cve = "{CVE}"
watch = "relay"
reason = "Temporary exception"
until = 2026-11-03
'''


def record(cve=CVE, versions=None, *, ssvc=None):
    if versions is None:
        versions = [{'version': '1.2.3', 'status': 'affected'}]
    cna = {'affected': [{'vendor': 'example', 'product': 'relay', 'versions': versions}]}
    containers = {'cna': cna}
    if ssvc is not None:
        containers['adp'] = [{
            'providerMetadata': {'shortName': 'CISA-ADP'},
            'metrics': [{'other': {'type': 'ssvc', 'content': {
                'timestamp': '2026-11-03T00:00:00Z',
                'options': [{'Exploitation': ssvc}],
            }}}],
        }]
    return {'cveMetadata': {'cveId': cve, 'state': 'PUBLISHED'}, 'containers': containers}


class EngineCase(unittest.TestCase):
    def setUp(self):
        self.store = Store(':memory:')
        self.addCleanup(self.store.connection.close)
        self.store.migrate()
        self.now = datetime(2026, 11, 3, 7, tzinfo=timezone.utc)
        self.sent = []

    def send(self, notification):
        self.sent.append(notification)
        return True

    def start(self, document=WATCH, **settings):
        watches, accepts = load_document_text(document)
        config = Config(':memory:', Path('unused'), None, 'https://notify.invalid',
                        'test', None, **settings)
        return Engine(self.store, watches, AliasMap(), config, lambda: self.now, self, accepts=accepts)

    def cves(self, *records, origin=Origin.DELTA):
        return IngestResult('cvelist', FetchStatus.COMPLETE, origin, 'delta', self.now,
                            records=records)

    def catalog(self, *entries):
        return IngestResult('kev', FetchStatus.COMPLETE, Origin.CATALOG, self.now.isoformat(),
                            self.now, kev={entry['cveID']: entry for entry in entries})

    def boot(self, engine):
        epss = IngestResult('epss', FetchStatus.COMPLETE, Origin.SCORES, 'scores', self.now,
                            epss={OTHER: (.01, .1)}, epss_date=self.now.date())
        engine.run_cycle([self.cves(origin=Origin.SNAPSHOT), self.catalog(), epss])
        self.assertTrue(self.store.get_meta('baseline_complete'))
        self.sent.clear()

    def pair(self, cve=CVE):
        return self.store.connection.execute('SELECT * FROM pairs WHERE record_id=?',
                                             (cve,)).fetchone()

    def items(self, cve=CVE):
        items = [item for n in self.sent for item in n.body.get('items', [vars(n)])]
        return [item for item in items if item['record_id'] == cve]
