"""An acceptance hold broken by a CVE List delta, across damage, restarts and upgrades."""

from io import BytesIO
import json
from zipfile import ZipFile

from cornicen.config import Config
from cornicen.engine import Engine
from cornicen.identity import AliasMap
from cornicen.model import FetchStatus, Notification
from cornicen.notify.webhook import payload
from cornicen.render import render
from cornicen.sources.cvelist import RELEASES_URL
from cornicen.watchlist import load_document_text
from tests import test_cvelist_coverage_findings as cover
from tests.findings_support import wire
from tests.source_helpers import release

CVE = 'CVE-2026-10000'
DOCUMENT = cover.WATCH + 'eol = true\n[[' + f'''accept]]
cve = "{CVE}"
watch = "widget"
reason = "Example exception"
until = 2026-12-31
'''


def delta(exploitation, *, status='affected', broken=False):
    output = BytesIO()
    with ZipFile(output, 'w') as zipped:
        zipped.writestr(f'deltaCves/{CVE}.json', json.dumps({
            'cveMetadata': {'cveId': CVE, 'state': 'PUBLISHED'},
            'containers': {
                'cna': {'affected': [{'vendor': 'example', 'product': 'widget', 'versions': [
                    {'version': '1.0', 'status': status}]}]},
                'adp': [{'providerMetadata': {'shortName': 'CISA-ADP'}, 'metrics': [{'other': {
                    'type': 'ssvc', 'content': {'timestamp': '2026-11-03T00:00:00Z',
                                                'options': [{'Exploitation': exploitation}]}}}]}]}}))
        if broken:
            zipped.writestr('deltaCves/CVE-2026-19999.json', '{broken')
    return output.getvalue()


class AcceptanceWithCoverageTests(cover.CoverageCase):
    def open_engine(self, watches=()):
        self.sent = getattr(self, 'sent', [])
        watches, accepts = load_document_text(DOCUMENT)
        config = Config(self.directory / 'state.db', self.directory / 'unused.toml',
                        None, 'https://notify.invalid', 'test', None)
        return Engine(self.store, watches, AliasMap.load(False), config, lambda: self.now, self,
                      accepts=accepts)

    def send(self, notification):
        self.sent.append(notification)
        return True

    def alerts(self):
        items = [item for n in self.sent for item in n.body.get('items', [vars(n)])]
        return [item for item in items if item['record_id'] == CVE]

    def held(self):
        return [json.loads(row[0])['accepted']['held'] for row in self.store.connection.execute(
            "SELECT body_json FROM outbox WHERE pair_key=? AND sent_at IS NULL", ('widget|' + CVE,))]

    def hold(self, exploitation='poc'):
        """The 10:00 delta brings the match, and the accept entry holds it."""
        self.first, self.second = release(3, 10), release(3, 12)
        self.store.set_meta('baseline_complete', '1')
        self.start('2026-11-03T10:30:00', release(3, 9), '2026-11-03T09:00:00', {
            RELEASES_URL: wire([self.first]), cover.delta_url(self.first): delta(exploitation)})

    def test_damaged_delta_breaks_the_hold_once_and_still_owes_its_day(self):
        self.hold()
        self.cycle()
        self.assertEqual((self.held(), self.alerts()), ([True], []))

        self.opener.routes.update({RELEASES_URL: wire([self.second, self.first]),
                                   cover.delta_url(self.second): delta('active', broken=True)})
        self.assertEqual([r[1] for r in self.cycle('2026-11-03T12:30:00')], [FetchStatus.PARTIAL])
        self.assertEqual([item['urgency'] for item in self.alerts()], ['urgent'])
        self.assertEqual((self.cursor(), self.fetch_owed()), (self.first['tag_name'], True))

        self.opener.routes[cover.delta_url(self.second)] = cover.delta()
        self.assertEqual([r[1] for r in self.cycle('2026-11-03T12:40:00')], [FetchStatus.PARTIAL])
        self.opener.routes[cover.delta_url(self.second)] = delta('active')
        self.assertEqual([r[1] for r in self.cycle('2026-11-03T12:50:00')], [FetchStatus.COMPLETE])
        self.assertEqual((self.cursor(), self.fetch_owed()), (self.second['tag_name'], False))
        self.assertEqual(len(self.alerts()), 1)

    def test_restart_around_the_commit_that_breaks_the_hold_alerts_once(self):
        for after in (False, True):
            with self.subTest(after=after):
                self.setUp()
                self.sent = []
                self.hold()
                self.cycle()
                self.opener.routes.update({RELEASES_URL: wire([self.second, self.first]),
                                           cover.delta_url(self.second): delta('active')})
                self.now = cover.at('2026-11-03T12:30:00')
                cover.IngestCrashTests.crash(self, 1, after)
                self.assertEqual(self.alerts(), [])
                routes = self.opener.routes
                self.store = self.open_store()
                self.source, self.opener = self.cvelist(routes)
                self.engine = self.open_engine()
                self.cycle('2026-11-03T12:31:00')
                self.cycle('2026-11-03T12:40:00')
                self.assertEqual([item['urgency'] for item in self.alerts()], ['urgent'])
                self.assertEqual((self.cursor(), self.held()), (self.second['tag_name'], []))

    def test_revision_with_a_misspelled_status_neither_breaks_the_hold_nor_moves_the_cursor(self):
        self.hold()
        self.cycle()
        self.opener.routes.update({RELEASES_URL: wire([self.second, self.first]),
                                   cover.delta_url(self.second): delta('active', status='affectd')})
        self.cycle('2026-11-03T12:30:00')
        self.assertEqual((self.held(), self.alerts(), self.cursor()), ([True], [], self.first['tag_name']))

    def test_row_held_by_an_earlier_version_goes_out_at_its_next_refresh(self):
        self.hold()
        self.cycle()
        record = self.engine._record(CVE)
        record['containers']['adp'][0]['metrics'][0]['other']['content']['options'] = [{'Exploitation': 'active'}]
        # An earlier version kept holding the row after the record turned active.
        self.store.connection.execute('UPDATE records SET json=? WHERE id=?', (json.dumps(record), CVE))
        self.engine = self.open_engine()
        self.engine.run_cycle([])
        self.assertEqual((self.held(), self.alerts()), ([True], []))
        self.now = cover.at('2026-11-04T23:59:00')
        self.engine.run_cycle([])
        self.assertEqual([item['urgency'] for item in self.alerts()], ['urgent'])

    def test_broken_hold_on_an_unsupported_watch_leads_with_the_warning(self):
        self.hold('active')
        self.cycle()
        alert, = self.alerts()
        _, body, priority, _ = render(Notification(**alert))
        self.assertTrue(body.splitlines()[0].startswith('EOL: unsupported by the vendor'), body)
        self.assertIn('\nAccepted: Example exception (until 2026-12-31) — alerting anyway: exploited', body)
        self.assertEqual(priority, 5)
        self.assertIn('Accepted: Example exception', payload(Notification(**alert), 'discord')['content'])
