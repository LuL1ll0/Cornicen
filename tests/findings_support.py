"""Offline stores, pollers and feed fixtures shared by the findings tests."""

from datetime import datetime
import json
from pathlib import Path
import tempfile
import unittest

from cornicen.adapterstore import AdapterStore, stamp
from cornicen.fetch import Http
from cornicen.sources.cvelist import CveListSource
from cornicen.sources.msrc_csaf import DIRECTORY, METADATA_URL, RESOURCE, MsrcCsaf, MsrcState
from cornicen.store import PROJECTION_REVISION, Store
from tests.source_helpers import Opener, public_resolver


FIXTURES = Path(__file__).resolve().parent / 'fixtures'
MSRC_LIST = DIRECTORY + 'changes.csv'
NOW = datetime.fromisoformat('2026-11-03T12:00:00Z')


def wire(value):
    return json.dumps(value).encode()


class StoreCase(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[1])
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.store = self.open_store()
        self.now = NOW

    def open_store(self):
        store = Store(self.directory / 'state.db')
        store.migrate()
        self.addCleanup(store.connection.close)
        return store

    def http(self, opener):
        return Http('Cornicen/test', {}, opener=opener, resolver=public_resolver,
                    data_dir=self.directory)

    def cvelist(self, routes):
        self.store.set_meta('applied_projection_revision', str(PROJECTION_REVISION))
        opener = Opener(routes)
        return CveListSource(self.http(opener), self.store), opener

    def cve_cursor(self, tag, when):
        self.store.connection.execute('INSERT INTO cursors VALUES (?,?,?)',
                                      ('cvelist', tag, when.isoformat()))

    def cve_poll(self, source):
        results = source.poll(self.now)
        for result in results:
            if hasattr(result.records, 'close'):
                self.addCleanup(result.records.close)
        return results

    def msrc(self, paths, *, opener_factory=Opener):
        listing = ''.join(f'{path},2026-11-03T10:00:00Z\n' for path in paths).encode()
        opener = opener_factory({
            METADATA_URL: wire({'distributions': [{'directory_url': DIRECTORY}]}),
            MSRC_LIST: listing,
        })
        state = MsrcState(self.store)
        adapter = MsrcCsaf(self.http(opener), state, lambda: self.now)
        return adapter, state, opener

    def process_msrc(self, adapter):
        processor = AdapterStore(self.store, self.directory)
        classification = processor.process('msrc', adapter.poll(), stamp(self.now),
                                           required_resources=(RESOURCE,))
        processor.finish_cycle('msrc', stamp(self.now))
        return classification
