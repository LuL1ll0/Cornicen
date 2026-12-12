"""Debian export cycles shared by the findings tests."""

from datetime import timedelta
import json
from pathlib import Path
from urllib.parse import quote

from cornicen.adapterstore import AdapterStore, stamp
from cornicen.sources.osv_debian import BASE, DISCOVERY, RESOURCE, DebianOsv, DebianState
from tests.findings_support import StoreCase
from tests.test_task4_b1 import Bucket, archive, record


def url(ecosystem):
    return BASE + '/' + quote(ecosystem, safe='') + '/all.zip'


class DebianCase(StoreCase):
    def setUp(self):
        super().setUp()
        self.bucket = Bucket()
        self.state = DebianState(self.store)
        self.adapter = DebianOsv(self.http(self.bucket), self.state, lambda: self.now,
                                 data_dir=self.directory)
        self.processor = AdapterStore(self.store, self.directory)

    def cycle(self, exports):
        self.bucket.responses = {DISCOVERY: ('\n'.join(exports) + '\n').encode()}
        self.bucket.responses.update({url(ecosystem): value for ecosystem, value in exports.items()})
        resources = self.adapter.poll()
        members = [json.loads(line) for resource in resources if 'members_file' in resource
                   for line in Path(resource['members_file']).read_text(encoding='utf-8').splitlines()]
        classification = self.processor.process('debian', resources, stamp(self.now),
                                                export=True, required_resources=(RESOURCE,))
        self.now += timedelta(days=1)
        return classification, members
