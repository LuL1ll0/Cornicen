"""Capture never-enabled operator, notification and store behaviour.

Run with PYTHONPATH=src from the checkout to capture. Reads that checkout's
implementation and writes sorted JSON under tests/fixtures/versions_parity.
Exits 0 on success. No requests leave the process.
"""

from contextlib import redirect_stderr, redirect_stdout
from datetime import UTC, datetime
import io
import json
import os
from pathlib import Path
import tempfile
from unittest.mock import Mock, patch
import zlib

from cornicen import __version__, cli
from cornicen.config import SecretToken
from cornicen.model import FetchStatus, IngestResult, Origin
from cornicen.notify.ntfy import NtfyNotifier
from cornicen.notify.webhook import WebhookNotifier
from cornicen.scheduler import Scheduler
from cornicen.sources import cvelist


FIXTURES = Path('tests/fixtures/versions_parity')
NOW = datetime(2099, 5, 2, 7, tzinfo=UTC)
DELIVERY = NOW.replace(hour=8)
CVE = 'CVE-2099-9342'


def dump_store(db):
    schema = [list(row) for row in db.execute(
        'SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name')]
    def logical_row(name, row):
        values = dict(row)
        if name == 'records' and isinstance(values['json'], bytes):
            values['json'] = zlib.decompress(values['json']).decode('utf-8')
        return [dict(hex=value.hex()) if isinstance(value, bytes) else value for value in values.values()]

    tables = {}
    for kind, name, _, _ in schema:
        if kind == 'table':
            quoted = '"' + name.replace('"', '""') + '"'
            tables[name] = sorted((logical_row(name, row) for row in db.execute('SELECT * FROM ' + quoted)),
                                  key=lambda row: json.dumps(row, sort_keys=True))
    return dict(schema=schema, rows=tables)


def scenarios():
    with tempfile.TemporaryDirectory(dir='.') as directory, patch.dict(os.environ, {}, clear=True):
        root = Path(directory).resolve()
        watch = root / 'watch.toml'
        watch.write_text('[[watch]]\nid="examplepkg"\nname="Example package"\n'
                         'match=["examplecorp:examplepkg"]\nversion="93.4.2"\nscheme="semver"\n')
        config = root / 'config.toml'
        config.write_text(f'db_path="{root / "store.db"}"\nwatchlist_path="{watch}"\n')
        result = dict(release=dict(version=__version__))
        delivered = {}
        clock = NOW

        class FixedTime(datetime):
            @classmethod
            def now(cls, tz=None):
                return clock.astimezone(tz)

        def record(channel):
            def post(url, body, headers):
                delivered[channel] = dict(url=url, body=body.decode('utf-8'), headers=headers)
                return 204
            return post

        ntfy = NtfyNotifier(record('ntfy'), 'https://notify.example.invalid', 'examplepkg', None)
        webhook = WebhookNotifier(record('webhook'), SecretToken('https://hook.example.invalid/examplepkg'),
                                  SecretToken('example-signing-value'), clock=DELIVERY.timestamp)

        class Notifier:
            def send(self, notification):
                if CVE not in notification.key and CVE not in json.dumps(notification.body):
                    return True
                return ntfy.send(notification) and webhook.send(notification)

        def run(scheduler):
            nonlocal clock
            engine = scheduler.engine
            scheduler.clock = lambda: clock
            scheduler.monotonic = lambda: 0
            scheduler.gap_audit = None
            engine.release_checker = None
            scheduler.sources = {name: Mock() for name in scheduler.intervals}
            for source in scheduler.sources.values():
                source.poll.return_value = []
            engine.run_cycle([
                IngestResult('cvelist', FetchStatus.COMPLETE, Origin.SNAPSHOT, 'example-base', NOW),
                IngestResult('kev', FetchStatus.COMPLETE, Origin.CATALOG, 'example-base', NOW, kev={}),
                IngestResult('epss', FetchStatus.COMPLETE, Origin.SCORES, 'example-base', NOW,
                             epss={CVE: (.01, .1)}, epss_date=NOW.date())])
            affected = {'vendor': 'examplecorp', 'product': 'examplepkg', 'defaultStatus': 'unaffected',
                        'versions': [{'version': '93.4.2', 'status': 'affected'}]}
            record = {'cveMetadata': {'cveId': CVE, 'state': 'PUBLISHED'},
                      'containers': {'cna': {'affected': [affected]}}}
            scheduler.sources['cvelist'].poll.return_value = [
                IngestResult('cvelist', FetchStatus.COMPLETE, Origin.DELTA, 'example-next', NOW, (record,))]
            heartbeat = []
            scheduler.output = heartbeat.append
            scheduler.tick()
            clock = DELIVERY
            scheduler.tick()
            result['heartbeat'] = json.loads(heartbeat[-1])
            result['store'] = dump_store(engine.db)
            result['release']['user_agent'] = engine.config.user_agent
            return 0

        def invoke(*args):
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                try:
                    code = cli.main(['--config', str(config), *args])
                except SystemExit as error:
                    code = error.code
            return dict(code=code, stdout=out.getvalue().replace(str(root), '<TEMP>'),
                        stderr=err.getvalue().replace(str(root), '<TEMP>'))

        with (patch.object(cli, 'datetime', FixedTime),
              patch.object(cvelist, 'datetime', FixedTime),
              patch.object(cli, '_notifier', return_value=Notifier())):
            with patch.object(Scheduler, 'run', run):
                result['run'] = invoke('run')
            if result['run']['code'] != 0 or set(delivered) != {'ntfy', 'webhook'}:
                raise RuntimeError(f'Capture did not deliver both notifications: {result["run"]}')
            result.update(delivered)
            result['status_json'] = invoke('status', '--json')
            result['status_text'] = invoke('status')
            result['report'] = invoke('report', '--format', 'jsonl')
            result['report_text'] = invoke('report')
            result['run_unexpected_argument'] = invoke('run', str(root / 'unexpected'))

        return result


if __name__ == '__main__':
    FIXTURES.mkdir(parents=True, exist_ok=True)
    (FIXTURES / 'capture.json').write_text(json.dumps(scenarios(), indent=2, sort_keys=True) + '\n')
