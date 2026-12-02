"""Offline HTTP and archive builders for source tests."""

from copy import deepcopy
from datetime import datetime
import io
import json
from pathlib import Path
import socket
from zipfile import ZipFile, ZIP_DEFLATED, ZIP_STORED

RAW = Path(__file__).parent / 'fixtures' / 'raw'


def peak_rss_bytes(status_text=None, *, platform=None, maxrss=None):
    """This process's peak resident set size in bytes.

    Linux keeps ru_maxrss across fork and execve, so a freshly started child
    reports its parent's peak; VmHWM in /proc/self/status belongs to the new
    address space and does not. Darwin reports ru_maxrss in bytes for this
    process only.
    """
    import resource, sys
    platform = sys.platform if platform is None else platform
    if platform == 'darwin':
        return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss if maxrss is None else maxrss
    if status_text is None:
        try:
            status_text = Path('/proc/self/status').read_text()
        except OSError:
            status_text = ''
    for line in status_text.splitlines():
        if line.startswith('VmHWM:'):
            return int(line.split()[1]) * 1024
    raise RuntimeError('VmHWM unavailable; cannot measure peak RSS on this platform')


def public_resolver(host, port, **kwargs):
    return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, '',
             ('93.184.216.34', port))]


class Reply(io.BytesIO):
    def __init__(self, body=b'', status=200, headers=None):
        super().__init__(body)
        self.status = status
        self.headers = headers or {}


class Opener:
    def __init__(self, routes):
        self.routes = routes
        self.requests = []

    def open(self, request, timeout=None):
        self.requests.append(request)
        if '/releases/tags/' in request.full_url and request.full_url not in self.routes:
            return Reply(b'{"message":"Not Found"}', 404)
        value = self.routes[request.full_url]
        if isinstance(value, Exception):
            raise value
        body, status, headers = value if isinstance(value, tuple) else (value, 200, {})
        return Reply(body, status, headers)


def archive(count=1, snapshot=False, bad=False, errors=False, padding=0):
    record = json.loads((RAW / 'CVE-2026-106803.json').read_text())
    buffer = io.BytesIO()
    # Store snapshot records uncompressed so loading the whole inner zip would
    # exceed the memory limit. The outer container also uses stored entries.
    with ZipFile(buffer, 'w', ZIP_STORED if snapshot else ZIP_DEFLATED) as zipped:
        for n in range(count):
            record['cveMetadata']['cveId'] = f'CVE-2026-{10000+n}'
            record['padding'] = 'x' * padding
            root = 'cves/2026/10xxx' if snapshot else 'deltaCves'
            zipped.writestr(f'{root}/CVE-2026-{10000+n}.json', json.dumps(record))
        if bad:
            zipped.writestr(f'{root}/CVE-2026-99999.json', '{broken')
            zipped.writestr(f'{root}/CVE-2026-99998.json', '{"cveMetadata": []}')
            zipped.writestr('../../escape.json', '{}')
        if errors:
            zipped.writestr('deltaLog.json', json.dumps({'error': ['CVE-2026-88888']}))
    if snapshot:
        outer = io.BytesIO()
        # Keep synthetic repeated padding below the container ratio limit.
        # The inner zip remains large, preserving the streaming memory check.
        with ZipFile(outer, 'w', ZIP_STORED) as zipped:
            zipped.writestr('all_CVEs_at_midnight.zip', buffer.getvalue())
        return outer.getvalue()
    return buffer.getvalue()


def release(day, hour=23):
    tag = f'cve_2026-11-{day:02d}_{hour:02d}00Z'
    return {'tag_name': tag, 'assets': [
        {'name': f'2026-11-{day:02d}_all_CVEs_at_midnight.zip.zip',
         'browser_download_url': f'https://github.com/{tag}/snapshot'},
        {'name': f'2026-11-{day:02d}_delta_CVEs_at_{hour:02d}00Z.zip',
         'browser_download_url': f'https://github.com/{tag}/delta'}]}


def expected_projection(record):
    # Independent contract: named subtrees survive exactly; all other data goes.
    import string
    import unicodedata
    from urllib.parse import urlsplit

    def usable_url(url):
        if (not isinstance(url, str) or len(url) > 512 or not url.startswith('https://')
                or any(not 33 <= ord(char) <= 126 for char in url)):
            return False
        try:
            parts = urlsplit(url)
            host = parts.hostname or ''
            port = parts.port
        except ValueError:
            return False
        if any(char in parts.netloc for char in '@[]') or (port is not None and not 1 <= port <= 65535):
            return False
        labels = host.split('.')
        letters_and_digits = set(string.ascii_letters + string.digits)
        if (len(host) > 253 or len(labels) < 2
                or any(not 1 <= len(label) <= 63 or label[0] not in letters_and_digits
                       or label[-1] not in letters_and_digits
                       or not set(label) <= letters_and_digits | {'-'} for label in labels)):
            return False
        common = letters_and_digits | set("-._~!$&'()*+,;=:@/")
        for part, allowed in ((parts.path, common), (parts.query, common | {'?'}),
                              (parts.fragment, common | {'?'})):
            tokens = iter(part)
            for char in tokens:
                if char == '%':
                    if any(next(tokens, None) not in set(string.hexdigits) for _ in range(2)):
                        return False
                elif char not in allowed:
                    return False
        return True

    def entries(cna, key):
        values = cna.get(key)
        return [entry for entry in values if isinstance(entry, dict)] if isinstance(values, list) else []

    def has_prose(value):
        return isinstance(value, str) and any(
            not ch.isspace() and unicodedata.category(ch)[0] != 'C' for ch in value)

    result = {'cveMetadata': deepcopy(record['cveMetadata'])}
    containers = record.get('containers', {})
    projected = {}
    if 'cna' in containers:
        cna = containers['cna']
        projected['cna'] = {key: deepcopy(cna[key]) for key in ('affected', 'title') if key in cna}
        if 'shortName' in cna.get('providerMetadata', {}):
            projected['cna']['providerMetadata'] = {'shortName': cna['providerMetadata']['shortName']}
        for key in ('solutions', 'workarounds'):
            choices = [entry for entry in entries(cna, key)
                       if isinstance(entry.get('lang'), str) and has_prose(entry.get('value'))]
            if choices:
                chosen = next((e for e in choices if e['lang'][:2].casefold() == 'en'), choices[0])
                projected['cna'][key] = [{'lang': chosen['lang'], 'value': chosen['value']}]
        refs = entries(cna, 'references')
        for tag in ('vendor-advisory', 'patch'):
            urls = [entry.get('url') for entry in refs if isinstance(entry.get('tags'), list)
                    and tag in entry['tags'] and usable_url(entry.get('url'))]
            if urls:
                projected['cna']['references'] = [{'url': urls[0], 'tags': [tag]}]
                break
    for name, sources in (('cna', [containers['cna']] if 'cna' in containers else []),
                          ('adp', containers.get('adp', []))):
        targets = [projected['cna']] if name == 'cna' and sources else []
        if name == 'adp' and 'adp' in containers:
            projected['adp'] = targets = [{} for _ in sources]
        for source, target in zip(sources, targets):
            cisa = name == 'adp' and source.get('providerMetadata', {}).get('shortName') == 'CISA-ADP'
            if cisa:
                target['providerMetadata'] = {'shortName': 'CISA-ADP'}
            if 'metrics' in source:
                target['metrics'] = [{key: deepcopy(value) for key, value in metric.items()
                                      if key.startswith('cvss')} for metric in source['metrics']]
                if cisa:
                    for metric, retained in zip(source['metrics'], target['metrics']):
                        other = metric.get('other', {})
                        if other.get('type') != 'ssvc' or not isinstance(other.get('content'), dict):
                            continue
                        content = other['content']
                        allowed = {'Exploitation': ('none', 'poc', 'active'),
                                   'Automatable': ('yes', 'no'), 'Technical Impact': ('partial', 'total')}
                        options = [{key: value} for option in content.get('options', [])
                                   for key, value in option.items()
                                   if key in allowed and value in allowed[key]]
                        clean = {'options': options}
                        stamp = content.get('timestamp')
                        if isinstance(stamp, str):
                            try:
                                datetime.fromisoformat(stamp.replace('Z', '+00:00'))
                                clean['timestamp'] = stamp
                            except ValueError:
                                pass
                        retained['other'] = {'type': 'ssvc', 'content': clean}
    if 'containers' in record:
        result['containers'] = projected
    return result
