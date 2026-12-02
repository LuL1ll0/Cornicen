"""Select CNA advice, keep diagnostics private, and build transport-safe lines."""

import json
import re
import unicodedata
from urllib.parse import urlsplit

from cornicen import validate
from cornicen.model import Notification


KEY = 'advice'
PROSE_FIELDS = {'solutions': 'solution', 'workarounds': 'workaround'}
REFERENCES = 'references'
PROJECTION_KEYS = (*PROSE_FIELDS, REFERENCES)
LABELS = {'vendor-advisory': 'Advisory', 'patch': 'Patch'}
PROVIDER = re.compile(r'[A-Za-z0-9._-]{1,32}')
HOST_LABEL = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?')
PRINTABLE = re.compile(r'[!-~]{1,512}')
PCHAR = r"(?:[A-Za-z0-9._~!$&'()*+,;=:@-]|%[0-9A-Fa-f]{2})"
PATH = re.compile(rf'(?:{PCHAR}|/)*')
QUERY_OR_FRAGMENT = re.compile(rf'(?:{PCHAR}|[/?])*')
ASCII_JSON_LIMIT = 1024


def valid_url(url):
    if not isinstance(url, str) or not PRINTABLE.fullmatch(url) or not url.startswith('https://'):
        return False
    try:
        parts = urlsplit(url)
        if parts.scheme != 'https' or any(c in parts.netloc for c in '@[]'):
            return False
        port = parts.port
        host = parts.hostname
    except ValueError:
        return False
    if (port is not None and not 1 <= port <= 65535) or not host or len(host) > 253:
        return False
    labels = host.split('.')
    return (len(labels) >= 2 and all(HOST_LABEL.fullmatch(label) for label in labels)
            and PATH.fullmatch(parts.path) is not None
            and QUERY_OR_FRAGMENT.fullmatch(parts.query) is not None
            and QUERY_OR_FRAGMENT.fullmatch(parts.fragment) is not None)


def _clean(text):
    return ' '.join(''.join(
        ' ' if ch in '\u2028\u2029' or unicodedata.category(ch).startswith('C') else ch
        for ch in text).split())


def _objects(value):
    if isinstance(value, list):
        yield from (item for item in value if isinstance(item, dict))


def _select_prose(value):
    fallback = None
    for item in _objects(value):
        lang, text = item.get('lang'), item.get('value')
        if not isinstance(lang, str) or not isinstance(text, str) or not _clean(text):
            continue
        entry = {'lang': lang, 'value': text}
        if lang.lower().startswith('en'):
            return entry
        if fallback is None:
            fallback = entry
    return fallback


def select(cna):
    """Return only validated, unmodified source values in projection shape."""
    if not isinstance(cna, dict):
        return {}
    result = {}
    for field in PROSE_FIELDS:
        if (entry := _select_prose(cna.get(field))) is not None:
            result[field] = [entry]
    patch = None
    for item in _objects(cna.get(REFERENCES)):
        tags, url = item.get('tags'), item.get('url')
        if not isinstance(tags, list):
            continue
        if 'vendor-advisory' in tags and valid_url(url):
            result[REFERENCES] = [{'url': url, 'tags': ['vendor-advisory']}]
            return result
        if patch is None and 'patch' in tags and valid_url(url):
            patch = {'url': url, 'tags': ['patch']}
    if patch is not None:
        result[REFERENCES] = [patch]
    return result


def clean_and_cap(text):
    cleaned = _clean(text)
    if not cleaned:
        return None
    size = 2  # JSON's surrounding quotes
    for end, ch in enumerate(cleaned):
        size += len(json.dumps(ch, ensure_ascii=True)) - 2
        if size > ASCII_JSON_LIMIT:
            return {'text': cleaned[:end], 'clipped': True}
    return {'text': cleaned, 'clipped': False}


def _provider(value):
    return value if isinstance(value, str) and PROVIDER.fullmatch(value) else 'CNA'


def annotate(body, cna):
    """Attach an ungated candidate, or leave the legacy body alone on failure."""
    try:
        selected = select(cna)
        if not selected:
            return
        metadata = cna.get('providerMetadata')
        candidate = {'source': _provider(metadata.get('shortName') if isinstance(metadata, dict) else None)}
        for field, key in PROSE_FIELDS.items():
            if field in selected and (value := clean_and_cap(selected[field][0]['value'])) is not None:
                candidate[key] = value
        if REFERENCES in selected:
            ref = selected[REFERENCES][0]
            candidate['link'] = {'url': ref['url'], 'tag': ref['tags'][0]}
        if len(candidate) > 1:
            body[KEY] = candidate
    except Exception:
        # Advice is optional. In particular, do not forward extractor errors.
        return


def _eligible(reasons):
    return 'correction' not in reasons and ('new match' in reasons or 'KEV added' in reasons)


def strip(body):
    body.pop(KEY, None)


def apply(body, reasons):
    """Gate a candidate in place against the effective reasons."""
    if not _eligible(reasons):
        strip(body)


def line(item, shape, escape):
    """Decode one advisory link and return its deduplication key and line."""
    if not _eligible(item.reasons):
        return None
    cve = item.body.get('record_id')
    value = item.body.get(KEY)
    if not isinstance(cve, str) or not validate.CVE_ID.fullmatch(cve) or not isinstance(value, dict):
        return None
    link = value.get('link')
    if not isinstance(link, dict):
        return None
    url, tag = link.get('url'), link.get('tag')
    if not isinstance(tag, str) or tag not in LABELS or not valid_url(url):
        return None
    provider = _provider(value.get('source'))
    if shape in ('slack', 'discord'):
        if any(ch in url for ch in '*_~') or (shape == 'discord' and escape(url) != url):
            return None
        if '_' in provider:
            provider = 'CNA'
    return (cve, url), escape(f'{LABELS[tag]} ({provider}) for {cve}: {url}')


def _render_order(n):
    if 'items' not in n.body:
        return [n]
    items = [Notification(**({'watch_id': '', **item})) for item in n.body['items']]
    if len(items) < 2:
        return items
    # Follow render._digest's watch blocks and member order, without changing
    # the render module or the durable envelope.
    def epss(item):
        return (item.body.get('epss') or {}).get('score', -1)

    watches = {}
    for item in items:
        watches.setdefault(item.watch_id, []).append(item)
    ordered = sorted(watches, key=lambda watch: (
        -max(item.body.get('severity', 0) for item in watches[watch]),
        -max(epss(item) for item in watches[watch]), (watch is not None, watch or '')))
    return [item for watch in ordered for item in sorted(watches[watch], key=lambda item: (
        -epss(item), item.record_id, item.key))]


def suffix(n, shape=None, escape=lambda text: text):
    """Return all eligible, distinct lines, already escaped for the caller."""
    try:
        members = _render_order(n)
    except Exception:
        return ''
    lines, seen = [], set()
    for item in members:
        try:
            entry = line(item, shape, escape)
            if entry is not None:
                key, text = entry
                if key not in seen:
                    seen.add(key)
                    lines.append(text)
        except Exception:
            # Treat malformed or unreadable advice as missing on this item.
            continue
    return '\n\n' + '\n'.join(lines) if lines else ''


def append(legacy, extra, budget, encoding='utf-8'):
    if extra and len((legacy + extra).encode(encoding)) <= budget:
        return legacy + extra
    return legacy
