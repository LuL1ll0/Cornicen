"""Signed JSON delivery through the shared redirect-free HTTPS transport."""

import hashlib
import hmac
import json
import re
import time

from cornicen import advice
from cornicen.notify.ntfy import post
from cornicen.render import render, unknown_section_candidates


MARKER = '\n[truncated]'
FORMATS = frozenset(('json', 'discord', 'slack', 'matrix', 'gotify', 'homeassistant'))


def _clip(text, limit, encoding='utf-8'):
    """Bound encoded text without splitting a code point, including the marker."""
    if len(text.encode(encoding)) <= limit:
        return text
    budget = limit - len(MARKER.encode(encoding))
    return text.encode(encoding)[:budget].decode(encoding, errors='ignore') + MARKER


def _cve_ids(n):
    if 'items' in n.body:
        return sorted({record for item in n.body['items']
                       for record in _cve_ids_from_item(item)})
    return [n.record_id] if re.fullmatch(r'CVE-[0-9]{4}-[0-9]{4,19}', n.record_id) else []


def _cve_ids_from_item(item):
    # Durable digest members have the same Notification representation.
    from cornicen.model import Notification
    return _cve_ids(Notification(**item))


def _discord(text):
    text = re.sub(r'([\\`*_{}\[\]()<>~|])', r'\\\1', text)
    return re.sub('(^|[\r\n])([ \t]*)(?=-?#)', r'\1\2\\', text)


def _slack(text):
    return text.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')


def _fits(title, body, shape):
    if len(body.encode('utf-8')) > 8000:
        return False
    text = title + '\n' + body
    if shape == 'discord':
        return len(_discord(text).encode('utf-16-le')) <= 4000
    if shape == 'slack':
        return len(_slack(text).encode('utf-8')) <= 4000
    return True


def payload(n, shape):
    title, body, priority, _ = render(n)
    clipped_title = _clip(title, 256)
    clipped = clipped_title != title
    title = clipped_title
    for candidate in unknown_section_candidates(n.body.get('applicability')):
        combined = body + '\n\n' + candidate
        if _fits(title, combined, shape):
            body = combined
            break
    # Conservative local budgets for services without a field-specific limit.
    clipped_body = _clip(body, 8000)
    clipped = clipped or clipped_body != body
    body = clipped_body
    text = title + '\n' + body
    if shape == 'discord':
        escaped = _discord(text)
        content = _clip(escaped, 4000, 'utf-16-le')
        if not clipped and content == escaped:
            content = advice.append(content, advice.suffix(n, shape, _discord), 4000, 'utf-16-le')
        return {'content': content, 'allowed_mentions': {'parse': []}}
    if shape == 'slack':
        escaped = _slack(text)
        content = _clip(escaped, 4000)
        if not clipped and content == escaped:
            content = advice.append(content, advice.suffix(n, shape, _slack), 4000)
        return {'text': content}
    if shape == 'matrix':
        if not clipped:
            text = advice.append(text, advice.suffix(n), 8000)
        return {'msgtype': 'm.text', 'body': text, 'm.mentions': {}}
    if not clipped:
        body = advice.append(body, advice.suffix(n), 8000)
    if shape == 'gotify':
        return {'title': title, 'message': body, 'priority': priority,
                'extras': {'client::display': {'contentType': 'text/plain'}}}
    return {'title': title, 'priority': priority, 'body': body, 'cve_ids': _cve_ids(n)}


class WebhookNotifier:
    def __init__(self, http_post, url, secret, shape='json', *, clock=time.time):
        if shape not in FORMATS:
            raise ValueError('Invalid webhook format')
        self.http_post, self.url, self.secret = http_post, url, secret
        self.shape, self.clock = shape, clock

    def send(self, n):
        try:
            # Same body as ntfy delivers: stored notifications carry no credentials.
            body = json.dumps(payload(n, self.shape), ensure_ascii=False,
                              separators=(',', ':')).encode('utf-8')
            timestamp = str(int(self.clock()))
            signature = hmac.new(self.secret.reveal().encode('utf-8'),
                                 timestamp.encode('ascii') + b'.' + body,
                                 hashlib.sha256).hexdigest()
            headers = {'Content-Type': 'application/json',
                       'X-Cornicen-Timestamp': timestamp,
                       'X-Cornicen-Signature': 'sha256=' + signature}
            status = self.http_post(self.url.reveal(), body, headers)
            return 200 <= status < 300
        except Exception:
            # Transport exceptions may contain either credential; never emit them.
            return False
