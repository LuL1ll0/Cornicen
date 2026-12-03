# script-purpose: Redact inventory words from public diagnostics.
# script-class: pipeline-tool
# script-trigger: Public diagnostic rendering.
# script-tests: tests/test_public_text.py, tests/test_task3_a.py, tests/test_task4_a.py
"""Final word boundary for container-log diagnostics.

Read diagnostics and watch inventory; return redacted text without writes.

Library API with no process exit codes.
"""

import builtins
import re
import string
import unicodedata

from cornicen.synology_products import SYNOLOGY_PRODUCTS
from cornicen.vocabulary import WORDS


PUNCTUATION = '.,;:!?()[]{}<>"\''
MARKER = '[redacted]'
UNRECOGNISED_SUBJECT = 'unrecognised subject'
UNRECOGNISED_TEMPLATE = 'unrecognised template'
SYNOLOGY_GAP_REASONS = (
    'observation interval exceeded',
    'retention boundary lost',
    'retention watermark moved',
    'member lost',
)
# The generator sees product labels, the RSS payload field and the resource key.
# Joining words inside product names stay public: existing diagnostics use them.
# So do product-name words that were already public before the Synology adapter
# (the source name itself, and words existing diagnostics print).
_COMMON_WORDS = frozenset({'a', 'an', 'and', 'by', 'for', 'in', 'of', 'on', 'or', 'the', 'to', 'with',
                           'active', 'backup', 'container', 'download', 'file', 'synology'})
_NON_DIAGNOSTIC_WORDS = frozenset(
    word
    for alias, (_, product) in SYNOLOGY_PRODUCTS.items()
    for name in (alias, product)
    for word in re.findall(r'[^\W_]+', unicodedata.normalize('NFKC', name).casefold())
    if word not in _COMMON_WORDS
) | {'description', 'feed'}
RECORD_ID_PREFIXES = ('Dead-letter records:', 'Missing stored record:',
                      'Declared record missing or invalid:')
ISO = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}(?:T[0-9]{2}:[0-9]{2}(?::[0-9]{2})?(?:\.[0-9]{1,6})?(?:Z|[+-][0-9]{2}:[0-9]{2})?)?')
BUILTIN_EXCEPTIONS = frozenset(name.casefold() for name, value in vars(builtins).items()
                               if isinstance(value, type) and issubclass(value, BaseException))


def _strip(text):
    return ''.join(c for c in str(text) if not unicodedata.category(c).startswith('C'))


class _Inventory(frozenset):
    pass


def prepare_inventory(watches):
    try:
        return _inventory(watches)
    except Exception:
        return None


def _inventory(watches):
    if isinstance(watches, _Inventory):
        return watches
    if watches is None:
        raise ValueError('Inventory unavailable')
    words = set()
    for watch in watches:
        values = [watch.id, watch.name, watch.version, *watch.product_only]
        values.extend(value for value in (watch.latest_release, watch.release_tag_prefix) if value)
        values.extend(watch.platform or ())
        values.extend(part for selector in watch.osv for part in (selector.ecosystem, selector.package))
        values.extend(part for identity in watch.match for part in identity)
        for selector in watch.package:
            tail = selector.collection_url.partition('://')[2]
            resource, _, fragment = tail.partition('#')
            path, _, query = resource.partition('?')
            values.extend((selector.package_name, *path.split('/'), query, fragment))
        for value in values:
            value = unicodedata.normalize('NFKC', _strip(value)).casefold()
            if not value:
                continue
            words.add(value)
            words.update(re.findall(r'[^\W_]+', value))
    return _Inventory(words)


def _allowed(token, inventory):
    if token == MARKER:
        return True
    if all(c in string.punctuation for c in token):
        return len(token) == 1
    leading = len(token) - len(token.lstrip(PUNCTUATION))
    trailing = len(token) - len(token.rstrip(PUNCTUATION))
    if leading > 1 or trailing > 1:
        return False
    core = token.strip(PUNCTUATION)
    folded = core.casefold()
    digits = re.fullmatch(r'[0-9]+', core) is not None
    if digits and len(core) <= 2:
        return True
    if not (digits or ISO.fullmatch(core)
            or (core.isascii() and folded in (WORDS | BUILTIN_EXCEPTIONS))):
        return False
    if (folded in _NON_DIAGNOSTIC_WORDS or folded in inventory
            or ((digits or len(core) >= 4) and any(folded in value for value in inventory))):
        return False
    return True


def public_text(text, inventory=()) -> str:
    try:
        words = _inventory(inventory)
        result = []
        text = _strip(text)
        for prefix in RECORD_ID_PREFIXES:
            text = re.sub(re.escape(prefix) + r'.*', prefix + ' ' + MARKER, text)
        for token in text.split():
            token = token if _allowed(token, words) else MARKER
            if token != MARKER or not result or result[-1] != MARKER:
                result.append(token)
        return ' '.join(result)
    except Exception:
        return MARKER


def public_token(token, inventory=()) -> str | None:
    try:
        tokens = _strip(token).split()
        if len(tokens) == 1 and _allowed(tokens[0], _inventory(inventory)):
            return tokens[0]
        return None
    except Exception:
        return None


def epss_crossing_text(record_id):
    """Fixed crossing notice with a validated public record identifier."""
    if not isinstance(record_id, str) or not re.fullmatch(r'CVE-[0-9]{4}-[0-9]{4,19}', record_id):
        record_id = MARKER
    return 'EPSS threshold crossed: ' + record_id
