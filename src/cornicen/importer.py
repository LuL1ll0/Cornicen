"""Draft package-only watches from one operator-supplied package inventory."""

from dataclasses import dataclass
from itertools import chain
import json
from pathlib import Path
import re
from urllib.parse import unquote_to_bytes

from cornicen.diagnostics import FixedDiagnostic
from cornicen.maintenance import publish
from cornicen.versions import compare, Scheme
from cornicen.watchlist import (load_document_text, normalise_package_name, PackageSelector,
                                Watch, WatchlistError)


COMMAND = 'import'
MAX_BYTES = 2 * 1024 * 1024
MAX_JSON_BYTES = 16 * 1024 * 1024
MAX_ITEMS = 10_000
SBOM_FORMATS = ('cyclonedx', 'spdx')
NUMBER = object()
PYPI = ('https://pypi.python.org', 'https://pypi.org')
RPM = ('https://access.redhat.com/downloads/content/package-browser',
       'https://packages.fedoraproject.org')
MAVEN = ('https://repo.maven.apache.org/maven2', 'https://repo1.maven.org/maven2')
NPM = ('https://registry.npmjs.org', 'https://www.npmjs.com')
QUALIFIERS = {'maven': {'type'}, 'rpm': {'arch', 'distro', 'upstream', 'epoch'}}
BAD_VERSION = 'version not in the supported form'
BAD_NAME = 'name not in the supported form'
BAD_PURL = 'purl not valid'
UNMAPPED_DEB = 'Debian packages are not mapped'
DPKG_NOTE = (
    '# In snapshot cve_2026-11-03_2000Z, 2 of 418,606 records name a Debian package URL.\n'
    '# Debian packages are not mapped. Hand-written upstream and Red Hat selectors can\n'
    '# produce false positives for backported fixes. Consider an osv selector for Debian.'
)
# Escape Unicode Bidi_Control, line/paragraph separators, controls and literal backslashes.
_UNSAFE = re.compile(r'[\x00-\x1f\x7f-\x9f\ud800-\udfff\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069\\]')


def register(commands):
    parser = commands.add_parser(COMMAND, help='draft a watch list from a package list')
    parser.add_argument('--format', choices=('pip', 'rpm', 'dpkg', *SBOM_FORMATS), required=True)
    parser.add_argument('--out', type=Path, required=True, metavar='DRAFT')
    parser.add_argument('input', type=Path, metavar='INPUT')


def failure(reason):
    return ValueError(FixedDiagnostic(reason))


def read_text(path, max_bytes, size_failure):
    try:
        with path.open('rb') as stream:
            data = stream.read(max_bytes + 1)
    except OSError:
        raise failure('input file not readable') from None
    if len(data) > max_bytes:
        raise failure(size_failure)
    try:
        text = data.removeprefix(b'\xef\xbb\xbf').decode('utf-8')
    except UnicodeDecodeError:
        raise failure('input is not UTF-8') from None
    if '\0' in text:
        raise failure('input contains NUL')
    return text


def read_input(path):
    return read_text(path, MAX_BYTES, 'input exceeds 2 MiB').removesuffix('\n').split('\n')


def json_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise failure('input has a duplicate JSON key')
        obj[key] = value
    return obj


def reject_constant(_):
    raise failure('input has a non-finite number')


def validate_json_tree(document):
    # One iterator per container on the current path, even for wide arrays.
    stack = [iter((document,))]
    while stack:
        for value in stack[-1]:
            if isinstance(value, (dict, list)):
                if len(stack) > 64:
                    raise failure('input nests too deeply')
                stack.append(chain(value, value.values()) if isinstance(value, dict)
                             else iter(value))
                break
            if isinstance(value, str) and re.search(r'[\ud800-\udfff]', value):
                raise failure('input has an unpaired surrogate')
        else:
            stack.pop()


def read_sbom(fmt, path):
    text = read_text(path, MAX_JSON_BYTES, 'input exceeds 16 MiB')
    number = lambda _: NUMBER
    try:
        document = json.loads(text, object_pairs_hook=json_object, parse_constant=reject_constant,
                              parse_int=number, parse_float=number)
    except RecursionError:
        raise failure('input nests too deeply') from None
    except ValueError as error:
        if error.args and type(error.args[0]) is FixedDiagnostic:
            raise
        raise failure('input is not valid JSON') from None
    validate_json_tree(document)
    if fmt == 'cyclonedx':
        if not isinstance(document, dict) or document.get('bomFormat') != 'CycloneDX':
            raise failure('input is not a CycloneDX document')
        if document.get('specVersion') not in ('1.4', '1.5', '1.6'):
            raise failure('unsupported CycloneDX version')
    else:
        if not isinstance(document, dict):
            raise failure('input is not an SPDX document')
        if document.get('spdxVersion') != 'SPDX-2.3':
            raise failure('unsupported SPDX version')
    return document


def sbom_items(document, collection):
    if collection not in document:
        return
    items = document[collection]
    if not isinstance(items, list) or any(not isinstance(item, dict) for item in items):
        raise failure(f'{collection} not a list of objects')
    for item in items:
        yield item
        if collection == 'components':
            yield from sbom_items(item, collection)


def decode_purl_field(raw):
    if re.search(r'%(?![0-9a-fA-F]{2})', raw):
        raise failure(BAD_PURL)
    try:
        decoded = unquote_to_bytes(raw).decode('utf-8')
    except UnicodeDecodeError:
        raise failure(BAD_PURL) from None
    if re.search(r'[\x00-\x1f\x7f]', decoded):
        raise failure(BAD_PURL)
    return decoded


def parse_purl(raw):
    if raw[:4].lower() != 'pkg:':
        raise failure(BAD_PURL)
    main, subpath, _ = raw[4:].partition('#')
    main, query, params = main.partition('?')
    path, at, version = main.rpartition('@')
    if at and '/' in version and path.lower() == 'npm/':
        at = ''
    segments = [part for part in (path if at else main).split('/') if part]
    if len(segments) < 2:
        raise failure(BAD_PURL)
    kind = segments[0].lower()
    if not re.fullmatch(r'[a-z][a-z0-9.+-]*', kind):
        raise failure(BAD_PURL)
    *namespace, name = map(decode_purl_field, segments[1:])
    version = decode_purl_field(version) if at else ''
    qualifiers = {}
    if query:
        for param in params.split('&'):
            key, equals, value = param.partition('=')
            if not equals or not re.fullmatch(r'[a-z][a-z0-9._-]*', key) or key in qualifiers:
                raise failure(BAD_PURL)
            qualifiers[key] = decode_purl_field(value)
    return kind, tuple(namespace), name, version, qualifiers, bool(subpath)


def locate_purl(fmt, raw):
    if fmt == 'cyclonedx':
        if 'purl' not in raw:
            return None, 'no purl'
        purl = raw['purl']
        return (purl, '') if isinstance(purl, str) else (None, BAD_PURL)

    refs = raw.get('externalRefs')
    if not isinstance(refs, list):
        return None, 'no purl'
    locators = [ref.get('referenceLocator') for ref in refs
                if isinstance(ref, dict) and ref.get('referenceType') == 'purl']
    if not locators:
        return None, 'no purl'
    if any(not isinstance(locator, str) for locator in locators):
        return None, BAD_PURL
    if any(locator != locators[0] for locator in locators):
        return None, 'more than one purl'
    return locators[0], ''


@dataclass(frozen=True)
class Item:
    name: str
    version: str = ''
    reason: str = ''
    source: str = ''


@dataclass(frozen=True)
class SBOMDetails:
    name: str | None
    version: str | None
    purl: str | None


def pip_item(line, continued):
    line = line.strip(' ')
    name, sep, version = line.partition('==')
    if continued or line.endswith('\\'):
        reason = 'continuation'
    elif line.startswith('-'):
        reason = 'include or option'
    elif ' @ ' in line:
        reason = 'direct reference'
    elif (not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?', name)
          or not sep or version.startswith('=')):
        reason = 'not an exact pin'
    elif not re.fullmatch(r'[0-9]+(?:\.[0-9]+)*', version):
        reason = BAD_VERSION
    else:
        reason = ''
    return Item(name, version, reason)


def tab_item(fmt, line):
    fields = line.split('\t')
    if fmt == 'rpm':
        if len(fields) != 2:
            return Item(line, reason='not the documented rpm format')
        name, version = fields
        if not re.fullmatch(r'[A-Za-z0-9._+-]+', name):
            return Item(name, version, 'not the documented rpm format')
        valid = re.fullmatch(r'(?:[0-9]+|\(none\)):[A-Za-z0-9._+]+-[A-Za-z0-9._+]+', version)
        return Item(name, version, '' if valid else BAD_VERSION)
    if len(fields) not in (2, 3):
        return Item(line, reason='not the documented dpkg format')
    valid = compare(fields[-1], fields[-1], Scheme.DEBIAN) == 0
    return Item(fields[0], fields[-1], UNMAPPED_DEB if valid
                else 'not the documented dpkg format', fields[1] if len(fields) == 3 else '')


@dataclass(frozen=True)
class Mapped:
    line: int
    watch: Watch
    # Preserve the winner's package spelling in TOML, and the loader's in Watch.
    selectors: tuple[PackageSelector, ...]


def build_watch(fmt, number, name, version, scheme, urls, names):
    selectors = {}
    for url in urls:
        for spelling in names:
            key = PackageSelector(url, normalise_package_name(spelling))
            selectors.setdefault(key, PackageSelector(url, spelling))
    suffix = re.sub(r'[^A-Za-z0-9._-]', '', name)
    watch_id = f'{fmt}-{number:05d}' + ('-' + suffix if suffix or fmt in SBOM_FORMATS else '')
    watch = Watch(watch_id[:64], name, (), (), version, scheme, False,
                  package=tuple(selectors))
    return Mapped(number, watch, tuple(selectors.values()))


def pypi_group(group):
    return re.sub(r'[-_.]+', '-', group)


def pypi_urls(name, group):
    return (*PYPI, *(f'{PYPI[1]}/project/{part}' for part in (name, name.lower(), group)))


def map_item(fmt, number, item, group):
    name = item.name
    if fmt == 'pip':
        urls, names, scheme = pypi_urls(name, group), (name, group), Scheme.DOTTED
    else:
        urls, names, scheme = RPM, (name,), Scheme.OPAQUE
    return build_watch(fmt, number, name, item.version, scheme, urls, names)


def mapping_fields(kind, namespace, name, version, evr):
    dotted = r'[0-9]+(?:\.[0-9]+)*'
    if kind == 'pypi':
        if namespace or not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?', name):
            raise failure(BAD_NAME)
        if not re.fullmatch(dotted, version):
            raise failure(BAD_VERSION)
        group = pypi_group(normalise_package_name(name))
        return name, version, Scheme.DOTTED, pypi_urls(name, group), (name, group)
    if kind == 'rpm':
        if not re.fullmatch(r'[A-Za-z0-9._+-]+', name):
            raise failure(BAD_NAME)
        if evr is None or not re.fullmatch(r'[A-Za-z0-9._+]+-[A-Za-z0-9._+]+', version):
            raise failure(BAD_VERSION)
        return name, evr, Scheme.OPAQUE, RPM, (name,)
    if kind == 'maven':
        coordinate = r'[A-Za-z0-9._-]+'
        if (len(namespace) != 1 or not re.fullmatch(coordinate, namespace[0])
                or not re.fullmatch(coordinate, name)):
            raise failure(BAD_NAME)
        if not re.fullmatch(dotted, version):
            raise failure(BAD_VERSION)
        name = f'{namespace[0]}:{name}'
        return name, version, Scheme.DOTTED, MAVEN, (name,)
    if kind == 'npm':
        part = r'[A-Za-z0-9][A-Za-z0-9._-]*'
        if (not re.fullmatch(part, name) or (namespace and
                (len(namespace) != 1 or not re.fullmatch('@' + part, namespace[0])))):
            raise failure(BAD_NAME)
        if compare(version, version, Scheme.SEMVER) != 0:
            raise failure(BAD_VERSION)
        if namespace:
            name = f'{namespace[0]}/{name}'
        return name, version, Scheme.SEMVER, NPM, (name,)
    if kind == 'deb':
        raise failure(UNMAPPED_DEB)
    raise failure(f'purl type not mapped: {comment(kind)}')


def map_sbom_item(fmt, number, purl, raw, version_key):
    kind, namespace, name, version, qualifiers, subpath = parse_purl(purl)
    if (subpath or qualifiers.keys() - QUALIFIERS.get(kind, ())
            or (kind == 'maven' and qualifiers.get('type', 'jar') != 'jar')):
        raise failure('qualifier or subpath not supported')
    if not version:
        raise failure('no version')
    evr = None
    if kind == 'rpm':
        epoch = qualifiers.get('epoch')
        if epoch is None or re.fullmatch(r'[0-9]+', epoch):
            evr = f'{epoch if epoch is not None else "(none)"}:{version}'
    if version_key in raw:
        field = raw[version_key]
        if not isinstance(field, str):
            raise failure('version field not valid')
        if field not in (version, evr):
            raise failure('purl and version disagree')
    mapped = build_watch(fmt, number, *mapping_fields(kind, namespace, name, version, evr))
    group = normalise_package_name(mapped.watch.name)
    return mapped, (kind, pypi_group(group) if kind == 'pypi' else group)


def render_watch(mapped, marker='line'):
    watch = mapped.watch
    # The mapped grammar is ASCII. JSON quoting gives TOML basic strings for these values.
    quote = json.dumps
    lines = [f'# {marker} {mapped.line}: watch {watch.id}', '[[watch]]',
             f'id = {quote(watch.id)}', f'name = {quote(watch.name)}',
             f'version = {quote(watch.version)}', f'scheme = {quote(watch.scheme.value)}']
    for selector in mapped.selectors:
        lines.extend(('[[watch.package]]', f'collection_url = {quote(selector.collection_url)}',
                      f'package_name = {quote(selector.package_name)}'))
    return '\n'.join(lines)


def comment(value):
    return _UNSAFE.sub(lambda m: f'\\u{ord(m[0]):04X}', value)


def render(fmt, watches, stubs, has_rpm=False, has_deb=False):
    marker = 'item' if fmt in SBOM_FORMATS else 'line'
    blocks = ['# Draft watch list. Review before use.']
    if fmt == 'rpm' or has_rpm:
        blocks.append('# The Red Hat and Fedora package origins are guesses.')
    if fmt == 'dpkg' or has_deb:
        blocks.append(DPKG_NOTE)
    blocks.extend(render_watch(mapped, marker) for mapped in watches)
    if stubs:
        lines = ['# Not mapped']
        for number, reason, item in stubs:
            lines.append(f'# {marker} {number}: stub: {reason}')
            fields = [('name', item.name), ('version', item.version)]
            if marker == 'item':
                fields.append(('purl', item.purl))
                details = [f'{label} {comment(value)}' for label, value in fields
                           if isinstance(value, str)]
            else:
                fields.append(('source', item.source))
                details = [f'{label} {comment(value)}' for label, value in fields if value]
            if details:
                lines.append('#   ' + ', '.join(details))
        blocks.append('\n'.join(lines))
    return '\n\n'.join(blocks) + '\n'


def claim_watch(mapped, group, watches, winners, marker):
    try:
        load_document_text(render_watch(mapped, marker))
    except WatchlistError:
        return 'cannot be written as a watch'
    if group in winners:
        first = winners[group]
        if mapped.watch.version == first.watch.version:
            return f'same package and version as {marker} {first.line}'
        return f'another version of the package on {marker} {first.line}'
    watches.append(mapped)
    winners[group] = mapped
    return ''


def import_sbom(fmt, path, output):
    document = read_sbom(fmt, path)
    collection, version_key = ('components', 'version') if fmt == 'cyclonedx' else ('packages', 'versionInfo')
    watches, stubs, winners = [], [], {}
    count = 0
    for count, raw in enumerate(sbom_items(document, collection), 1):
        if count > MAX_ITEMS:
            raise failure('input exceeds 10000 items')
        purl, reason = locate_purl(fmt, raw)
        if not reason:
            try:
                mapped, group = map_sbom_item(fmt, count, purl, raw, version_key)
            except ValueError as error:
                if not error.args or type(error.args[0]) is not FixedDiagnostic:
                    raise
                reason = str(error)
            else:
                reason = claim_watch(mapped, group, watches, winners, 'item')
        if reason:
            stubs.append((count, reason, SBOMDetails(raw.get('name'), raw.get(version_key), purl)))
    has_rpm = any(kind == 'rpm' for kind, _ in winners)
    has_deb = any(reason == UNMAPPED_DEB for _, reason, _ in stubs)
    return publish_draft(render(fmt, watches, stubs, has_rpm, has_deb), watches, stubs, count, output)


def import_file(fmt, path, output):
    if fmt in SBOM_FORMATS:
        return import_sbom(fmt, path, output)
    watches, stubs, winners = [], [], {}
    continued = False
    count = 0
    for number, raw in enumerate(read_input(path), 1):
        line = raw.removesuffix('\r')
        content = line.lstrip(' \t')
        if not content or content.startswith('#'):
            continued = False
            continue
        count += 1
        if count > MAX_ITEMS:
            raise failure(f'input exceeds 10000 items at line {number}')
        if fmt == 'pip':
            item = pip_item(line, continued)
            continued = line.rstrip(' ').endswith('\\')
        else:
            item = tab_item(fmt, line)
        reason = item.reason
        if not reason:
            group = normalise_package_name(item.name)
            if fmt == 'pip':
                group = pypi_group(group)
            mapped = map_item(fmt, number, item, group)
            reason = claim_watch(mapped, group, watches, winners, 'line')
        if reason:
            stubs.append((number, reason, item))

    return publish_draft(render(fmt, watches, stubs), watches, stubs, count, output)


def publish_draft(draft, watches, stubs, count, output):
    try:
        loaded, accepts = load_document_text(draft)
    except WatchlistError:
        raise failure('draft validation failed') from None
    if loaded != tuple(m.watch for m in watches) or accepts or len(loaded) + len(stubs) != count:
        raise failure('draft validation failed')
    try:
        publish(output, lambda staging: staging.write_bytes(draft.encode('utf-8')))
    except OSError:
        raise failure('draft destination not writable') from None
    return f'items {count}, watches {len(watches)}, stubs {len(stubs)}'
