"""Draft package-only watches from one operator-supplied package inventory."""

from dataclasses import dataclass
import json
from pathlib import Path
import re

from cornicen.diagnostics import FixedDiagnostic
from cornicen.maintenance import publish
from cornicen.versions import compare, Scheme
from cornicen.watchlist import (load_document_text, normalise_package_name, PackageSelector,
                                Watch, WatchlistError)


COMMAND = 'import'
MAX_BYTES = 2 * 1024 * 1024
MAX_ITEMS = 10_000
PYPI = ('https://pypi.python.org', 'https://pypi.org')
RPM = ('https://access.redhat.com/downloads/content/package-browser',
       'https://packages.fedoraproject.org')
BAD_VERSION = 'version not in the supported form'
DPKG_NOTE = (
    '# In snapshot cve_2026-11-03_2000Z, 2 of 418,606 records name a Debian package URL.\n'
    '# Debian packages are not mapped. Hand-written upstream and Red Hat selectors can\n'
    '# produce false positives for backported fixes. Consider an osv selector for Debian.'
)
# Escape Unicode Bidi_Control, line/paragraph separators, controls and literal backslashes.
_UNSAFE = re.compile(r'[\x00-\x1f\x7f-\x9f\ud800-\udfff\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069\\]')


def register(commands):
    parser = commands.add_parser(COMMAND, help='draft a watch list from a package list')
    parser.add_argument('--format', choices=('pip', 'rpm', 'dpkg'), required=True)
    parser.add_argument('--out', type=Path, required=True, metavar='DRAFT')
    parser.add_argument('input', type=Path, metavar='INPUT')


def failure(reason):
    return ValueError(FixedDiagnostic(reason))


def read_input(path):
    try:
        with path.open('rb') as stream:
            data = stream.read(MAX_BYTES + 1)
    except OSError:
        raise failure('input file not readable') from None
    if len(data) > MAX_BYTES:
        raise failure('input exceeds 2 MiB')
    try:
        text = data.removeprefix(b'\xef\xbb\xbf').decode('utf-8')
    except UnicodeDecodeError:
        raise failure('input is not UTF-8') from None
    if '\0' in text:
        raise failure('input contains NUL')
    return text.removesuffix('\n').split('\n')


@dataclass(frozen=True)
class Item:
    name: str
    version: str = ''
    reason: str = ''
    source: str = ''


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
    return Item(fields[0], fields[-1], 'Debian packages are not mapped' if valid
                else 'not the documented dpkg format', fields[1] if len(fields) == 3 else '')


@dataclass(frozen=True)
class Mapped:
    line: int
    watch: Watch
    # Preserve the winner's package spelling in TOML, and the loader's in Watch.
    selectors: tuple[PackageSelector, ...]


def map_item(fmt, number, item, group):
    name = item.name
    if fmt == 'pip':
        urls = (*PYPI, *(f'{PYPI[1]}/project/{part}' for part in (name, name.lower(), group)))
        names = (name, group)
        scheme = Scheme.DOTTED
    else:
        urls, names, scheme = RPM, (name,), Scheme.OPAQUE
    selectors = {}
    for url in urls:
        for spelling in names:
            key = PackageSelector(url, normalise_package_name(spelling))
            selectors.setdefault(key, PackageSelector(url, spelling))
    suffix = re.sub(r'[^A-Za-z0-9._-]', '', name)
    watch_id = f'{fmt}-{number:05d}' + ('-' + suffix if suffix else '')
    watch = Watch(watch_id[:64], name, (), (), item.version, scheme, False,
                  package=tuple(selectors))
    return Mapped(number, watch, tuple(selectors.values()))


def render_watch(mapped):
    watch = mapped.watch
    # The mapped grammar is ASCII. JSON quoting gives TOML basic strings for these values.
    quote = json.dumps
    lines = [f'# line {mapped.line}: watch {watch.id}', '[[watch]]',
             f'id = {quote(watch.id)}', f'name = {quote(watch.name)}',
             f'version = {quote(watch.version)}', f'scheme = {quote(watch.scheme.value)}']
    for selector in mapped.selectors:
        lines.extend(('[[watch.package]]', f'collection_url = {quote(selector.collection_url)}',
                      f'package_name = {quote(selector.package_name)}'))
    return '\n'.join(lines)


def comment(value):
    return _UNSAFE.sub(lambda m: f'\\u{ord(m[0]):04X}', value)


def render(fmt, watches, stubs):
    blocks = ['# Draft watch list. Review before use.']
    if fmt == 'rpm':
        blocks.append('# The Red Hat and Fedora package origins are guesses.')
    elif fmt == 'dpkg':
        blocks.append(DPKG_NOTE)
    blocks.extend(render_watch(mapped) for mapped in watches)
    if stubs:
        lines = ['# Not mapped']
        for number, reason, item in stubs:
            lines.append(f'# line {number}: stub: {reason}')
            details = [f'{label} {comment(value)}' for label, value in
                       (('name', item.name), ('version', item.version), ('source', item.source))
                       if value]
            if details:
                lines.append('#   ' + ', '.join(details))
        blocks.append('\n'.join(lines))
    return '\n\n'.join(blocks) + '\n'


def import_file(fmt, path, output):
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
                group = re.sub(r'[-_.]+', '-', group)
            mapped = map_item(fmt, number, item, group)
            try:
                load_document_text(render_watch(mapped))
            except WatchlistError:
                reason = 'cannot be written as a watch'
            else:
                if group in winners:
                    first = winners[group]
                    reason = (f'same package and version as line {first.line}'
                              if item.version == first.watch.version else
                              f'another version of the package on line {first.line}')
                else:
                    watches.append(mapped)
                    winners[group] = mapped
        if reason:
            stubs.append((number, reason, item))

    draft = render(fmt, watches, stubs)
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
