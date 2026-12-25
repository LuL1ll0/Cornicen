"""Acceptance tests for fictional JSON package inventories."""

import builtins
from contextlib import ExitStack, chdir
from dataclasses import replace
import io
import json
import os
from pathlib import Path
import re
import tempfile
import tomllib
import unittest
from unittest.mock import Mock, patch

from cornicen import importer
from cornicen.applicability import matching_entries, resolve
from cornicen.identity import AliasMap
from cornicen.watchlist import WatchlistError, load_document_text
from tests.test_watch_import import cna, invoke
from tools.gen_vocabulary import generate


FIXTURES = Path(__file__).parent / 'fixtures' / 'watch_import_sbom'
FORMATS = ('cyclonedx', 'spdx')
MAVEN = ('https://repo.maven.apache.org/maven2', 'https://repo1.maven.org/maven2')
NPM = ('https://registry.npmjs.org', 'https://www.npmjs.com')
RPM = ('https://access.redhat.com/downloads/content/package-browser',
       'https://packages.fedoraproject.org')
HEADER = '# Draft watch list. Review before use.\n'
RPM_NOTE = '# The Red Hat and Fedora package origins are guesses.'
DEB_NOTE = '# Debian packages are not mapped. Hand-written upstream and Red Hat selectors can'
PRIVATE = 'FictionalPrivateMarker version package input'
PY = 'pkg:pypi/examplepkg@8.2.90'
VR = '8.2.90-7.example'


def cyclonedx(items=None, **fields):
    doc = dict(bomFormat='CycloneDX', specVersion='1.6', **fields)
    if items is not None:
        doc['components'] = items
    return doc


def spdx(items=None, **fields):
    doc = dict(spdxVersion='SPDX-2.3', **fields)
    if items is not None:
        doc['packages'] = items
    return doc


def ref(locator, **fields):
    return dict(referenceType='purl', referenceLocator=locator, **fields)


def markers(text):
    return sorted((int(number), 'watch' if result.startswith('watch ') else result)
                  for number, result in re.findall(r'^# item (\d+): (watch .+|stub: .+)$', text, re.M))


def document_bytes(value):
    if isinstance(value, bytes):
        return value
    return json.dumps(value).encode()


class WatchImportSBOMTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(dir='.')
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).absolute()
        self.input = self.root / 'fictional-input'
        self.output = self.root / 'fictional-draft'

    def run_import(self, fmt):
        return invoke('watch', 'import', '--format', fmt, '--out', self.output, self.input)

    def draft(self, fmt, value, counts):
        self.input.write_bytes(document_bytes(value))
        self.assertEqual(self.run_import(fmt), (0, counts + '\n', ''))
        draft = self.output.read_bytes()
        self.output.unlink()
        return draft.decode()

    def assert_import_fails(self, fmt, value, reason):
        if value is not None:
            self.input.write_bytes(document_bytes(value))
        self.assert_failure(fmt, reason)
        self.assertEqual(set(self.root.iterdir()), {self.input} if self.input.exists() else set())

    def assert_failure(self, fmt, reason):
        self.assertEqual(self.run_import(fmt), (1, f'command failed: ValueError: {reason}\n', ''))

    def test_versionless_npm_scope_is_not_a_version_delimiter(self):
        text = self.draft('cyclonedx', cyclonedx([
            dict(purl='pkg:npm/@scope/relay'), dict(purl='pkg:npm/%40scope/relay'),
            dict(purl='pkg:npm/@scope/relay@1.0.0'),
        ]), 'items 3, watches 1, stubs 2')
        self.assertEqual(markers(text), [(1, 'stub: no version'), (2, 'stub: no version'), (3, 'watch')])

    def test_uppercase_purl_scheme_keeps_first_pin(self):
        text = self.draft('cyclonedx', cyclonedx([
            dict(purl='PKG:npm/atlas@1.0.0'), dict(purl='pkg:npm/atlas@2.0.0'),
        ]), 'items 2, watches 1, stubs 1')
        watches, _ = load_document_text(text)
        self.assertEqual([(watch.name, watch.version) for watch in watches], [('atlas', '1.0.0')])

    def test_sb_1_golden_files(self):
        expected = {
            'cyclonedx': [
                (1, 'watch'), (2, 'stub: no purl'), (3, 'watch'), (4, 'watch'), (5, 'watch'),
                (6, 'stub: Debian packages are not mapped'), (7, 'stub: purl type not mapped: fable'),
                (8, 'stub: purl not valid'), (9, 'stub: qualifier or subpath not supported'),
                (10, 'stub: no version'), (11, 'stub: version field not valid'),
                (12, 'stub: purl and version disagree'), (13, 'stub: name not in the supported form'),
                (14, 'stub: version not in the supported form'), (15, 'stub: cannot be written as a watch'),
                (16, 'stub: same package and version as item 1'),
                (17, 'stub: another version of the package on item 1'),
            ],
            'spdx': [
                (1, 'stub: no purl'), (2, 'watch'), (3, 'watch'), (4, 'watch'), (5, 'watch'),
                (6, 'stub: Debian packages are not mapped'), (7, 'stub: purl type not mapped: fable'),
                (8, 'stub: purl not valid'), (9, 'stub: qualifier or subpath not supported'),
                (10, 'stub: no version'), (11, 'stub: more than one purl'),
                (12, 'stub: version field not valid'), (13, 'stub: purl and version disagree'),
                (14, 'stub: name not in the supported form'), (15, 'stub: version not in the supported form'),
                (16, 'stub: cannot be written as a watch'), (17, 'stub: same package and version as item 2'),
                (18, 'stub: another version of the package on item 2'),
            ],
        }
        for fmt, count in [('cyclonedx', 17), ('spdx', 18)]:
            with self.subTest(fmt=fmt):
                text = self.draft(fmt, (FIXTURES / f'{fmt}.json').read_bytes(),
                                  f'items {count}, watches 4, stubs {count - 4}')
                self.assertEqual(text.encode(), (FIXTURES / f'{fmt}.toml').read_bytes())
                self.assertEqual(markers(text), expected[fmt])
                doc = tomllib.loads(text)
                self.assertEqual(set(doc), {'watch'})
                for watch in doc['watch']:
                    self.assertEqual(set(watch), {'id', 'name', 'version', 'scheme', 'package'})

    def test_sb_2_reader_failures(self):
        marker = json.dumps(PRIVATE).encode()
        cases = [
            (b'{"example":' + marker + b',"example":false}', 'input has a duplicate JSON key'),
            (b'{"ignored":{"example":' + marker + b',"example":false}}', 'input has a duplicate JSON key'),
            *[(b'{"ignored":[' + marker + b',' + token + b']}',
               'input has a non-finite number') for token in (b'NaN', b'Infinity', b'-Infinity')],
            (br'{"\ud800":' + marker + b'}', 'input has an unpaired surrogate'),
            (br'{"ignored":"\udfff",' + marker + b':null}', 'input has an unpaired surrogate'),
            (b'{"ignored":' + marker, 'input is not valid JSON'),
            (b'[' + marker + b']', 'input is not a CycloneDX document'),
            (b'[' * 100_000 + marker + b']' * 100_000, 'input nests too deeply'),
            (b'{"ignored":' + b'[' * 64 + marker + b']' * 64 + b'}', 'input nests too deeply'),
            (marker + b'\xff', 'input is not UTF-8'),
            (marker + b'\0', 'input contains NUL'),
            (b'{"bomFormat":"CycloneDX","specVersion":1.6,"ignored":' + marker + b'}',
             'unsupported CycloneDX version'),
        ]
        for index, (value, reason) in enumerate(cases):
            with self.subTest(case=index):
                self.assert_import_fails('cyclonedx', value, reason)
        self.assert_import_fails('spdx', b'[' + marker + b']', 'input is not an SPDX document')

    def test_sb_2_reader_accepts_bounded_depth_and_opaque_numbers(self):
        data = (b'\xef\xbb\xbf{"bomFormat":"CycloneDX","specVersion":"1.6", "ignored":'
                + b'[' * 63
                + br'"\ud83d\udcd6"' + b']' * 63
                + br',"numbers":[1e400,' + b'9' * 4301
                + br'],"components":[{"name":"fictional\u0000media"}]}')
        text = self.draft('cyclonedx', data, 'items 1, watches 0, stubs 1')
        self.assertEqual(markers(text), [(1, 'stub: no purl')])
        self.assertIn(r'#   name fictional\u0000media' + '\n', text)

    def test_sb_2_reader_uses_shared_number_marker(self):
        self.input.write_bytes(b'{"bomFormat":"CycloneDX","specVersion":"1.6",'
                               b'"integer":8,"float":8.25,"overflow":1e400}')
        document = importer.read_sbom('cyclonedx', self.input)
        for key in ('integer', 'float', 'overflow'):
            with self.subTest(key=key):
                self.assertIs(document[key], importer.NUMBER)

    def test_sb_2_byte_cap_and_bounded_read(self):
        cap = 16 * 1024 * 1024
        payload = document_bytes(cyclonedx(ignored=PRIVATE)).ljust(cap)
        mock_stream = Mock()
        mock_stream.read.side_effect = io.BytesIO(payload).read
        original = Path.open
        context = Mock()
        context.__enter__ = Mock(return_value=mock_stream)
        context.__exit__ = Mock(return_value=False)

        def open_input(path, *args, **kwargs):
            if path == self.input:
                self.assertEqual(args, ('rb',))
                return context
            return original(path, *args, **kwargs)

        with patch.object(Path, 'open', open_input):
            self.assertEqual(self.run_import('cyclonedx'), (0, 'items 0, watches 0, stubs 0\n', ''))
        mock_stream.read.assert_called_once_with(cap + 1)
        self.assertEqual(self.output.read_text(), HEADER)
        self.output.unlink()
        self.assert_import_fails('cyclonedx', payload + b' ', 'input exceeds 16 MiB')

    def test_sb_3_documents_and_collections(self):
        code, out, err = invoke('watch', 'import', '--help')
        self.assertEqual((code, err), (0, ''))
        self.assertIn('--format {pip,rpm,dpkg,cyclonedx,spdx}', ' '.join(out.split()))
        for version in ('1.4', '1.5', '1.6'):
            doc = cyclonedx()
            doc['specVersion'] = version
            self.assertEqual(self.draft('cyclonedx', doc, 'items 0, watches 0, stubs 0'), HEADER)
        doc = cyclonedx()
        doc['bomFormat'] = PRIVATE
        self.assert_import_fails('cyclonedx', doc, 'input is not a CycloneDX document')
        for fmt, factory, key, collection, versions, reason in (
            ('cyclonedx', cyclonedx, 'specVersion', 'components', ('1.3', '2.0'), 'unsupported CycloneDX version'),
            ('spdx', spdx, 'spdxVersion', 'packages', ('SPDX-2.2', 'SPDX-3.0'), 'unsupported SPDX version'),
        ):
            self.assertEqual(self.draft(fmt, factory(), 'items 0, watches 0, stubs 0'), HEADER)
            self.assertEqual(self.draft(fmt, factory([]), 'items 0, watches 0, stubs 0'), HEADER)
            for version in versions:
                doc = factory(ignored=PRIVATE)
                doc[key] = version
                self.assert_import_fails(fmt, doc, reason)
            for bad in (None, False, {}, [{}, PRIVATE]):
                self.assert_import_fails(fmt, factory(**{collection: bad}, ignored=PRIVATE),
                          f'{collection} not a list of objects')
        for bad in ({}, [PRIVATE]):
            self.assert_import_fails('cyclonedx', cyclonedx([dict(components=[dict(components=bad)])], ignored=PRIVATE),
                      'components not a list of objects')

    def test_sb_3_depth_first_numbering_and_item_cap(self):
        component = dict(name=PRIVATE)
        for _ in range(30):
            component = dict(components=[component])
        text = self.draft('cyclonedx', cyclonedx([component]), 'items 31, watches 0, stubs 31')
        self.assertEqual(markers(text), [(n, 'stub: no purl') for n in range(1, 32)])
        self.assert_import_fails('cyclonedx', cyclonedx([dict(components=[component])]), 'input nests too deeply')
        text = self.draft('cyclonedx', cyclonedx([dict(components=[dict(purl=PY)]),
                                                dict(name='fictional-sibling')]),
                          'items 3, watches 1, stubs 2')
        self.assertEqual(markers(text), [(1, 'stub: no purl'), (2, 'watch'), (3, 'stub: no purl')])
        roots = [dict(name=PRIVATE)] * 10_000
        self.draft('cyclonedx', cyclonedx(roots), 'items 10000, watches 0, stubs 10000')
        roots[-1] = dict(components=[{}])
        self.assert_import_fails('cyclonedx', cyclonedx(roots), 'input exceeds 10000 items')

    def test_sb_4_purl_parser(self):
        for raw, expected in [
            ('pkg:npm/@fictional/fable@8.2.90+fictional',
             ('npm', ('@fictional',), 'fable', '8.2.90+fictional', {}, False)),
            ('pkg:npm/%40example/fable@4.0.0-example', ('npm', ('@example',), 'fable', '4.0.0-example', {}, False)),
            ('pkg:npm/%2540example/fable@8.2.90', ('npm', ('%40example',), 'fable', '8.2.90', {}, False)),
            ('pkg:pypi/fictional%2Fmedia@8.2.90', ('pypi', (), 'fictional/media', '8.2.90', {}, False)),
            ('pkg:NPM/fable@4.0.0+example#', ('npm', (), 'fable', '4.0.0+example', {}, True)),
            ('pkg:/pypi//examplepkg/@8.2.90', ('pypi', (), 'examplepkg', '8.2.90', {}, False)),
            ('pkg:pypi/examplepkg@', ('pypi', (), 'examplepkg', '', {}, False)),
            ('pkg:rpm/example/examplepkg@8.2.90-7?epoch=%30&upstream=fable%2Bexample',
             ('rpm', ('example',), 'examplepkg', '8.2.90-7', {'epoch': '0', 'upstream': 'fable+example'}, False)),
        ]:
            with self.subTest(raw=raw):
                self.assertEqual(importer.parse_purl(raw), expected)
        for raw in (
            'pkg:pypi/examplepkg%G1@8.2.90', 'pkg:pypi/examplepkg@8.2.%FF',
            'pkg:pypi/examplepkg%00@8.2.90', 'pkg:pypi/examplepkg%7F@8.2.90',
            'pkg:pypi/@8.2.90', 'pypi/examplepkg@8.2.90', 'pkg:pypi/examplepkg@8.2.90?',
            'pkg:rpm/fable@8.2.90-7?RePoSiToRy_Url=example',
            'pkg:rpm/fable@8.2.90-7?ep%6Fch=0', 'pkg:rpm/fable@8.2.90-7?époch=0',
            'pkg:rpm/fable@8.2.90-7?arch=example&arch=fable',
        ):
            with self.subTest(raw=raw), self.assertRaisesRegex(ValueError, '^purl not valid$'):
                importer.parse_purl(raw)

    def test_sb_5_mapping_and_matching(self):
        py_roots = ('https://pypi.python.org', 'https://pypi.org',
                    'https://pypi.org/project/Fictional_Media',
                    'https://pypi.org/project/fictional_media',
                    'https://pypi.org/project/fictional-media')
        specs = [
            ('pkg:pypi/Fictional_Media@8.2.90', 'Fictional_Media', '8.2.90', 'dotted',
             {(url, name) for url in py_roots for name in ('fictional_media', 'fictional-media')}),
            (f'pkg:rpm/example/fictional-media@{VR}?epoch=007', 'fictional-media', f'007:{VR}', 'opaque',
             {(url, 'fictional-media') for url in RPM}),
            ('pkg:maven/org.example/fable@8.2.90', 'org.example:fable', '8.2.90', 'dotted',
             {(url, 'org.example:fable') for url in MAVEN}),
            ('pkg:npm/%40scope/fable@4.0.0-example', '@scope/fable', '4.0.0-example', 'semver',
             {(url, '@scope/fable') for url in NPM}),
        ]
        text = self.draft('cyclonedx', cyclonedx([dict(purl=purl) for purl, *_ in specs]
                                                + [dict(purl='pkg:maven/org.Example/fable@8.2.90')]),
                          'items 5, watches 4, stubs 1')
        self.assertEqual(markers(text)[-1], (5, 'stub: same package and version as item 3'))
        watches, _ = load_document_text(text)
        py_watch, rpm_watch, maven_watch, npm_watch = watches
        aliases = AliasMap.load()

        def row(url, name, version, **fields):
            return dict(collectionURL=url, packageName=name,
                        versions=[dict(version=version, status='affected', **fields)])

        def check(watch, entry, tier, state):
            expected = (tier, [entry]) if tier else (None, [])
            self.assertEqual(matching_entries(cna(entry), watch, aliases, packages=True), expected)
            result = resolve(cna(entry), None, watch, aliases, packages=True)
            if state is None:
                self.assertIsNone(result)
            else:
                self.assertEqual(result.state.value, state)

        for (_, name, version, scheme, selectors), watch in zip(specs, watches, strict=True):
            with self.subTest(name=name):
                self.assertEqual((watch.name, watch.version, watch.scheme.value), (name, version, scheme))
                self.assertEqual({(s.collection_url, s.package_name) for s in watch.package}, selectors)
                for url, package in selectors:
                    check(watch, row(url, package, version), 'package', 'affected')

        for watch, url, name in [
            (maven_watch, MAVEN[0], 'org.example/fable'),
            (maven_watch, MAVEN[0] + '/org/example', 'org.example:fable'),
            (npm_watch, NPM[0], '%40scope/fable'),
            (npm_watch, NPM[0] + '/@scope/fable', '@scope/fable'),
        ]:
            check(watch, row(url, name, watch.version), None, None)
        check(maven_watch, row(MAVEN[0], 'org.Example:fable', '8.2.90'), 'package', 'affected')
        check(maven_watch, row(MAVEN[0], 'org.example:fable', '8.2.90', versionType='maven'),
              'package', 'unknown')
        scoped = row(py_roots[0], 'fictional-media', '8.2.90')
        scoped.update(vendor='Fictional Vendor', product='Fictional Product')
        check(py_watch, scoped, 'package_scoped', 'unknown')
        rpm_text = self.draft('rpm', f'fictional-media\t007:{VR}\n'.encode(), 'items 1, watches 1, stubs 0')
        (text_watch,), _ = load_document_text(rpm_text)
        self.assertNotEqual(text_watch.id, rpm_watch.id)
        self.assertEqual(replace(text_watch, id=rpm_watch.id), rpm_watch)

    def test_sb_5_unscoped_npm_mapping(self):
        doc = cyclonedx([dict(purl='pkg:npm/fable@v8.2.90')])
        text = self.draft('cyclonedx', doc, 'items 1, watches 1, stubs 0')
        (watch,), _ = load_document_text(text)
        self.assertEqual((watch.name, watch.version, watch.scheme.value), ('fable', 'v8.2.90', 'semver'))
        self.assertEqual({(s.collection_url, s.package_name) for s in watch.package},
                         {(url, 'fable') for url in NPM})

    def test_sb_6_spdx_refs(self):
        other = 'pkg:pypi/examplepkg@8.2.91'
        cpe = dict(referenceType='cpe23Type', referenceLocator='cpe:2.3:a:fictional:fable:8.2.90:*:*:*:*:*:*:*')
        for refs, disposition, detail in [
            ([], 'stub: no purl', ''),
            ([ref(PY)], 'watch', None),
            ([ref(PY), ref(PY)], 'watch', None),
            ([ref(PY), ref(other)], 'stub: more than one purl', ''),
            ([ref(PY), ref(PY.replace('pypi', 'PYPI'))], 'stub: more than one purl', ''),
            ([ref(PY, referenceCategory='fictional-category'), cpe], 'watch', None),
            ([cpe], 'stub: no purl', ''),
            (None, 'stub: no purl', ''),
            ([None], 'stub: no purl', ''),
            ([ref([], referenceCategory=[])], 'stub: purl not valid', ''),
            ([ref(None), ref(PY), ref(other)], 'stub: purl not valid', ''),
            ([ref(PY), ref(other), ref(None)], 'stub: purl not valid', ''),
        ]:
            with self.subTest(refs=refs):
                watched = int(disposition == 'watch')
                text = self.draft('spdx', spdx([dict(name='fictional-media', externalRefs=refs)]),
                                  f'items 1, watches {watched}, stubs {1 - watched}')
                self.assertEqual(markers(text), [(1, disposition)])
                if detail is not None:
                    self.assertEqual(text.splitlines()[-1], '#   name fictional-media' + detail)

    def test_sb_7_precedence_and_mapping_grammars(self):
        bad_name = 'name not in the supported form'
        bad_version = 'version not in the supported form'
        unsupported = 'qualifier or subpath not supported'
        for purl, fields, reason in [
            (None, {'versionInfo': False}, 'no purl'),
            ('pkg:fable/examplepkg%ZZ?example=fable', {'versionInfo': False}, 'purl not valid'),
            ('pkg:fable/examplepkg?example=fable', {'versionInfo': False}, unsupported),
            ('pkg:fable/examplepkg', {'versionInfo': False}, 'no version'),
            ('pkg:pypi/examplepkg', {'versionInfo': '8.2.90'}, 'no version'),
            ('pkg:fable/examplepkg@8.2.90', {'versionInfo': False}, 'version field not valid'),
            ('pkg:fable/examplepkg@8.2.90', {'versionInfo': '8.2.91'}, 'purl and version disagree'),
            ('pkg:pypi/-fictional@4.0.0-example', {}, bad_name),
            ('pkg:pypi/example/examplepkg@8.2.90', {}, bad_name),
            ('pkg:pypi/examplepkg@4.0.0-example', {}, bad_version),
            ('pkg:rpm/example/fictional%20media@8.2.90', {}, bad_name),
            ('pkg:rpm/fictional-media@8.2.90', {}, bad_version),
            (f'pkg:rpm/fictional-media@{VR}?epoch=fable', {}, bad_version),
            ('pkg:maven/fable@4.0.0-example', {}, bad_name),
            ('pkg:maven/example%2Fgroup/fable@8.2.90', {}, bad_name),
            ('pkg:maven/example.group/fable@4.0.0-example', {}, bad_version),
            ('pkg:npm/%40-example/fable@8.2.90', {}, bad_name),
            ('pkg:npm/%40example/-fable@8.2.90', {}, bad_name),
            ('pkg:npm/example/fable@4.0.0-example', {}, bad_name),
            ('pkg:npm/fable@8.2.90-example+fictional%20media', {}, bad_version),
            (PY + '?repository_url=https%3A%2F%2Fexample.invalid%2Ffable', {}, unsupported),
            (PY + '?repository_url=', {}, unsupported),
            (PY + '?download_url=https%3A%2F%2Fexample.invalid%2Ffable', {}, unsupported),
            ('pkg:maven/example.group/fable@8.2.90?classifier=sources', {}, unsupported),
            ('pkg:maven/example.group/fable@8.2.90?type=pom', {}, unsupported),
            ('pkg:maven/example.group/fable@8.2.90?type=jar', {}, ''),
            ('pkg:npm/fable@4.0.0-example?arch=noarch', {}, unsupported),
            ('pkg:deb/debian/fable@8.2.90?arch=amd64', {}, unsupported),
            (f'pkg:rpm/fable@{VR}?epoch=0&epoch=007', {}, 'purl not valid'),
            (f'pkg:rpm/fable@{VR}?upstream=fable%G1', {}, 'purl not valid'),
            (PY + '#', {}, unsupported),
            (f'pkg:rpm/fable@{VR}?epoch=007', {'versionInfo': VR}, ''),
            (f'pkg:rpm/fable@{VR}?epoch=007', {'versionInfo': f'007:{VR}'}, ''),
        ]:
            with self.subTest(purl=purl, fields=fields):
                if purl is not None:
                    fields = dict(fields, externalRefs=[ref(purl)])
                text = self.draft('spdx', spdx([fields]), f'items 1, watches {int(not reason)}, stubs {int(bool(reason))}')
                self.assertEqual(markers(text), [(1, f'stub: {reason}' if reason else 'watch')])
                self.assertNotIn(DEB_NOTE, text)
        text = self.draft('cyclonedx', cyclonedx([dict(purl=[]), dict(purl=PY, version=None)]),
                          'items 2, watches 0, stubs 2')
        self.assertEqual(markers(text), [(1, 'stub: purl not valid'), (2, 'stub: version field not valid')])

    def test_sb_7_rpm_qualifiers_and_epoch_spelling(self):
        base = f'pkg:rpm/fictional-media@{VR}'
        text = self.draft('cyclonedx', cyclonedx([dict(purl=base + qualifiers) for qualifiers in (
            '?epoch=%30&arch=example&distro=fictional&upstream=fable', '?epoch=007', '?epoch=0',
        )]), 'items 3, watches 1, stubs 2')
        self.assertEqual(markers(text), [(1, 'watch'), (2, 'stub: another version of the package on item 1'),
                                         (3, 'stub: same package and version as item 1')])
        (watch,), _ = load_document_text(text)
        self.assertEqual(watch.version, f'0:{VR}')
        self.assertEqual({(s.collection_url, s.package_name) for s in watch.package},
                         {(url, 'fictional-media') for url in RPM})
        plain = self.draft('cyclonedx', cyclonedx([dict(purl=base), dict(purl=base + '?epoch=007')]),
                           'items 2, watches 1, stubs 1')
        (watch,), _ = load_document_text(plain)
        self.assertEqual(watch.version, f'(none):{VR}')

    def test_sb_8_accounting_and_ids(self):
        group = 'example.group' + 'x' * 147
        artifact = 'fictional' + 'x' * 30
        self.assertEqual(len(group + ':' + artifact), 200)
        py_long = 'fictional' + '_' * 195 + 'media'
        items = [
            dict(purl=f'pkg:maven/{group}/{artifact}x@8.2.90'),
            dict(purl=f'pkg:pypi/{py_long}@8.2.90'),
            dict(purl='pkg:pypi/fictional-media@8.2.90'),
            dict(purl=f'pkg:rpm/example/fable@{VR}'),
            dict(purl=f'pkg:rpm/fictional/fable@{VR}'),
            *[{}] * 9_994,
            dict(purl=f'pkg:maven/{group}/{artifact}@8.2.90'),
        ]
        text = self.draft('cyclonedx', cyclonedx(items), 'items 10000, watches 3, stubs 9997')
        self.assertEqual(markers(text), [
            (1, 'stub: cannot be written as a watch'), (2, 'stub: cannot be written as a watch'),
            (3, 'watch'), (4, 'watch'), (5, 'stub: same package and version as item 4'),
            *((n, 'stub: no purl') for n in range(6, 10_000)), (10_000, 'watch'),
        ])
        watches, _ = load_document_text(text)
        expected_id = 'cyclonedx-10000-example.group' + 'x' * 35
        self.assertEqual(len(expected_id), 64)
        self.assertEqual(watches[-1].id, expected_id)
        self.assertEqual(watches[-1].name, group + ':' + artifact)
        self.assertEqual(watches[0].name, 'fictional-media')
        self.assertEqual({s.collection_url for s in watches[1].package}, set(RPM))

    def test_sb_9_messages_and_cpe_exclusion(self):
        self.input = self.root / PRIVATE
        self.output = self.root / 'FictionalDraftMarker version package input'
        self.assert_import_fails('cyclonedx', None, 'input file not readable')
        cpe_name = 'cpe:2.3:a:fictional:fable:8.2.90:*:*:*:*:*:*:*'
        cpe_field = 'cpe:2.3:a:fictional:fictional-media:8.2.90:*:*:*:*:*:*:*'
        doc = cyclonedx([
            dict(name=cpe_name, cpe=cpe_field),
            dict(name=PRIVATE + '\n\\example', version=PRIVATE, purl=PRIVATE),
            dict(name=PRIVATE, purl='pkg:fictionalprivatemarker/examplepkg@8.2.90'),
        ])
        text = self.draft('cyclonedx', doc, 'items 3, watches 0, stubs 3')
        self.assertEqual(text.count(cpe_name), 1)
        self.assertIn('#   name ' + cpe_name + '\n', text)
        self.assertNotIn(cpe_field, text)
        self.assertIn('#   name ' + PRIVATE + r'\u000A\u005Cexample, version ' + PRIVATE + ', purl ' + PRIVATE, text)
        self.assertIn('stub: purl type not mapped: fictionalprivatemarker\n', text)
        self.input.write_bytes(document_bytes(doc))
        self.output.write_bytes(b'fictional-existing')
        self.assert_failure('cyclonedx', 'draft destination not writable')
        self.assertEqual(self.output.read_bytes(), b'fictional-existing')
        self.assertEqual(set(self.root.iterdir()), {self.input, self.output})
        self.output.unlink()
        self.output = self.root / 'fictional-missing-parent' / self.output.name
        self.assert_import_fails('cyclonedx', doc, 'draft destination not writable')
        self.output = self.root / 'fictional-draft'
        text = self.draft('spdx', spdx([dict(externalRefs=[dict(referenceType='cpe23Type',
                                                              referenceLocator=cpe_field)])]),
                          'items 1, watches 0, stubs 1')
        self.assertEqual(text, HEADER + '\n# Not mapped\n# item 1: stub: no purl\n')
        with patch.object(importer, 'render', return_value='['):
            self.assert_import_fails('cyclonedx', doc, 'draft validation failed')

    def test_sb_10_header_predicates(self):
        good_rpm = dict(purl=f'pkg:rpm/fictional-media@{VR}')
        good_deb = dict(purl='pkg:deb/example/fable@8.2.90')
        text = self.draft('cyclonedx', cyclonedx([good_rpm, good_deb]), 'items 2, watches 1, stubs 1')
        self.assertEqual(text.count(RPM_NOTE), 1)
        self.assertEqual(text.count(DEB_NOTE), 1)
        bad_deb = dict(purl=good_deb['purl'] + '#example')
        original = importer.load_document_text

        def reject_rpm(text):
            if 'version = "(none):8.2.90-7.example"' in text:
                raise WatchlistError('fictional failure')
            return original(text)

        with patch.object(importer, 'load_document_text', side_effect=reject_rpm):
            text = self.draft('cyclonedx', cyclonedx([good_rpm, bad_deb]), 'items 2, watches 0, stubs 2')
        self.assertEqual(markers(text), [(1, 'stub: cannot be written as a watch'),
                                         (2, 'stub: qualifier or subpath not supported')])
        self.assertNotIn(RPM_NOTE, text)
        self.assertNotIn(DEB_NOTE, text)

    def test_sb_10_validation_guard(self):
        doc = cyclonedx([dict(purl=PY, name=PRIVATE)])
        render = importer.render
        accept = ('\n[[accept]]\ncve="CVE-2099-9999"\nwatch="cyclonedx-00001-examplepkg"\n'
                  'reason="fictional reason"\nuntil=2099-01-01\n')
        for corrupt in (lambda s: '', lambda s: s + accept, lambda s: s + '[',
                        lambda s: s.replace('8.2.90', '8.2.91')):
            with patch.object(importer, 'render', side_effect=lambda *args: corrupt(render(*args))):
                self.assert_import_fails('cyclonedx', doc, 'draft validation failed')
        with patch.object(importer, 'load_document_text', side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                importer.import_file('cyclonedx', self.input, self.output)
        self.assertFalse(self.output.exists())

    def test_sb_10_validation_guard_rejects_wrong_item_count(self):
        doc = cyclonedx([dict(purl=PY)])
        publish_draft = importer.publish_draft

        def wrong_count(draft, watches, stubs, count, output):
            return publish_draft(draft, watches, stubs, count + 1, output)

        with patch.object(importer, 'publish_draft', side_effect=wrong_count):
            self.assert_import_fails('cyclonedx', doc, 'draft validation failed')

    def test_sb_10_isolation(self):
        (self.root / 'fictional-unrelated').write_text('examplepkg==8.2.90')
        for fmt in FORMATS:
            self.input.write_bytes((FIXTURES / f'{fmt}.json').read_bytes())
            opened = set()

            def trace(original):
                def track(path, *args, **kwargs):
                    opened.add(Path(path).absolute())
                    return original(path, *args, **kwargs)
                return track

            with chdir(self.root), ExitStack() as stack:
                for target in ('cornicen.cli.load_config', 'cornicen.cli.Store',
                               'urllib.request.urlopen', 'socket.socket', 'socket.getaddrinfo',
                               'subprocess.Popen', 'os.system', 'sqlite3.connect'):
                    stack.enter_context(patch(target, side_effect=AssertionError(target)))
                for module in (builtins, io, os):
                    stack.enter_context(patch.object(module, 'open', trace(module.open)))
                link = stack.enter_context(patch('cornicen.maintenance.os.link', wraps=os.link))
                code, counts, err = self.run_import(fmt)
            self.assertEqual((code, err), (0, ''), counts)
            staging, destination = link.call_args.args
            self.assertEqual(destination, self.output)
            self.assertEqual(staging.parent, self.root)
            self.assertTrue(staging.name.endswith('.staging'))
            self.assertEqual(opened, {self.input, staging})
            self.output.unlink()

    def test_sb_11_legacy_goldens_and_vocabulary(self):
        legacy = FIXTURES.parent / 'watch_import'
        for label in ('pip', 'rpm', 'dpkg', 'mixed'):
            self.input.write_bytes((legacy / f'{label}.txt').read_bytes())
            code, _, err = self.run_import('pip' if label == 'mixed' else label)
            self.assertEqual((code, err), (0, ''))
            self.assertEqual(self.output.read_bytes(), (legacy / f'{label}.toml').read_bytes())
            self.output.unlink()
        self.assertEqual(generate().encode(), Path('src/cornicen/vocabulary.py').read_bytes())
