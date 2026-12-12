# script-purpose: Validate complete watch lists before replacing active watches.
# script-class: pipeline-tool
# script-trigger: Watch list loading and engine reloads.
# script-tests: tests/test_task1_b1.py, tests/test_task3_a.py, tests/test_task4_a.py, tests/test_t3a_owners.py
"""Validate complete watch lists before callers replace their active list.

Reads configuration or request inputs; returns validated values without persistent writes.
Library API with no process exit codes; invalid inputs raise exceptions.
"""

from dataclasses import dataclass
from datetime import date, datetime
import json
from pathlib import Path
import tomllib
import re
from string import hexdigits
import unicodedata

from cornicen.accept import Accept
from cornicen.diagnostics import FixedDiagnostic, file_error, toml_error

from cornicen.identity import (AliasMap, Identity, IDENTITY_IGNORABLES, _parse_identity,
                               is_placeholder, normalise_identity)
from cornicen.versions import Scheme, compare, parse_constraint


@dataclass(frozen=True)
class GitHubSelector:
    repository: str
    ecosystem: str
    package: str


@dataclass(frozen=True)
class OsvSelector:
    ecosystem: str
    package: str


@dataclass(frozen=True)
class PackageSelector:
    collection_url: str
    package_name: str


def normalise_collection_url(value):
    """Check and fold a collection identifier without parsing away delimiters."""
    if (not isinstance(value, str) or not 1 <= len(value) <= 500
            or not value.isascii() or not value.isprintable() or ' ' in value):
        return None
    scheme, separator, tail = value.partition('://')
    scheme = scheme.lower()
    if not separator or scheme not in ('http', 'https'):
        return None
    end = next((i for i, char in enumerate(tail) if char in '/?#'), len(tail))
    host, rest = tail[:end], tail[end:]
    for label in host.split('.'):
        if (not 1 <= len(label) <= 63 or label.startswith('-') or label.endswith('-')
                or not all(char.isalnum() or char == '-' for char in label)):
            return None
    if any(char == '%' and (i + 2 >= len(rest) or rest[i + 1] not in hexdigits
                           or rest[i + 2] not in hexdigits) for i, char in enumerate(rest)):
        return None
    if '?' not in rest and '#' not in rest:
        rest = rest.rstrip('/')
    return scheme + separator + host.lower() + rest


def normalise_package_name(value):
    if not isinstance(value, str):
        return ''
    value = ''.join(char for char in value if char not in IDENTITY_IGNORABLES)
    # NFC without adding a Unicode form name to the public word vocabulary.
    return ' '.join(unicodedata.normalize('NFKC'.replace('K', ''), value).casefold().split())


def package_key(entry):
    """Return the CNA's package tuple, or None if the entry has no package identity."""
    collection = entry.get('collectionURL')
    if isinstance(collection, str):
        collection = normalise_collection_url(collection.strip())
    name = normalise_package_name(entry.get('packageName'))
    return (collection, name) if isinstance(collection, str) and name else None


def _package_selectors(entries):
    if not isinstance(entries, list) or len(entries) > 20:
        raise ValueError(FixedDiagnostic('package must be an array of at most 20 selectors'))
    result = []
    for entry in entries:
        if not isinstance(entry, dict) or entry.keys() != {'collection_url', 'package_name'}:
            raise ValueError(FixedDiagnostic('package selector requires collection_url and package_name'))
        collection = normalise_collection_url(entry['collection_url'])
        if collection is None:
            raise ValueError(FixedDiagnostic('package collection_url is invalid'))
        name = entry['package_name']
        if (not isinstance(name, str) or not 1 <= len(name.strip()) <= 200
                or any(unicodedata.category(char) in ('Cc', 'Cf') for char in name)):
            raise ValueError(FixedDiagnostic('package package_name is invalid'))
        selector = PackageSelector(collection, normalise_package_name(name))
        if selector in result:
            raise ValueError(FixedDiagnostic('duplicate package selector'))
        result.append(selector)
    return tuple(result)


def _osv_selectors(entries):
    if not isinstance(entries, list) or len(entries) > 20:
        raise ValueError(FixedDiagnostic('osv must be an array of at most 20 selectors'))
    result = []
    for entry in entries:
        if not isinstance(entry, dict) or entry.keys() != {'ecosystem', 'package'}:
            raise ValueError(FixedDiagnostic('osv selector requires ecosystem and package'))
        ecosystem, package = entry['ecosystem'], entry['package']
        if (not isinstance(ecosystem, str) or not 1 <= len(ecosystem) <= 100
                or not re.fullmatch(r'[A-Za-z][A-Za-z0-9._ -]*(:[A-Za-z0-9._ -]+)*', ecosystem)):
            raise ValueError(FixedDiagnostic('osv ecosystem is invalid'))
        if (not isinstance(package, str) or not 1 <= len(package) <= 200
                or any(c.isspace() or c == '#' or unicodedata.category(c) in ('Cc', 'Cf') for c in package)):
            raise ValueError(FixedDiagnostic('osv package is invalid'))
        selector = OsvSelector(ecosystem, package)
        if selector in result:
            raise ValueError(FixedDiagnostic('duplicate osv selector'))
        result.append(selector)
    return tuple(result)


_REPOSITORY = r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?/[A-Za-z0-9_.-]{1,100}'
_ECOSYSTEMS = frozenset('actions composer erlang go maven npm nuget other pip pub rubygems rust swift'.split())


def _github_selectors(entries):
    if not isinstance(entries, list) or len(entries) > 20:
        raise ValueError(FixedDiagnostic('github must be an array of at most 20 selectors'))
    result = []
    for entry in entries:
        if not isinstance(entry, dict) or entry.keys() != {'repository', 'ecosystem', 'package'}:
            raise ValueError(FixedDiagnostic('github selector requires repository, ecosystem and package'))
        repository, ecosystem, package = (entry[k] for k in ('repository', 'ecosystem', 'package'))
        if (not isinstance(repository, str) or not re.fullmatch(_REPOSITORY, repository)
                or repository.split('/')[-1] in ('.', '..')):
            raise ValueError(FixedDiagnostic('github repository is invalid'))
        if not isinstance(ecosystem, str) or ecosystem not in _ECOSYSTEMS:
            raise ValueError(FixedDiagnostic('github ecosystem is invalid'))
        if (not isinstance(package, str) or not package or len(package) > 200
                or any(unicodedata.category(c) in ('Cc', 'Cf') for c in package)):
            raise ValueError(FixedDiagnostic('github package is invalid'))
        selector = GitHubSelector(repository.casefold(), ecosystem, package)
        if selector in result:
            raise ValueError(FixedDiagnostic('duplicate github selector'))
        result.append(selector)
    return tuple(result)


@dataclass(frozen=True)
class Watch:
    id: str
    name: str
    match: tuple[Identity, ...]
    product_only: tuple[str, ...]
    version: str
    scheme: Scheme
    eol: bool
    latest_release: str | None = None
    release_tag_prefix: str | None = None
    github: tuple[GitHubSelector, ...] = ()
    platform: tuple[str, str] | None = None
    osv: tuple[OsvSelector, ...] = ()
    package: tuple[PackageSelector, ...] = ()


def product_label(watch):
    if watch.match:
        return watch.match[0][1]
    if watch.product_only:
        return watch.product_only[0]
    return watch.package[0].package_name


class WatchlistError(Exception):
    def __init__(self, problems: list[str], public_problems=None):
        self.problems = problems
        self.public_problems = public_problems or problems
        super().__init__("; ".join(problems))


def package_only(watch):
    return bool(watch.package and not (watch.match or watch.product_only))


def validate_watch_transition(store, watches, *, previous=None):
    """Check package-only IDs against active or saved definitions and stored state."""
    candidates = [(number, watch.id) for number, watch in enumerate(watches, 1)
                  if package_only(watch)]
    if not candidates:
        return
    tables = set()
    if store is not None:
        # SQLite table names are case-insensitive.
        tables = {row[0].casefold() for row in store.connection.execute(
            'SELECT name FROM sqlite_master WHERE type = ?', ('table',))}
    if previous is None:
        saved = store.get_meta('applied_watches') if 'meta' in tables else None
        previous_only = {w['id']: bool(w.get('package') and not (w['match'] or w['product_only']))
                         for w in json.loads(saved or '[]')}
    else:
        previous_only = {w.id: package_only(w) for w in previous}

    # Older stores may not yet have all the watch-state tables.
    sources = dict.fromkeys(('pairs', 'events', 'delivery_coverage', 'coverage_inheritance',
                             'affected_latches', 'epss_crossings'), 'watch_id = :watch_id')
    sources['outbox'] = "json_extract(body_json,'$.watch_id')= :watch_id"
    sources['meta'] = ("k GLOB 'advisory_history:*' "
                       "AND json_extract(substr(k,18), '$[0]') = :watch_id")
    query = ' UNION ALL '.join(f'SELECT 1 FROM {table} WHERE {predicate}'
                              for table, predicate in sources.items() if table in tables)
    problems = []
    for number, watch_id in candidates:
        if previous_only.get(watch_id):
            continue
        if query and store.connection.execute(
                query + ' LIMIT 1', {'watch_id': watch_id}).fetchone() is not None:
            problems.append(FixedDiagnostic(f'watch entry {number}: package only watch requires a new id'))
    if problems:
        raise WatchlistError(problems)


def _validation_error(problems, public_problems=None):
    # Preserve provenance; a list or exception class cannot confer trust.
    public = problems if public_problems is None else public_problems
    return WatchlistError(problems, public)


def _fixed_reason(error):
    if error.args and type(error.args[0]) is FixedDiagnostic:
        return error.args[0]
    return FixedDiagnostic("invalid value")


WATCH_ID_PATTERN = r"[A-Za-z0-9._-]{1,64}"


def _string(entry: dict, key: str) -> str:
    value = entry.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(FixedDiagnostic(f"{key} must be a nonempty string"))
    return value.strip()


def validate_version(version, scheme, osv, *, point_only=False):
    # Opaque versions may contain spaces ("RomePI 1.0.0.G"); only operators make them a range.
    range_chars = r"[=<>!,~^]" if scheme == Scheme.OPAQUE else r"[=<>!,~^\s]"
    if scheme == Scheme.DEBIAN and osv:
        range_chars = r'[=<>!,^\s]'
    if re.search(range_chars, version):
        if point_only:
            raise ValueError(FixedDiagnostic("version constraint is invalid"))
        try:
            bounds = parse_constraint(version)
        except ValueError:
            raise ValueError(FixedDiagnostic("version constraint is invalid")) from None
        if scheme == Scheme.OPAQUE and any(op != "=" for op, _ in bounds):
            raise ValueError(FixedDiagnostic("opaque version does not support range operators"))
    else:
        bounds = (("=", version),)
    if any(compare(bound, bound, scheme) is None for _, bound in bounds):
        raise ValueError(FixedDiagnostic(f"version is invalid for {scheme.value}"))


def _watch(entry: dict) -> Watch:
    watch_id = _string(entry, "id")
    if not re.fullmatch(WATCH_ID_PATTERN, watch_id):
        raise ValueError(FixedDiagnostic("id must match [A-Za-z0-9._-]{1,64}"))
    name = _string(entry, "name")
    version = _string(entry, "version")
    try:
        scheme = Scheme(entry.get("scheme"))
    except (ValueError, TypeError):
        raise ValueError(FixedDiagnostic("scheme must be semver, dotted, debian, opaque or python")) from None
    osv = _osv_selectors(entry.get('osv', []))
    validate_version(version, scheme, osv)
    matches = entry.get("match", [])
    products = entry.get("product_only", [])
    if not isinstance(matches, list) or not isinstance(products, list):
        raise ValueError(FixedDiagnostic("match and product_only must be arrays"))
    identities = tuple(_parse_identity(value) for value in matches)
    if any(not isinstance(value, str) or is_placeholder(value) for value in products):
        raise ValueError(FixedDiagnostic("product_only must contain non-placeholder product strings"))
    platform = None
    if 'platform' in entry:
        value = entry['platform']
        if (not isinstance(value, dict) or value.keys() != {'vendor', 'product'}
                or any(not isinstance(v, str) or not v.strip() or is_placeholder(v)
                       for v in value.values()) or ':' in value['vendor']):
            raise ValueError(FixedDiagnostic("platform requires non-placeholder vendor and product strings"))
        platform = tuple(normalise_identity(value[k]) for k in ('vendor', 'product'))
    github = _github_selectors(entry.get('github', []))
    package = _package_selectors(entry.get('package', []))
    if not identities and not products and not package:
        raise ValueError(FixedDiagnostic("match, product_only or package must declare at least one identity"))
    if not identities and not products and (github or osv):
        raise ValueError(FixedDiagnostic('github and osv require match or product_only'))
    eol = entry.get("eol", False)
    if not isinstance(eol, bool):
        raise ValueError(FixedDiagnostic("eol must be a boolean"))
    latest = entry.get("latest_release")
    if "latest_release" in entry and (not isinstance(latest, str) or not re.fullmatch(
            r"github:[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?/[A-Za-z0-9_.-]{1,100}", latest)
            or latest.split("/")[-1] in (".", "..")):
        raise ValueError(FixedDiagnostic("latest_release is invalid"))
    prefix = entry.get("release_tag_prefix")
    if "release_tag_prefix" in entry and (not isinstance(prefix, str) or not prefix
            or len(prefix) > 100 or any(ord(c) < 33 or ord(c) > 126 for c in prefix)
            or latest is None):
        raise ValueError(FixedDiagnostic("release_tag_prefix is invalid"))
    return Watch(watch_id, name, identities, tuple(map(normalise_identity, products)),
                 version, scheme, eol, latest, prefix, github, platform, osv, package)


def load_document_text(text: str):
    try:
        document = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, RecursionError) as error:
        raise _validation_error([toml_error("watch list", error, text)]) from None
    problems = ["watch list: unknown table; expected watch or accept"
                for key in document if key not in {"watch", "accept"}]
    public_problems = [FixedDiagnostic("watch list: unknown table") for _ in problems]
    entries = document.get("watch", [])
    if not isinstance(entries, list):
        raise _validation_error(problems + ["watch must be an array of tables ([[watch]])"],
                             public_problems + [FixedDiagnostic("watch list: watch must be an array of tables")])
    watches, seen = [], set()
    for number, entry in enumerate(entries, 1):
        label = f"watch entry {number}"
        if isinstance(entry, dict):
            value = entry.get("id")
            if isinstance(value, str) and re.fullmatch(WATCH_ID_PATTERN, value):
                label += f" ({value})"
        try:
            if not isinstance(entry, dict):
                raise ValueError(FixedDiagnostic("entry must be a table"))
            unknown = entry.keys() - {"id", "name", "match", "product_only", "version", "scheme", "eol", "latest_release", "release_tag_prefix", "github", "platform", "osv", "package"}
            if unknown:
                problems.extend(f"{label}: unknown key" for key in sorted(unknown))
                public_problems.extend(FixedDiagnostic(f"watch entry {number}: unknown key") for _ in unknown)
                continue
            watch = _watch(entry)
            if watch.id.casefold() in seen:
                raise ValueError(FixedDiagnostic("duplicate id"))
            seen.add(watch.id.casefold())
            watches.append(watch)
        except ValueError as error:
            detail = _fixed_reason(error)
            problems.append(f"{label}: {detail}")
            public_problems.append(FixedDiagnostic(f"watch entry {number}: {detail}"))
    accepts, pairs = [], set()
    entries = document.get('accept', [])
    if not isinstance(entries, list):
        problems.append('accept entry 1: accept must be an array of tables ([[accept]])')
        public_problems.append(FixedDiagnostic('accept entry 1: accept must be an array of tables'))
        entries = []
    for number, entry in enumerate(entries, 1):
        values = entry if isinstance(entry, dict) else {}
        watch_label = values.get('watch')
        label = f"accept entry {number}"
        if isinstance(watch_label, str) and re.fullmatch(r'[A-Za-z0-9._-]{1,64}', watch_label):
            label += f" ({watch_label})"
        unknown = set()
        try:
            if not isinstance(entry, dict):
                raise ValueError(FixedDiagnostic('accept must be an array of tables ([[accept]])'))
            unknown = entry.keys() - {'cve', 'watch', 'reason', 'until', 'until_version_change', 'version'}
            if unknown:
                raise ValueError(FixedDiagnostic('unknown key'))
            cve, watch_id, reason = (_string(entry, key) for key in ('cve', 'watch', 'reason'))
            if not re.fullmatch(r'CVE-\d{4}-\d{4,}', cve, re.IGNORECASE | re.ASCII):
                raise ValueError(FixedDiagnostic('malformed CVE ID'))
            if not re.fullmatch(r'[A-Za-z0-9._-]{1,64}', watch_id):
                raise ValueError(FixedDiagnostic('malformed watch id'))
            if len(reason) > 200:
                raise ValueError(FixedDiagnostic('reason exceeds 200 characters'))
            version_change = entry.get('until_version_change', False)
            if type(version_change) is not bool:
                raise ValueError(FixedDiagnostic('until_version_change must be a boolean'))
            until = entry.get('until')
            if 'until' in entry:
                if isinstance(until, str):
                    if not re.fullmatch(r'\d{4}-\d{2}-\d{2}', until):
                        raise ValueError(FixedDiagnostic('until must be a date'))
                    try:
                        until = date.fromisoformat(until)
                    except ValueError:
                        raise ValueError(FixedDiagnostic('until must be a date')) from None
                if not isinstance(until, date) or isinstance(until, datetime):
                    raise ValueError(FixedDiagnostic('until must be a date'))
            if until is None and not version_change:
                raise ValueError(FixedDiagnostic('no lapse condition'))
            if 'version' in entry and not version_change:
                raise ValueError(FixedDiagnostic('version requires until_version_change = true'))
            version = _string(entry, 'version') if version_change else None
            pair = cve.upper(), watch_id.casefold()
            if pair in pairs:
                raise ValueError(FixedDiagnostic('duplicate cve/watch pair'))
            pairs.add(pair)
            accepts.append(Accept(cve.upper(), watch_id, reason, until, version_change, version, number))
        except ValueError as error:
            detail = _fixed_reason(error)
            problems.append(f'{label}: {detail}')
            public_problems.append(FixedDiagnostic(f'accept entry {number}: {detail}'))
    if problems:
        raise _validation_error(problems, public_problems)
    return tuple(watches), tuple(accepts)


def document_stamp(path: Path):
    try:
        stat = path.stat()
        return stat.st_mtime_ns, stat.st_size, stat.st_ino
    except OSError:
        return None


@dataclass(frozen=True)
class _ValidatedDocument:
    """In-memory handoff from the CLI's successful document load and bind."""

    path: Path
    stamp: tuple[int, int, int]
    watches: tuple[Watch, ...]
    accepts: tuple[Accept, ...]

    def matches(self, path, watches, accepts):
        return (self.stamp is not None and self.path == path and self.watches == watches
                and self.accepts == accepts and self.stamp == document_stamp(path))


def load_document(path: Path):
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        raise _validation_error([file_error("watch list", error)]) from None
    return load_document_text(text)


def load_watchlist_text(text: str) -> tuple[Watch, ...]:
    return load_document_text(text)[0]


def load_watchlist(path: Path) -> tuple[Watch, ...]:
    return load_document(path)[0]


def collisions(watches, aliases: AliasMap | None = None) -> list[str]:
    """Report overlapping exact, loose product and package claims."""
    watches = tuple(watches)
    reports = []
    for index, left in enumerate(watches):
        for right in watches[index + 1:]:
            left_ids = (set().union(*(aliases.expand(i) for i in left.match))
                        if aliases is not None else set(left.match))
            right_ids = (set().union(*(aliases.expand(i) for i in right.match))
                         if aliases is not None else set(right.match))
            exact = left_ids & right_ids
            loose = (set(left.product_only) & set(right.product_only)
                     | set(left.product_only) & {p for _, p in right_ids}
                     | set(right.product_only) & {p for _, p in left_ids})
            claims = sorted(f"{v}:{p}" for v, p in exact) + sorted(loose)
            packages = set(left.package) & set(right.package)
            claims.extend(f"package {url} {name}" for url, name in sorted(
                (selector.collection_url, selector.package_name) for selector in packages))
            if claims:
                reports.append(f"{left.id} and {right.id} claim {', '.join(claims)}")
    return reports
