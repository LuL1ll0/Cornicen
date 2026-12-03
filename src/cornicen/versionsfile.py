"""script-purpose: Read installed versions and bind them to declared watches.
script-class: pipeline-tool
script-trigger: Versions file loading and inventory binding.
script-tests: tests/test_versionsfile.py

Reads local TOML and returns immutable inventory without persistent writes.
Library API with no process exit codes. Invalid input raises WatchlistError.
"""

from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
import os
from pathlib import Path
import re
import sqlite3
import stat
import tomllib
from types import MappingProxyType, SimpleNamespace

from cornicen.diagnostics import FixedDiagnostic
from cornicen.watchlist import WATCH_ID_PATTERN, Watch, WatchlistError, validate_version


VERSIONS_PATH = 'versions_path'
VERSIONS_STALE_DAYS = 'versions_stale_days'
INVALID_PATH = FixedDiagnostic('versions_path must be a nonempty string without NUL')
INVALID_STALE_DAYS = FixedDiagnostic('versions_stale_days must be an integer from 1 to 3650')
_MAX_BYTES = 1024 * 1024
_READ_ERROR = FixedDiagnostic('Cannot read versions file')
_FORMAT_ERROR = FixedDiagnostic('Invalid versions file')
_ENTRY_ERROR = 'Invalid versions file entry {}'
_INSTALLED = 'installed'
WATCH = 'watch'
_VERSION = 'version'
CONFIRMED = 'confirmed'
UNCONFIRMED = 'versions_unconfirmed'
UNCONFIRMED_LINE = 'version unconfirmed: {} (since {})'
COMMAND_FAILURE = 'command failed: {}'
REPORT_CURSORS_PROBE = 'SELECT 1 FROM cursors LIMIT 0'
_REPORT_CURSORS_MISSING = FixedDiagnostic('no such table: cursors')


def missing_cursors(error):
    # SQLite does not give missing relations a distinct extended result code.
    return isinstance(error, sqlite3.OperationalError) and error.args == (_REPORT_CURSORS_MISSING,)


def probe_report_cursors(connection):
    try:
        connection.execute(REPORT_CURSORS_PROBE)
    except sqlite3.OperationalError as error:
        if not missing_cursors(error):
            raise
        raise sqlite3.OperationalError(_REPORT_CURSORS_MISSING) from None


class ReportOutput:
    """Buffer report writes and state changes in their original order."""

    def __init__(self):
        self._operations = []
        self._writes = []

    def defer(self, operation):
        self._operations.append(operation)

    def stream(self, target):
        def write(text):
            self._writes.append((target, text))
            self.defer(lambda: target.write(text))
            return len(text)

        return SimpleNamespace(write=write)

    def flush(self):
        # Validate both streams before writing either or marking a notice sent.
        for target, text in self._writes:
            encoding = getattr(target, 'encoding', None)
            if encoding is not None:
                text.encode(encoding, getattr(target, 'errors', None) or 'strict')
        for operation in self._operations:
            operation()


@dataclass(frozen=True)
class InstalledVersion:
    watch_id: str
    version: str
    confirmed: datetime


@dataclass(frozen=True)
class ParsedVersions:
    entries: Mapping[str, InstalledVersion]


@dataclass(frozen=True)
class Binding:
    effective: tuple[Watch, ...]
    matched: Mapping[str, InstalledVersion]
    unknown: int


def read_versions(path: Path) -> bytes:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise WatchlistError([_READ_ERROR]) from None
            data = bytearray()
            while len(data) <= _MAX_BYTES:
                chunk = os.read(fd, _MAX_BYTES + 1 - len(data))
                if not chunk:
                    return bytes(data)
                data.extend(chunk)
            raise WatchlistError([_READ_ERROR]) from None
        finally:
            os.close(fd)
    except (OSError, ValueError):
        raise WatchlistError([_READ_ERROR]) from None


def _entry_error(number):
    return WatchlistError([FixedDiagnostic(_ENTRY_ERROR.format(number))])


def parse_versions(data: bytes) -> ParsedVersions:
    try:
        document = tomllib.loads(data.decode('utf-8'))
    except (ValueError, RecursionError, OverflowError):
        raise WatchlistError([_FORMAT_ERROR]) from None
    rows = document.get(_INSTALLED, [])
    if document.keys() - {_INSTALLED} or not isinstance(rows, list):
        raise WatchlistError([_FORMAT_ERROR]) from None
    entries = {}
    for number, row in enumerate(rows, 1):
        if not isinstance(row, dict) or row.keys() != {WATCH, _VERSION, CONFIRMED}:
            raise _entry_error(number) from None
        watch_id, version, confirmed = row[WATCH], row[_VERSION], row[CONFIRMED]
        if (not isinstance(watch_id, str) or not re.fullmatch(WATCH_ID_PATTERN, watch_id)
                or watch_id.casefold() in entries or not isinstance(version, str) or not version.strip()
                or not isinstance(confirmed, datetime) or confirmed.tzinfo is None):
            raise _entry_error(number) from None
        try:
            confirmed = confirmed.astimezone(UTC)
        except (ValueError, OverflowError):
            raise _entry_error(number) from None
        entries[watch_id.casefold()] = InstalledVersion(watch_id, version.strip(), confirmed)
    return ParsedVersions(MappingProxyType(entries))


def bind_versions(parsed: ParsedVersions, declared: tuple[Watch, ...]) -> Binding:
    watches = {watch.id.casefold(): watch for watch in declared}
    matched = {}
    for number, (key, entry) in enumerate(parsed.entries.items(), 1):
        watch = watches.get(key)
        if watch is None:
            continue
        try:
            validate_version(entry.version, watch.scheme, watch.osv, point_only=True)
        except (ValueError, OverflowError, RecursionError):
            raise _entry_error(number) from None
        matched[watch.id] = entry
    effective = tuple(replace(watch, version=matched[watch.id].version)
                      if watch.id in matched else watch for watch in declared)
    return Binding(effective, MappingProxyType(matched), len(parsed.entries) - len(matched))


def unconfirmed(binding: Binding, now: datetime, stale_days: int) -> tuple[str, ...]:
    age = timedelta(days=stale_days)
    return tuple(sorted(watch_id for watch_id, entry in binding.matched.items()
                        if now - entry.confirmed > age))
