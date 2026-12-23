# script-purpose: Read CVE List snapshot archives and cumulative daily deltas.
# script-class: pipeline-tool
# script-trigger: Poll scheduler and release checks.
# script-tests: tests/test_cvelist_source.py, tests/test_cvelist_gap.py, tests/test_github_token.py, tests/test_cvelist_fetch_step_log.py
"""Read release metadata and archives; stage temporary downloads and update fetch metadata.

Library API with no process exit codes.
"""

from array import array
from bisect import bisect_right
import struct
from zlib import crc32
import zipfile as z


from collections.abc import Sequence
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from http.client import HTTPException, IncompleteRead
import json
import logging
import re
import tempfile
from time import monotonic, sleep
import weakref
from urllib.parse import urlsplit
import zlib
from zipfile import ZipFile, BadZipFile

from cornicen import validate
from cornicen.fetch import Response
from cornicen.model import DeferredPoll, FetchStatus, IngestResult, Origin
from cornicen.scheduler import redact_tokens
from cornicen.sources import CVE_ID, data_directory
from cornicen.sources.cvelist_gap import AUDIT_RATE, DELTA_RATE, GapAudit, next_link
from cornicen.store import PROJECTION_REVISION, TransactionAborted, project_record

RELEASES_URL = 'https://api.github.com/repos/CVEProject/cvelistV5/releases'
# Untrusted archive expansion budgets: 8 MiB per JSON, 4 GiB per snapshot.
MAX_RECORD_BYTES = 8 * 1024 * 1024
MAX_SNAPSHOT_BYTES = 4 * 1024 * 1024 * 1024
MAX_EMPTY_DELTA_BYTES = 1024
MAX_COMPRESSION_RATIO = 200
MAX_RELEASE_PAGES = 50
LISTING_RESULT_CAP = 1000
EOD_PUBLICATION_GRACE = timedelta(hours=2)
COPY_CHUNK_BYTES = 1024 * 1024
RECORD_PATH = re.compile(r'(?:cves/\d{4}/[^/]+|deltaCves)/(CVE-\d{4}-\d{4,})\.json\Z')


class _SnapshotZip(z.ZipFile):
    def _RealGetContents(self):
        try:
            end = z._EndRecData(self.fp)
        except OSError:
            raise z.BadZipFile('File is not a zip file') from None
        if end is None:
            self.fp.seek(0)
            if self.fp.read(4) in (z.stringFileHeader, z.stringEndArchive, z.stringEndArchive64):
                raise EOFError('Truncated ZIP end record')
            raise z.BadZipFile('File is not a zip file')
        self._comment = end[z._ECD_COMMENT]
        self._central_size = end[z._ECD_SIZE]
        location = end[z._ECD_LOCATION]
        # Python 3.11/3.12 report the ordinary EOCD location for ZIP64;
        # newer Python reports the ZIP64 EOCD itself. Inspect the signature.
        self.fp.seek(location)
        if end[z._ECD_SIGNATURE] == z.stringEndArchive64 and self.fp.read(4) == z.stringEndArchive:
            location -= z.sizeEndCentDir64 + z.sizeEndCentDir64Locator
        self.start_dir = location - self._central_size
        self._concat = self.start_dir - end[z._ECD_OFFSET]
        if self.start_dir < 0:
            raise z.BadZipFile('Bad offset for central directory')
        # Eight bytes per member retain overlap protection, including archives
        # whose central directory order differs from local-header order.
        offsets = array('Q', (entry.header_offset for entry in self._entries()))
        if not offsets and (end[z._ECD_ENTRIES_THIS_DISK] or end[z._ECD_ENTRIES_TOTAL]):
            raise z.BadZipFile('Missing ZIP central directory entries')
        if len(self._comment) < end[z._ECD_COMMENT_SIZE]:
            raise EOFError('Truncated ZIP')
        self._offsets = array('Q', sorted(offsets))
        if any(a == b for a, b in zip(self._offsets, self._offsets[1:])):
            raise z.BadZipFile('Overlapping ZIP member offsets')

    def _entries(self):
        position = self.start_dir
        end = position + self._central_size
        while position < end:
            self.fp.seek(position)
            header = self.fp.read(z.sizeCentralDir)
            if len(header) != z.sizeCentralDir:
                raise z.BadZipFile('Truncated central directory')
            fields = struct.unpack(z.structCentralDir, header)
            if fields[z._CD_SIGNATURE] != z.stringCentralDir:
                raise z.BadZipFile('Bad magic number for central directory')
            size = z.sizeCentralDir + sum(fields[index] for index in (
                z._CD_FILENAME_LENGTH, z._CD_EXTRA_FIELD_LENGTH, z._CD_COMMENT_LENGTH))
            if position + size > end:
                raise z.BadZipFile('Truncated central directory')
            filename = self.fp.read(fields[z._CD_FILENAME_LENGTH])
            encoding = 'utf-8' if fields[z._CD_FLAG_BITS] & 0x800 else self.metadata_encoding or 'cp437'
            entry = z.ZipInfo(filename.decode(encoding))
            entry.extra = self.fp.read(fields[z._CD_EXTRA_FIELD_LENGTH])
            entry.comment = self.fp.read(fields[z._CD_COMMENT_LENGTH])
            entry.header_offset = fields[z._CD_LOCAL_HEADER_OFFSET]
            (entry.create_version, entry.create_system, entry.extract_version, entry.reserved,
             entry.flag_bits, entry.compress_type, time, date, entry.CRC,
             entry.compress_size, entry.file_size) = fields[1:12]
            if entry.extract_version > z.MAX_EXTRACT_VERSION:
                raise NotImplementedError('Unsupported ZIP extraction version')
            entry.volume, entry.internal_attr, entry.external_attr = fields[15:18]
            entry._raw_time = time
            entry.date_time = ((date >> 9) + 1980, (date >> 5) & 15, date & 31,
                               time >> 11, (time >> 5) & 63, (time & 31) * 2)
            try:
                entry._decodeExtra(crc32(filename))
            except TypeError:
                entry._decodeExtra()  # Python 3.11/3.12.
            entry.header_offset += self._concat
            if not 0 <= entry.header_offset < self.start_dir:
                raise z.BadZipFile('Invalid local-header offset')
            position += size
            yield entry

    def infolist(self):
        for entry in self._entries():
            index = bisect_right(self._offsets, entry.header_offset)
            entry._end_offset = self._offsets[index] if index < len(self._offsets) else self.start_dir
            yield entry


class _Records(Sequence):
    """Replayable record sequence backed by an anonymous, automatically removed file.

    IngestResult's consumer only iterates records. Keeping the payload on disk
    preserves that interface without retaining hundreds of thousands of dicts.
    Call close() when discarding a result early; garbage collection also closes it.
    """

    def __init__(self, directory):
        self.file = tempfile.TemporaryFile(mode='w+t', encoding='utf-8', dir=directory)
        self.count = 0
        self._finalizer = weakref.finalize(self, self.file.close)

    def append(self, record):
        self.file.write(json.dumps(record, separators=(',', ':')) + '\n')
        self.count += 1

    def __len__(self):
        return self.count

    def __iter__(self):
        self.file.flush()
        self.file.seek(0)
        for line in self.file:
            yield json.loads(line)

    def __getitem__(self, index):
        if isinstance(index, slice):
            return tuple(self)[index]
        if index < 0:
            index += self.count
        for offset, record in enumerate(self):
            if offset == index:
                return record
        raise IndexError(index)

    def close(self):
        self._finalizer()


_stamp = validate.release_stamp


def _hourly_at_end_of_day(tag, assets):
    if not tag.endswith('_at_end_of_day'):
        return False
    deltas = validate.release_assets(tag, assets)
    return len(deltas) == 1 and validate.DELTA_ASSET.fullmatch(deltas[0]['name'])[2] != 'end_of_day'


class _FetchStep:
    """Track the active request within one poll, and name a failed poll's step once."""

    def __init__(self, get):
        self._get = get
        self.step = 'processing'
        self.caught = None
        self._warned = False

    def get(self, step, *args, **kwargs):
        self.step = step
        response = self._get(*args, **kwargs)
        self.step = 'processing'
        return response

    def warn(self, kind):
        # Takes the exception's type, never the exception: a saved exception
        # would keep the failed archive's frame and its record spool alive.
        if self._warned:
            return
        self._warned = True
        logging.getLogger(__name__).warning('CVE List fetch failed at %s: %s',
                                            self.step, kind.__name__)


class CveListSource:
    def __init__(self, http, store, github_token_problem=None, *, ntfy_token=None, deadman_url=None, webhook_url=None, webhook_secret=None):
        self.http, self.store = http, store
        self._retry_sleep = sleep
        self.gap_audit = GapAudit(http)
        self._listing_tag_counts = {}
        self._redaction_tokens = (http.github_token, ntfy_token, deadman_url, webhook_url, webhook_secret)
        self.directory = data_directory(http, store)
        auth = 'token' if self.http.github_token is not None else 'none'
        if github_token_problem:
            auth = 'token unusable: ' + github_token_problem
        if not self.store.connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='meta'").fetchone():
            self.store.migrate()
        self.store.set_meta('github_auth', auth)
        complete = self.store.get_meta('applied_projection_revision') == str(PROJECTION_REVISION)
        skipped = int(self.store.get_meta('projection_skipped_records') or 0) if complete else 0
        detail = f'complete; {skipped} records skipped' if skipped > 0 else 'complete'
        self.store.connection.execute('INSERT OR IGNORE INTO health VALUES (?,?,?,?)',
            ('projection', 'healthy' if complete else 'unhealthy', datetime.now(timezone.utc).isoformat(),
             detail if complete else 'incomplete'))

    def _backfill_projection(self, releases, now, snapshot=None):
        """Replace same-revision JSON only; never enter the engine's ingest path."""
        if self.store.get_meta('applied_projection_revision') == str(PROJECTION_REVISION):
            return
        now = now.astimezone(timezone.utc)
        retry = self.store.get_meta('projection_next_attempt_at')
        if retry:
            try:
                deadline = datetime.fromisoformat(retry.replace('Z', '+00:00'))
                if deadline.utcoffset() is None:
                    raise ValueError('incomplete')
                capped = min(deadline, now + timedelta(hours=6))
                if capped != deadline:
                    # Persist the cap once, so each poll cannot extend the wait.
                    self.store.set_meta('projection_next_attempt_at', capped.isoformat())
                if now < capped:
                    return
            except (ValueError, TypeError, OverflowError):
                pass
        started = monotonic()
        owned = None
        enclosing_transaction = self.store.connection.in_transaction
        try:
            if snapshot is None:
                snapshots = [r for r in releases if validate.release_assets(r['tag_name'], r['assets'], snapshot=True)]
                if not snapshots:
                    return
                owned = snapshot = self._archive(max(snapshots, key=lambda r: _stamp(r['tag_name'])),
                                                Origin.SNAPSHOT, now)
            if snapshot is not None and snapshot.status != FetchStatus.COMPLETE and not (
                    snapshot.status == FetchStatus.PARTIAL and snapshot.errors
                    and snapshot.record_validation_errors == len(snapshot.errors)):
                raise ValueError('incomplete')
            skipped = 0
            with self.store.transaction():
                for record in snapshot.records:
                    if validate.record(record):
                        skipped += 1
                        continue
                    metadata = record['cveMetadata']
                    row = self.store.connection.execute('SELECT json FROM records WHERE id=?',
                                                        (metadata['cveId'],)).fetchone()
                    if row is None:
                        continue
                    raw = zlib.decompress(row[0]) if isinstance(row[0], bytes) else row[0]
                    stored = json.loads(raw)
                    updated = metadata.get('dateUpdated')
                    if updated is None or stored.get('cveMetadata', {}).get('dateUpdated') != updated:
                        continue
                    self.store.connection.execute('UPDATE records SET json=? WHERE id=?',
                        (zlib.compress(json.dumps(project_record(record)).encode()), metadata['cveId']))
                    self.store.dirty_record(metadata['cveId'])
                self.store.set_meta('projection_runtime_seconds', int(monotonic() - started))
                self.store.set_meta('projection_skipped_records', skipped)
                self.store.connection.execute("DELETE FROM meta WHERE k='projection_next_attempt_at'")
                self.store.set_meta('applied_projection_revision', PROJECTION_REVISION)
                detail = f'complete; {skipped} records skipped' if skipped else 'complete'
                self.store.connection.execute("UPDATE health SET state='healthy',detail=?,since=? WHERE source='projection'",
                                              (detail, now.isoformat()))
        except TransactionAborted:
            raise
        except Exception as error:
            if enclosing_transaction and not self.store.connection.in_transaction:
                raise TransactionAborted('transaction aborted') from error
            # Projection health remains incomplete. Ordinary deltas still run,
            # and the absent marker retries after a persisted six-hour backoff.
            self.store.set_meta('projection_next_attempt_at', (now + timedelta(hours=6)).isoformat())
            logging.getLogger(__name__).warning('projection incomplete')
        finally:
            seconds = int(monotonic() - started)
            logging.getLogger(__name__).info('projection runtime seconds %d', seconds)
            if owned is not None and hasattr(owned.records, 'close'):
                owned.records.close()

    def _live_admission(self):
        # Release checks can use a copy with its own transport and metadata.
        if self.http is self.gap_audit.http:
            return self.gap_audit.admission

    def _set_retry(self, retry, mode):
        admission = self._live_admission()
        if admission is not None:
            admission.set_backoff(retry)
        self.store.set_meta('github_retry_at', retry.isoformat())
        self.store.set_meta('github_retry_mode', mode)

    def _observe_response(self, host, status, headers, now, mode, ticket):
        admission = self._live_admission()
        if status == 429 or (status == 403 and headers.get('x-ratelimit-remaining') == '0'):
            deadlines = []
            try:
                deadlines.append(datetime.fromtimestamp(float(headers.get('x-ratelimit-reset')), timezone.utc))
            except (ValueError, TypeError, OverflowError, OSError):
                pass
            retry_after = headers.get('retry-after', '')
            try:
                if retry_after.strip().isdigit():
                    deadlines.append(now + timedelta(seconds=int(retry_after)))
                else:
                    deadline = parsedate_to_datetime(retry_after)
                    deadlines.append(deadline if deadline.tzinfo else deadline.replace(tzinfo=timezone.utc))
            except (ValueError, TypeError, OverflowError):
                pass
            deadlines = [deadline for deadline in deadlines if deadline > now]
            retry = max(deadlines) if deadlines else now + timedelta(hours=1)
            previous = self.store.get_meta('github_retry_at')
            if previous:
                retry = max(retry, datetime.fromisoformat(previous))
            self._set_retry(retry, mode if host == 'api.github.com' else 'any')
        if host != 'api.github.com':
            return
        try:
            values = {key: int(headers['x-ratelimit-' + key])
                      for key in ('limit', 'remaining', 'reset')}
            values['reset'] = datetime.fromtimestamp(values['reset'], timezone.utc).isoformat()
        except (KeyError, ValueError, TypeError, OverflowError, OSError):
            return
        values['observed_at'] = now.astimezone(timezone.utc).isoformat()
        if 0 <= values['remaining'] <= values['limit']:
            rate = dict(values, mode=mode)
            observed = self.gap_audit.admission.finish(ticket, rate)
            if admission is not None and observed is not None:
                self.store.connection.execute('DELETE FROM meta WHERE k=?', (AUDIT_RATE,))
                self.store.set_meta(DELTA_RATE, json.dumps(rate))
        self.store.set_meta('github_rate_limit', json.dumps(values))

    def _cache_get(self, url):
        return self.store.connection.execute('SELECT * FROM http_cache WHERE url=?', (url,)).fetchone()

    def _cache_put(self, url, etag, link, body, used_at):
        self.store.connection.execute('INSERT OR REPLACE INTO http_cache VALUES (?,?,?,?,?)',
                                      (url, etag, link, body, used_at))

    def _cache_touch(self, url, used_at):
        self.store.connection.execute('UPDATE http_cache SET used_at=? WHERE url=?', (used_at, url))

    def _cache_delete(self, url):
        self.store.connection.execute('DELETE FROM http_cache WHERE url=?', (url,))

    def _get(self, url, now, allowed=(), *, deadline_at=None, **kwargs):
        token = self.http.github_token
        active = token is not None
        cacheable = active and urlsplit(url).hostname == 'api.github.com' and not kwargs.get('to_file')
        row = None
        if cacheable:
            row = self._cache_get(url)
            if row:
                kwargs['etag'] = row['etag']
        if deadline_at is not None:
            remaining = int(deadline_at - self.http.clock())
            if remaining <= 0:
                raise TimeoutError('HTTP transfer deadline exceeded')
            kwargs['deadline_seconds'] = min(remaining, self.http.download_budgets['cvelist_delta']['deadline_seconds'])
        admission = self.gap_audit.admission
        ticket = host = None

        def hop(destination):
            nonlocal host
            host = urlsplit(destination).hostname

        def dispatch():
            nonlocal ticket
            if host == 'api.github.com':
                ticket = admission.dispatch_priority(now, token)

        def observed(host, status, headers):
            try:
                self._observe_response(host, status, headers, now, 'token' if active else 'none', ticket)
            finally:
                admission.finish(ticket)

        try:
            response = self.http.get(url, source='cvelist', validate_hop=hop,
                                     before_dispatch=dispatch, on_response=observed, **kwargs)
        finally:
            admission.finish(ticket)
        api = urlsplit(response.url or url).hostname == 'api.github.com'
        if response.status == 401 and active and api:
            admission = self._live_admission()
            if admission is None:
                self.http.github_token = None
            else:
                admission.drop_token()
                self.store.connection.execute('DELETE FROM meta WHERE k IN (?, ?)', (AUDIT_RATE, DELTA_RATE))
            self.store.set_meta('github_auth', 'token rejected')
            logging.getLogger(__name__).warning('GitHub token rejected (HTTP 401); using unauthenticated access')
            return self._get(url, now, allowed=allowed, deadline_at=deadline_at,
                             **{key: value for key, value in kwargs.items() if key != 'etag'})
        headers = {key.lower(): value for key, value in response.headers.items()}
        if cacheable and response.url == url:
            if response.status == 304:
                if row is None:
                    raise ValueError('HTTP 304 without cached body')
                self._cache_touch(url, now.isoformat())
                response = Response(200, {'link': row['link'] or ''}, zlib.decompress(row['body']), None, response.url)
            elif response.status == 200:
                etag = headers.get('etag', '')
                if 1 <= len(etag) <= 256 and all(32 <= ord(char) <= 126 for char in etag):
                    self._cache_put(url, etag, headers.get('link'), zlib.compress(response.body), now.isoformat())
                else:
                    self._cache_delete(url)
            elif response.status == 404:
                self._cache_delete(url)
        if response.status != 200 and response.status not in allowed:
            if response.path is not None:
                response.path.unlink(missing_ok=True)
            raise ValueError(f'HTTP {response.status}')
        return response

    def latest_release(self, repository, now, *, deadline_at=None):
        """Use the shared GitHub transport, credentials, ETags and rate metadata."""
        return self._get('https://api.github.com/repos/' + repository + '/releases/latest',
                         now, allowed=(404,), deadline_at=deadline_at)

    # GitHub sometimes cuts a large listing page short; the same request
    # normally succeeds when repeated. Each attempt is an ordinary _get.
    LISTING_ATTEMPTS = 3
    LISTING_TOTAL_WAIT_SECONDS = 15

    def _listing_page(self, url, now, page_number, fetch):
        for attempt in range(1, self.LISTING_ATTEMPTS + 1):
            try:
                # Date each attempt by the poll time plus the seconds already waited,
                # so a rate-limit deferral is measured from when the request went out.
                waited = self.LISTING_TOTAL_WAIT_SECONDS - self._listing_wait_left
                step = f'listing page {page_number} attempt {attempt} of {self.LISTING_ATTEMPTS}'
                return fetch.get(step, url, now + timedelta(seconds=waited), allowed=(422,))
            except (EOFError, IncompleteRead) as error:
                try:
                    status = error.truncated_body
                except AttributeError:
                    status = None
                wait = attempt
                if status != 200 or attempt == self.LISTING_ATTEMPTS or wait > self._listing_wait_left:
                    raise
                fetch.step = 'processing'
                self._listing_wait_left -= wait
                logging.getLogger(__name__).info('GitHub response truncated; retry (%d of %d)',
                                                 attempt + 1, self.LISTING_ATTEMPTS)
                self._retry_sleep(wait)

    def _listing(self, cursor, now, fetch=None):
        if fetch is None:
            fetch = _FetchStep(self._get)
        releases = []
        self._listing_tag_counts = {}
        self._listing_wait_left = self.LISTING_TOTAL_WAIT_SECONDS
        entries_seen = 0
        exhausted = False
        url = RELEASES_URL
        visited = set()
        if cursor:
            _stamp(cursor)
        while url:
            if url in visited:
                raise ValueError('Cyclic GitHub pagination')
            if len(visited) >= MAX_RELEASE_PAGES:
                raise ValueError('GitHub pagination page limit exceeded')
            visited.add(url)
            response = self._listing_page(url, now, len(visited), fetch)
            if response.status == 422:
                error = json.loads(response.body)
                if not isinstance(error, dict):
                    raise ValueError('GitHub error response is not an object')
                message = error.get('message')
                if not isinstance(message, str):
                    raise ValueError('GitHub error message is not a string')
                if 'Only the first 1000 results are available' in message:
                    break
                raise ValueError('HTTP 422: ' + validate.error_detail(redact_tokens(message, *self._redaction_tokens)))
            page = json.loads(response.body)
            if not isinstance(page, list):
                raise ValueError('Release listing is not a list')
            for release in page:
                if not isinstance(release, dict):
                    raise ValueError('Invalid release')
                tag = release.get('tag_name')
                if isinstance(tag, str):
                    self._listing_tag_counts[tag] = self._listing_tag_counts.get(tag, 0) + 1
                if release.get('draft') or release.get('prerelease'):
                    continue
                tag = release.get('tag_name')
                if not isinstance(tag, str) or not validate.TAG.fullmatch(tag):
                    logging.getLogger(__name__).warning('Skipping unrecognised release tag: %s',
                                                       validate.error_detail(redact_tokens(tag, *self._redaction_tokens)))
                    continue
                problems = validate.release(tag, release.get('assets'), release.get('published_at'), now)
                if problems:
                    raise ValueError('; '.join(problems))
                if _hourly_at_end_of_day(tag, release['assets']):
                    continue
                releases.append(release)
            entries_seen += len(page)
            if self.http.github_token is not None and entries_seen >= LISTING_RESULT_CAP:
                break
            url = next_link(response.headers, response.url or url)
            exhausted = url is None and entries_seen < LISTING_RESULT_CAP
            # Bootstrap needs only page one. Catch-up cannot assume release
            # tags are ordered across pages, even after an older day appears.
            if cursor is None:
                break
        if not releases:
            raise ValueError('No CVE releases available')
        return releases, exhausted

    @staticmethod
    def _check_entry(entry, limit):
        if entry.file_size > limit:
            raise ValueError('Uncompressed size limit exceeded')
        if entry.file_size > MAX_COMPRESSION_RATIO * entry.compress_size:
            raise ValueError('Compression ratio limit exceeded')

    def _json_entry(self, zipped, entry):
        self._check_entry(entry, MAX_RECORD_BYTES)
        with zipped.open(entry) as stream:
            payload = stream.read(MAX_RECORD_BYTES + 1)
        if len(payload) > MAX_RECORD_BYTES:
            raise ValueError('Record size limit exceeded')
        return json.loads(payload)

    def _read_records(self, zipped, records, errors, snapshot):
        validation_errors = 0
        seen = set()
        decoded = set()
        manifests = []
        unrecognised_json = False
        expanded = 0
        root = 'cves/' if snapshot else 'deltaCves/'
        for entry in zipped.infolist():
            if snapshot and entry.filename in validate.SNAPSHOT_MANIFESTS:
                # These describe delta history, not snapshot coverage. Never
                # open them or apply record/expansion budgets to their contents.
                continue
            if snapshot:
                expanded += entry.file_size
                if expanded > MAX_SNAPSHOT_BYTES:
                    errors.append(f'{entry.filename}: Snapshot expansion limit exceeded')
                    break
            if entry.is_dir() or entry.filename.startswith(root):
                try:
                    self._check_entry(entry, MAX_RECORD_BYTES)
                    if entry.is_dir():
                        if (snapshot and validate.SNAPSHOT_DIRECTORY.fullmatch(entry.filename)
                                or not snapshot and entry.filename == root):
                            continue
                        raise ValueError('Unexpected record path')
                    match = RECORD_PATH.fullmatch(entry.filename)
                    if not match:
                        raise ValueError('Unexpected record path')
                    record = self._json_entry(zipped, entry)
                    metadata = record.get('cveMetadata') if isinstance(record, dict) else None
                    if (not isinstance(metadata, dict) or not isinstance(metadata.get('cveId'), str)
                            or not CVE_ID.fullmatch(metadata['cveId']) or metadata['cveId'] != match[1]):
                        raise ValueError('Invalid CVE metadata or filename mismatch')
                    if metadata['cveId'] in seen:
                        raise ValueError('Duplicate CVE ID')
                    seen.add(metadata['cveId'])
                    problems = validate.record(record)
                    validation_errors += len(problems)
                    errors.extend(f'{entry.filename}: {problem}' for problem in problems)
                    if not problems:
                        decoded.add(metadata['cveId'])
                    # Invalid revisions travel to the engine's durable retry storage.
                    records.append(record)
                except Exception as error:
                    errors.append(f'{entry.filename}: {type(error).__name__}: {error}')
            elif not snapshot and entry.filename in ('deltaLog.json', 'delta.json'):
                try:
                    manifests.append(self._json_entry(zipped, entry))
                except Exception as error:
                    errors.append(f'{entry.filename}: {type(error).__name__}: {error}')
            elif snapshot:
                # Even unrelated snapshot entries count toward expansion and
                # must obey the ratio budget; their contents are never loaded.
                try:
                    self._check_entry(entry, MAX_SNAPSHOT_BYTES)
                except ValueError as error:
                    errors.append(f'{entry.filename}: {error}')
            elif entry.filename.endswith('.json'):
                unrecognised_json = True

        if not snapshot and not seen and unrecognised_json:
            errors.append('Unrecognised delta record layout')
        if not snapshot and (decoded or manifests or not errors):
            for manifest in manifests or [None]:
                errors.extend(validate.delta(manifest, decoded))
        return validation_errors

    def _archive(self, release, origin, now, fetch=None):
        snapshot = origin == Origin.SNAPSHOT
        path = None
        # Only the poll names a failed step; the projection pass passes no tracker.
        if fetch is None:
            fetch = _FetchStep(self._get)
        records = _Records(self.directory)
        errors = []
        validation_errors = 0
        try:
            asset, stamp = validate.release_asset(release['tag_name'], release['assets'], snapshot=snapshot)
            step = 'snapshot asset download' if snapshot else 'delta asset download'
            response = fetch.get(step, asset['browser_download_url'], now, to_file=True,
                                 budget='cvelist_snapshot' if snapshot else 'cvelist_delta')
            path = response.path
            if stamp > now + timedelta(hours=2):
                raise ValueError('CVE asset content time is more than 2 hours in the future')
            if path is None:
                raise ValueError('Archive download has no file')
            with _SnapshotZip(path) as zipped:
                if snapshot:
                    inners = [entry for entry in zipped.infolist() if entry.filename.endswith('.zip')]
                    if len(inners) != 1:
                        raise ValueError('Snapshot must contain exactly one inner zip')
                    # Never extract using an archive path, including the inner
                    # zip's name. Both files are generated in the data directory.
                    self._check_entry(inners[0], MAX_SNAPSHOT_BYTES)
                    with tempfile.TemporaryFile(dir=self.directory) as inner:
                        with zipped.open(inners[0]) as stream:
                            copied = 0
                            while chunk := stream.read(min(COPY_CHUNK_BYTES, MAX_SNAPSHOT_BYTES - copied + 1)):
                                copied += len(chunk)
                                if copied > MAX_SNAPSHOT_BYTES:
                                    raise ValueError('Snapshot container size limit exceeded')
                                inner.write(chunk)
                        inner.seek(0)
                        with _SnapshotZip(inner) as record_zip:
                            validation_errors = self._read_records(record_zip, records, errors, True)
                else:
                    tag = release['tag_name']
                    # Empty archives carry no corroborating record data.
                    empty_delta = (not zipped._offsets and path.stat().st_size <= MAX_EMPTY_DELTA_BYTES
                                   and self._listing_tag_counts.get(tag, 0) <= 1
                                   and tag.isascii() and asset['name'].isascii() and stamp == _stamp(tag))
                    if not empty_delta:
                        validation_errors = self._read_records(zipped, records, errors, False)
            if snapshot and not records and not errors:
                raise ValueError('Empty CVE snapshot')
            if (not snapshot and not records and not errors
                    # Days apply in order, so a later mark doesn't clear this day's.
                    and (self.store.get_meta('cvelist_nonempty_delta_day') or '') >= stamp.date().isoformat()):
                errors.append('Empty cumulative delta after an earlier same-day delta had records')
            # The engine stores snapshot identity separately from delta coverage.
            cursor = release['tag_name']
            return IngestResult('cvelist', FetchStatus.PARTIAL if errors else FetchStatus.COMPLETE,
                                origin, cursor, stamp, records=records, errors=tuple(errors),
                                record_validation_errors=validation_errors,
                                nonempty_delta_day=stamp.date() if not snapshot and records else None)
        except (OSError, HTTPException, EOFError, ValueError, TypeError, KeyError, BadZipFile, RecursionError) as error:
            fetch.caught = type(error)
            errors.append(f'{type(error).__name__}: {error}')
            status = (FetchStatus.PARTIAL if records or (path is not None and isinstance(error, EOFError))
                      else FetchStatus.FAILED)
            return IngestResult('cvelist', status, origin, None, None,
                                records=records, errors=tuple(errors),
                                nonempty_delta_day=stamp.date() if not snapshot and records else None)
        finally:
            if path is not None:
                path.unlink(missing_ok=True)

    def poll(self, now):
        fetch = _FetchStep(self._get)
        try:
            return self._poll(now, fetch)
        except Exception as error:
            # A poll that raises is still named; the scheduler handles it as before.
            fetch.warn(type(error))
            raise

    def _poll(self, now, fetch):
        now = now.astimezone(timezone.utc)
        results = []
        active = self.http.github_token is not None
        if active:
            self.store.connection.execute('DELETE FROM http_cache WHERE julianday(used_at) < julianday(?)',
                                          ((now - timedelta(days=7)).isoformat(),))
        deferred = self.store.get_meta('github_retry_at')
        mode = self.store.get_meta('github_retry_mode') or 'none'
        if deferred and mode not in ('any', 'token' if active else 'none'):
            self.store.connection.execute("DELETE FROM meta WHERE k IN ('github_retry_at','github_retry_mode')")
            deferred = None
        self.gap_audit.admission.set_backoff(datetime.fromisoformat(deferred) if deferred else None)
        if deferred and now < datetime.fromisoformat(deferred):
            return DeferredPoll()
        try:
            row = self.store.connection.execute("SELECT value, content_time FROM cursors WHERE source='cvelist'").fetchone()
            cursor = row[0] if row else None
            if cursor and _stamp(cursor) > now + timedelta(hours=2):
                raise ValueError('Persisted CVE cursor is more than 2 hours in the future')
            snapshot_complete = self.store.get_meta('cvelist_snapshot_complete')
            if cursor is None and snapshot_complete:
                cutoff = (row[1] if row else None) or self.store.get_meta('cvelist_snapshot_cutoff')
                if cutoff:
                    cursor = f'cve_{datetime.fromisoformat(cutoff):%Y-%m-%d}_0000Z'
            # A snapshot covers up to midnight; the midnight tag can carry a later file.
            applied = _stamp(cursor) - timedelta(seconds=not (row and row[0])) if cursor else None
            releases, listing_exhausted = self._listing(cursor, now, fetch)
            latest = max(releases, key=lambda r: _stamp(r['tag_name']))
            by_day = {}
            for release in sorted(releases, key=lambda r: _stamp(r['tag_name'])):
                by_day[_stamp(release['tag_name']).date()] = release
            reconcile = False
            waiting_for_eod = False
            last_day = max(_stamp(latest['tag_name']).date(), now.date() - timedelta(days=1))
            if cursor:
                day = _stamp(cursor).date()
                if cursor.endswith('_at_end_of_day'):
                    day += timedelta(days=1)
                while day <= last_day:
                    if day < now.date():
                        tag = f'cve_{day}_at_end_of_day'
                        # A listed EOD is already the exact desired release.
                        if by_day.get(day, {}).get('tag_name') != tag:
                            response = fetch.get('end-of-day tag lookup', RELEASES_URL + '/tags/' + tag,
                                                 now, allowed=(404,))
                            if response.status == 200:
                                release = json.loads(response.body)
                                if not isinstance(release, dict) or release.get('tag_name') != tag:
                                    raise ValueError('Unexpected direct-tag release')
                                problems = validate.release(tag, release.get('assets'), release.get('published_at'), now)
                                if problems:
                                    raise ValueError('; '.join(problems))
                                if not _hourly_at_end_of_day(tag, release['assets']):
                                    by_day[day] = release
                                    day += timedelta(days=1)
                                    continue
                            if now < _stamp(tag) + timedelta(seconds=1) + EOD_PUBLICATION_GRACE:
                                # Catch up through yesterday's latest listed hour.
                                waiting_for_eod = True
                                last_day = day
                                break
                            elif not listing_exhausted:
                                reconcile = True
                                break
                    if day not in by_day:
                        reconcile = True
                        break
                    day += timedelta(days=1)
                if not waiting_for_eod:
                    self._backfill_projection(releases, now)
            if cursor is None or reconcile:
                if reconcile:
                    self.store.set_meta('reconcile_at', now.isoformat())
                pinned = self.store.get_meta('cvelist_snapshot_release') if not snapshot_complete else None
                snapshots = [r for r in releases if validate.release_assets(r['tag_name'], r['assets'], snapshot=True)]
                if pinned:
                    snapshot_release = next((r for r in snapshots if r['tag_name'] == pinned), None)
                    if snapshot_release is None:
                        response = fetch.get('pinned snapshot tag lookup', RELEASES_URL + '/tags/' + pinned, now)
                        snapshot_release = json.loads(response.body)
                        if not isinstance(snapshot_release, dict) or snapshot_release.get('tag_name') != pinned:
                            raise ValueError('Unexpected pinned snapshot release')
                        problems = validate.release(pinned, snapshot_release.get('assets'), snapshot_release.get('published_at'), now)
                        if problems:
                            raise ValueError('; '.join(problems))
                else:
                    if not snapshots:
                        raise ValueError('No full snapshot asset available')
                    snapshot_release = max(snapshots, key=lambda r: _stamp(r['tag_name']))
                if reconcile and _stamp(snapshot_release['tag_name']).date() <= day:
                    raise ValueError(f'No full snapshot cutoff covers {day}')
                snapshot = self._archive(snapshot_release, Origin.SNAPSHOT, now, fetch)
                if fetch.caught is not None:
                    fetch.warn(fetch.caught)
                results.append(snapshot)
                if snapshot.status != FetchStatus.COMPLETE:
                    return results
                self._backfill_projection(releases, now, snapshot)
                # A resumed partial snapshot may predate page one. Its deltas
                # are caught up from the durable cutoff on the following poll.
                chosen = [r for day, r in sorted(by_day.items()) if day == _stamp(snapshot_release['tag_name']).date()]
            else:
                chosen = [r for day, r in sorted(by_day.items())
                          if day <= last_day and _stamp(r['tag_name']) > applied]

            def delta_order(candidate):
                return (validate.release_asset(candidate['tag_name'], candidate['assets'])[1],
                        _stamp(candidate['tag_name']))

            for release in chosen:
                # The newest tag must be complete. Older incomplete releases
                # cannot block it, since each daily delta is cumulative.
                # Asset times order coverage; tags identify releases and break ties.
                order = delta_order(release)
                for candidate in releases:
                    if _stamp(candidate['tag_name']).date() != order[0].date():
                        continue
                    try:
                        candidate_order = delta_order(candidate)
                    except ValueError:
                        continue
                    if candidate_order > order:
                        release, order = candidate, candidate_order
                if cursor and not reconcile and _stamp(release['tag_name']) <= applied:
                    continue
                result = self._archive(release, Origin.DELTA, now, fetch)
                if fetch.caught is not None:
                    fetch.warn(fetch.caught)
                results.append(result)
                # A later complete ingest must never move the cursor past an
                # earlier incomplete day in the same engine cycle.
                if result.status != FetchStatus.COMPLETE:
                    break
            if waiting_for_eod:
                return results
            recovery_pending = self.store.connection.execute(
                "SELECT 1 FROM health WHERE source='cvelist' AND state='unhealthy' UNION ALL "
                "SELECT 1 FROM retry_queue WHERE source='cvelist' AND record_id='@fetch' LIMIT 1").fetchone()
            if not results and recovery_pending:
                results.append(IngestResult('cvelist', FetchStatus.COMPLETE, Origin.DELTA,
                                            None, None, unchanged=True))
            return results
        except (OSError, EOFError, HTTPException, ValueError, TypeError, KeyError, RecursionError) as error:
            fetch.warn(type(error))
            results.append(IngestResult('cvelist', FetchStatus.FAILED, Origin.DELTA, None, None,
                                        errors=(f'{type(error).__name__}: {error}',)))
            return results
