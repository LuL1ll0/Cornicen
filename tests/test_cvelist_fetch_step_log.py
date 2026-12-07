# script-purpose: Verify CVE List poll failure labels and stderr delivery.
# script-class: harness
# script-trigger: The unittest suite.
# script-tests: tests/test_cvelist_fetch_step_log.py
"""Read offline fixtures and write temporary database state. Exit 0 on success or 1 on failure."""

import gc
import sqlite3
import subprocess
import sys
import unittest
from unittest import mock
import weakref

from cornicen.model import FetchStatus
from cornicen.sources.cvelist import RELEASES_URL
from tests import test_cvelist_source as source_tests
from tests import test_listing_retry as retry
from tests.source_helpers import release
from tests.test_cvelist_source import NOW
from tests.test_listing_page_budget import CURSOR, listing

LOGGER = 'cornicen.sources.cvelist'


class FetchStepTests(unittest.TestCase):
    setUp = source_tests.CveListTests.setUp
    source = source_tests.CveListTests.source
    cursor = source_tests.CveListTests.cursor

    def failure(self, source, label, error):
        with self.assertLogs(LOGGER, level='WARNING') as logs:
            self.assertEqual(source.poll(NOW)[-1].status, FetchStatus.FAILED)
        self.assertEqual(logs.output, [f'WARNING:{LOGGER}:CVE List fetch failed at {label}: {error}'])
        return logs.records[0].getMessage()

    def test_listing_page_and_attempt(self):
        self.cursor(CURSOR)
        self.sleeps = []
        source, _ = retry.ListingRetryTests.source(self, listing(2, {2: [retry.FIXED_CUT] * 3}))
        self.failure(source, 'listing page 2 attempt 3 of 3', 'EOFError')

    def test_end_of_day(self):
        self.cursor(CURSOR)
        url = RELEASES_URL + '/tags/cve_2026-11-01_at_end_of_day'
        source, _ = self.source([release(3)], **{url: OSError(url)})
        self.failure(source, 'end-of-day tag lookup', 'OSError')

    def test_pinned_snapshot_and_private_message(self):
        tag = release(2)['tag_name']
        url = RELEASES_URL + '/tags/' + tag
        self.store.set_meta('cvelist_snapshot_release', tag)
        source, _ = self.source([release(3)], **{url: ValueError(url)})
        line = self.failure(source, 'pinned snapshot tag lookup', 'ValueError')
        for fragment in ('github', 'CVEProject', '/tags/', tag):
            self.assertNotIn(fragment, line)

    def test_delta_asset(self):
        self.cursor(release(3, 22)['tag_name'])
        item = release(3)
        url = item['assets'][1]['browser_download_url']
        source, _ = self.source([item], **{url: OSError(url)})
        self.failure(source, 'delta asset download', 'OSError')

    def test_snapshot_asset_and_next_poll_before_fetch(self):
        item = release(3)
        url = item['assets'][0]['browser_download_url']
        source, _ = self.source([item], **{url: OSError(url)})
        self.failure(source, 'snapshot asset download', 'OSError')
        self.cursor(release(5)['tag_name'])
        self.failure(source, 'processing', 'ValueError')

    def test_processing_after_download(self):
        item = release(3)
        url = item['assets'][0]['browser_download_url']
        source, _ = self.source([item], **{url: b'broken zip'})
        self.failure(source, 'processing', 'BadZipFile')

    def test_processing_after_listing(self):
        source, _ = self.source([])
        self.failure(source, 'processing', 'ValueError')

    def test_success_after_retry(self):
        self.cursor(release(3)['tag_name'])
        self.sleeps = []
        source, _ = retry.ListingRetryTests.source(self, listing(1, {1: [retry.FIXED_CUT]}))
        with self.assertNoLogs(LOGGER, level='WARNING'):
            self.assertEqual(source.poll(NOW), [])

    def step_lines(self, logs):
        return [line for line in logs.output if 'CVE List fetch failed' in line]

    def test_a_failed_projection_pass_adds_no_second_line(self):
        # The projection pass downloads a snapshot on its own; only the poll's own failure is named.
        self.store.connection.execute("DELETE FROM meta WHERE k='applied_projection_revision'")
        self.cursor(release(3, 22)['tag_name'])
        item = release(3)
        routes = {asset['browser_download_url']: OSError('x') for asset in item['assets']}
        source, _ = self.source([item], **routes)
        with self.assertLogs(LOGGER, level='WARNING') as logs:
            self.assertEqual(source.poll(NOW)[-1].status, FetchStatus.FAILED)
        self.assertEqual(self.step_lines(logs),
                         [f'WARNING:{LOGGER}:CVE List fetch failed at delta asset download: OSError'])

    def test_a_complete_poll_with_a_failed_projection_pass_logs_no_step(self):
        self.store.connection.execute("DELETE FROM meta WHERE k='applied_projection_revision'")
        self.cursor(release(3, 22)['tag_name'])
        item = release(3)
        routes = {item['assets'][0]['browser_download_url']: OSError('x'),
                  item['assets'][1]['browser_download_url']: source_tests.archive()}
        source, _ = self.source([item], **routes)
        with self.assertLogs(LOGGER, level='WARNING') as logs:
            self.assertEqual(source.poll(NOW)[-1].status, FetchStatus.COMPLETE)
        self.assertEqual(self.step_lines(logs), [])

    def raised(self, source, kind, label):
        with self.assertLogs(LOGGER, level='WARNING') as logs:
            with self.assertRaises(kind):
                source.poll(NOW)
        self.assertEqual(self.step_lines(logs),
                         [f'WARNING:{LOGGER}:CVE List fetch failed at {label}: {kind.__name__}'])

    def test_a_poll_that_raises_before_any_fetch_is_named(self):
        self.store.set_meta('github_retry_at', 'no ISO time')
        source, _ = self.source([release(3)])
        self.raised(source, ValueError, 'processing')

    def test_a_download_error_the_archive_does_not_catch_is_named(self):
        self.cursor(release(3, 22)['tag_name'])
        item = release(3)
        source, _ = self.source([item], **{item['assets'][1]['browser_download_url']: RuntimeError('x')})
        self.raised(source, RuntimeError, 'delta asset download')

    def test_a_processing_error_the_archive_does_not_catch_is_named(self):
        self.cursor(release(3, 22)['tag_name'])
        item = release(3)
        source, _ = self.source([item], **{item['assets'][1]['browser_download_url']: source_tests.archive()})
        with mock.patch('cornicen.sources.cvelist._SnapshotZip', side_effect=NotImplementedError('x')):
            self.raised(source, NotImplementedError, 'processing')

    def test_a_later_error_in_the_same_poll_adds_no_second_line(self):
        self.cursor(release(3, 22)['tag_name'])
        item = release(3)
        source, _ = self.source([item], **{item['assets'][1]['browser_download_url']: OSError('x')})
        # The recovery query after the failed delta now raises an error the poll does not catch.
        self.store.connection.execute('DROP TABLE health')
        with self.assertLogs(LOGGER, level='WARNING') as logs:
            with self.assertRaises(sqlite3.OperationalError):
                source.poll(NOW)
        self.assertEqual(self.step_lines(logs),
                         [f'WARNING:{LOGGER}:CVE List fetch failed at delta asset download: OSError'])

    def test_a_caught_archive_error_does_not_keep_the_result_alive(self):
        self.cursor(release(3, 22)['tag_name'])
        item = release(3)
        source, _ = self.source([item], **{item['assets'][1]['browser_download_url']: b'broken zip'})
        gc.collect()
        gc.disable()
        self.addCleanup(gc.enable)
        with self.assertLogs(LOGGER, level='WARNING'):
            results = source.poll(NOW)
        self.assertEqual(results[-1].status, FetchStatus.FAILED)
        records = weakref.ref(results[-1].records)
        del results
        # Freed by reference count alone: no saved exception may hold the archive frame.
        self.assertIsNone(records())

    def test_a_failure_while_waiting_to_retry_is_processing(self):
        self.cursor(CURSOR)
        self.sleeps = []
        source, _ = retry.ListingRetryTests.source(self, listing(1, {1: [retry.FIXED_CUT]}))

        def interrupted(seconds):
            raise OSError('x')
        source._retry_sleep = interrupted
        self.failure(source, 'processing', 'OSError')

    def test_cli_import_preserves_warning_on_stderr(self):
        child = subprocess.run([sys.executable, '-c',
            "import logging, cornicen.cli, cornicen.sources.cvelist\n"
            "logging.getLogger('cornicen.sources.cvelist').warning('probe warning')"],
            capture_output=True, text=True, check=True)
        self.assertEqual(child.stderr.strip(), 'probe warning')


if __name__ == '__main__':
    unittest.main()
