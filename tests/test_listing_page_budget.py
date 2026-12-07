"""Each release-listing page has its own retries; one listing's total wait is capped."""
from datetime import timedelta
import unittest

from cornicen.sources.cvelist import CveListSource, RELEASES_URL
from tests.source_helpers import release
from tests.test_cvelist_source import NOW
from tests import test_listing_retry as base

FIXED_CUT, RATE_CUT, page = base.FIXED_CUT, base.RATE_CUT, base.page

CURSOR = 'cve_2026-11-01_2300Z'


def url(number):
    return RELEASES_URL if number == 1 else f'https://api.github.com/repositories/1/releases?page={number}'


def listing(pages, cuts):
    """Routes for `pages` pages; cuts maps a page number to its outcomes before the good page."""
    routes = {}
    for number in range(1, pages + 1):
        # Newest first, none later than NOW: 2026-11-03 2300Z, 2200Z, ...
        good = page([release(3 - (number - 1) // 24, 23 - (number - 1) % 24)],
                    url(number + 1) if number < pages else None)
        routes[url(number)] = list(cuts.get(number, ())) + [good]
    return routes


class ListingPageBudgetTests(unittest.TestCase):
    # Share the fixture, not the cases.
    setUp = base.ListingRetryTests.setUp
    source = base.ListingRetryTests.source

    def test_five_pages_each_cut_once_still_complete(self):
        source, opener = self.source(listing(5, {n: [FIXED_CUT] for n in range(1, 6)}))
        releases, exhausted = source._listing(CURSOR, NOW)
        self.assertEqual(len(releases), 5)
        self.assertTrue(exhausted)
        self.assertEqual(self.sleeps, [1] * 5)
        self.assertEqual(len(opener.requests), 10)

    def test_two_pages_each_cut_twice_still_complete(self):
        source, _ = self.source(listing(3, {1: [FIXED_CUT] * 2, 3: [FIXED_CUT] * 2}))
        releases, _ = source._listing(CURSOR, NOW)
        self.assertEqual(len(releases), 3)
        self.assertEqual(self.sleeps, [1, 2, 1, 2])

    def test_one_page_still_gets_three_attempts_only(self):
        source, opener = self.source(listing(3, {2: [FIXED_CUT] * 3}))
        with self.assertRaisesRegex(EOFError, '^Truncated HTTP response body$'):
            source._listing(CURSOR, NOW)
        self.assertEqual(opener.requests, [url(1)] + [url(2)] * 3)
        self.assertEqual(self.sleeps, [1, 2])

    def test_total_wait_in_one_listing_is_capped(self):
        cap = CveListSource.LISTING_TOTAL_WAIT_SECONDS
        self.assertEqual(cap, 15)
        source, opener = self.source(listing(34, {n: [FIXED_CUT] for n in range(1, 35)}))
        with self.assertRaisesRegex(EOFError, '^Truncated HTTP response body$'):
            source._listing(CURSOR, NOW)
        self.assertEqual(self.sleeps, [1] * cap)
        # cap pages retried and completed, then the next cut page fails without a wait.
        self.assertEqual(len(opener.requests), 2 * cap + 1)

    def test_a_wait_the_cap_cannot_cover_is_not_started(self):
        cap = CveListSource.LISTING_TOTAL_WAIT_SECONDS
        # Use all but 1 s, then a page cut twice needs 1 s + 2 s: the 2 s wait must not start.
        cuts = {n: [FIXED_CUT] for n in range(1, cap - 1)}
        cuts[cap - 1] = [FIXED_CUT] * 3
        source, _ = self.source(listing(cap, cuts))
        with self.assertRaises(EOFError):
            source._listing(CURSOR, NOW)
        self.assertEqual(sum(self.sleeps), cap - 1)

    def test_each_listing_starts_with_the_full_allowance(self):
        cap = CveListSource.LISTING_TOTAL_WAIT_SECONDS
        source, opener = self.source(listing(34, {n: [FIXED_CUT] for n in range(1, 35)}))
        with self.assertRaises(EOFError):
            source._listing(CURSOR, NOW)
        self.assertEqual(sum(self.sleeps), cap)
        self.sleeps.clear()
        opener.routes = listing(2, {2: [FIXED_CUT] * 2})
        releases, _ = source._listing(CURSOR, NOW)
        self.assertEqual(len(releases), 2)
        self.assertEqual(self.sleeps, [1, 2])

    def test_a_late_deferral_is_dated_from_all_earlier_waits(self):
        rate_cut = RATE_CUT.replace(b'Retry-After: 3600', b'Retry-After: 60')
        source, _ = self.source(listing(3, {1: [FIXED_CUT], 2: [FIXED_CUT] * 2, 3: [FIXED_CUT, rate_cut]}))
        with self.assertRaises(EOFError):
            source._listing(CURSOR, NOW)
        self.assertEqual(self.sleeps, [1, 1, 2, 1])
        self.assertEqual(self.store.get_meta('github_retry_at'),
                         (NOW + timedelta(seconds=65)).isoformat())


if __name__ == '__main__':
    unittest.main()
