from collections import Counter
from dataclasses import replace
import unittest
from unittest.mock import patch

from tests.replay_v11 import crash_replay
from tests import test_crash_replay_recognition as recognition

from tests.crash_replay_review_support import LEGACY_HARNESS, ROOT, load_harness, scenarios


class CrashPointTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        legacy = load_harness('fictional_legacy_replay', ROOT / LEGACY_HARNESS)
        cls.old = {name: legacy.run(name) for name in scenarios()}
        cls.new = crash_replay.run_all()

    def test_every_scenario_keeps_exact_points_and_ticks(self):
        self.assertEqual(self.old.keys(), self.new.keys())
        for name, old in self.old.items():
            with self.subTest(scenario=name):
                self.assertEqual(self.new[name].points, old.points)
                self.assertEqual(self.new[name].point_ticks, old.point_ticks)
        print(f'Exact comparison: {len(self.old)} scenarios, '
              f'{sum(len(replay.points) for replay in self.old.values())} points', flush=True)

    def assert_pin_rejects(self, points):
        name = 'boundary'
        modified = self.new | {name: replace(self.new[name], points=points)}
        result = unittest.TestResult()
        test = recognition.CrashReplayRecognitionTests('test_crash_points_match_unmodified_harness')
        with patch.object(recognition, 'run_suite', return_value=modified):
            test.run(result)
        self.assertEqual(result.testsRun, 1)
        self.assertEqual(result.errors, [])
        self.assertEqual(len(result.failures), 1, result.failures)
        self.assertEqual(result.failures[0][0].params['scenario'], name)

    def test_existing_pin_rejects_dropped_point(self):
        self.assert_pin_rejects(self.new['boundary'].points[1:])

    def test_existing_pin_rejects_added_point(self):
        points = self.new['boundary'].points
        self.assert_pin_rejects(points[:1] + points)

    def test_existing_pin_rejects_swapped_points(self):
        points = self.new['boundary'].points.copy()
        first = next(i for i, (a, b) in enumerate(zip(points, points[1:])) if a != b)
        original = Counter(points)
        points[first], points[first + 1] = points[first + 1], points[first]
        self.assertEqual(Counter(points), original)
        self.assert_pin_rejects(points)
