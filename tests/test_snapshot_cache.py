"""Cache concurrency and invalidation regressions; no network or third-party deps."""
import pathlib
import sys
import threading
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "app"))
from netsec_cache import SnapshotCache


class CacheTests(unittest.TestCase):
    def setUp(self):
        self.now = 0
        self.cache = SnapshotCache(ttl=25, max_age=90, clock=lambda: self.now)

    def test_hit_does_not_rebuild(self):
        calls = []
        def load():
            calls.append(1)
            return {"sample": len(calls)}
        self.assertEqual(self.cache.get(load)[0], {"sample": 1})
        self.now = 24
        self.assertEqual(self.cache.get(load)[1]["state"], "fresh")
        self.assertEqual(len(calls), 1)

    def test_stale_refresh_is_single_flight(self):
        self.cache.get(lambda: "old")
        self.now = 26
        started, release = threading.Event(), threading.Event()
        calls = []
        def load():
            calls.append(1)
            started.set()
            if not release.wait(5):
                raise RuntimeError("test timed out")
            return "new"
        try:
            value, info = self.cache.get(load)
            self.assertEqual(value, "old")
            self.assertEqual(info["state"], "stale")
            self.assertTrue(started.wait(2))
            self.assertEqual(self.cache.get(load)[0], "old")
            self.assertEqual(len(calls), 1)
        finally:
            release.set()
        with self.cache._cv:
            self.assertTrue(self.cache._cv.wait_for(lambda: not self.cache._running, timeout=2))
        self.assertEqual(self.cache.get(load)[0], "new")

    def test_hard_expiry_rebuilds_instead_of_serving_old_data(self):
        self.cache.get(lambda: "old")
        self.now = 90
        value, info = self.cache.get(lambda: "new")
        self.assertEqual(value, "new")
        self.assertEqual(info["state"], "fresh")

    def test_invalidation_discards_inflight_refresh(self):
        self.cache.get(lambda: "old")
        self.now = 30
        started, release = threading.Event(), threading.Event()
        def load():
            started.set()
            if not release.wait(5):
                raise RuntimeError("test timed out")
            return "invalidated"
        try:
            self.cache.get(load)
            self.assertTrue(started.wait(2))
            self.cache.invalidate()
        finally:
            release.set()
        with self.cache._cv:
            self.assertTrue(self.cache._cv.wait_for(lambda: not self.cache._running, timeout=2))
        self.assertEqual(self.cache.get(lambda: "new")[0], "new")

    def test_failed_cold_load_is_not_reported_fresh(self):
        def broken():
            raise ValueError("failure")
        with self.assertRaises(ValueError):
            self.cache.get(broken)
        with self.assertRaises(RuntimeError):
            self.cache.get(lambda: "new")
        self.now = 6
        self.assertEqual(self.cache.get(lambda: "new")[0], "new")
