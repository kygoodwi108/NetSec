"""Process-local single-flight stale-while-revalidate cache.

Only cache read-only aggregate data. A hard expiry prevents indefinite stale
results. Invalidation discards in-flight results from the previous generation.
"""
import threading
import time


class SnapshotCache:
    def __init__(self, ttl=25, max_age=90, clock=time.monotonic):
        if not 0 < ttl < max_age:
            raise ValueError("invalid cache lifetimes")
        self.ttl, self.max_age, self.clock = ttl, max_age, clock
        self._cv = threading.Condition()
        self._value = None
        self._at = 0.0
        self._generation = 0
        self._running = False
        self._retry_at = 0.0

    def invalidate(self):
        with self._cv:
            self._generation += 1
            self._value = None
            self._retry_at = 0.0
            self._cv.notify_all()

    def _build(self, loader, generation):
        try:
            value = loader()
        except BaseException:
            with self._cv:
                if generation == self._generation:
                    self._retry_at = self.clock() + 5
                self._running = False
                self._cv.notify_all()
            raise
        with self._cv:
            if generation == self._generation:
                self._value, self._at = value, self.clock()
                self._retry_at = 0.0
            self._running = False
            self._cv.notify_all()

    def _background(self, loader, generation):
        try:
            self._build(loader, generation)
        except Exception as exc:
            print("NetSec cache refresh failed:", type(exc).__name__, flush=True)

    def get(self, loader):
        """Return (value, cache metadata); one loader at a time."""
        while True:
            with self._cv:
                now = self.clock()
                age = max(0.0, now - self._at)
                if self._value is not None and age < self.max_age:
                    if age >= self.ttl and not self._running and now >= self._retry_at:
                        self._running = True
                        worker = threading.Thread(target=self._background,
                            args=(loader, self._generation), daemon=True)
                        try:
                            worker.start()
                        except Exception:
                            self._running = False
                            self._retry_at = now + 5
                    return self._value, {"age_seconds": round(age, 3),
                        "state": "stale" if age >= self.ttl else "fresh",
                        "refreshing": self._running, "max_age_seconds": self.max_age}
                if self._running:
                    self._cv.wait()
                    continue
                if now < self._retry_at:
                    raise RuntimeError("snapshot refresh temporarily unavailable")
                self._running = True
                generation = self._generation
            self._build(loader, generation)
