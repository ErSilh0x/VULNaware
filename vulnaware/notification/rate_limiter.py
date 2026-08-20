"""Token-bucket rate limiter for Telegram message bursts.

Thread-safe, stdlib-only.  The Telegram Bot API allows up to 30 messages/sec
to different chats and 1 message/sec to the same chat; Vulnaware is
conservative: 20 messages/minute by default (configurable).
"""
from __future__ import annotations

import threading
import time


class TokenBucketLimiter:
    """Blocks until a token is available, then consumes it.

    Starts full.  Refills at *rate_per_minute* tokens per minute.
    """

    def __init__(self, rate_per_minute: int = 20) -> None:
        self._rate = max(1, rate_per_minute)
        self._tokens = float(self._rate)
        self._last_refill = time.monotonic()
        self._lock = threading.Lock()

    def acquire(self) -> None:
        """Block until a send token is available, then consume it.

        The sleep happens outside the lock — a waiter must not block the
        refill for everyone else — but it is *not* done by releasing and
        re-acquiring inside a ``with`` block.  That leaves the lock open across
        the sleep while ``__exit__`` still believes it holds it, so an
        exception raised there unwinds into ``release()`` on an unlocked lock
        and a ``RuntimeError`` masks the original error.  Compute the wait
        under the lock, sleep outside it, then loop.
        """
        while True:
            with self._lock:
                self._refill()
                if self._tokens >= 1.0:
                    self._tokens -= 1.0
                    return
                # How long until one whole token exists, decided while holding
                # the lock so the numbers cannot shift underneath us.
                needed = (1.0 - self._tokens) * 60.0 / self._rate
            time.sleep(max(needed, 0.1))

    def _refill(self) -> None:
        now = time.monotonic()
        elapsed = now - self._last_refill
        self._tokens = min(float(self._rate), self._tokens + elapsed * self._rate / 60.0)
        self._last_refill = now
