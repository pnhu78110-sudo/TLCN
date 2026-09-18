"""Small security controls that work for the local Flask deployment.

For horizontally scaled production, replace the in-memory limiter with Redis.
"""

from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from threading import Lock


class MemoryRateLimiter:
    def __init__(self):
        self._events = defaultdict(deque)
        self._lock = Lock()

    def allowed(self, key: str, limit: int, window_seconds: int) -> bool:
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(seconds=window_seconds)
        with self._lock:
            events = self._events[key]
            while events and events[0] < cutoff:
                events.popleft()
            if len(events) >= limit:
                return False
            events.append(now)
            return True


rate_limiter = MemoryRateLimiter()


def client_address(request) -> str:
    """Use proxy forwarding only when the deployment explicitly trusts it."""
    return request.remote_addr or "unknown"
