"""Small security controls that work for the local Flask deployment.

For horizontally scaled production, replace the in-memory limiter with Redis.
"""

import os
import hashlib
import sqlite3
import time
from contextlib import closing
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from threading import Lock


class MemoryRateLimiter:
    def __init__(self, max_keys: int = 10_000):
        self._events = defaultdict(deque)
        self._lock = Lock()
        self._max_keys = max(1, max_keys)

    def _reserve_key(self, key: str) -> deque:
        if key not in self._events and len(self._events) >= self._max_keys:
            self._events.pop(next(iter(self._events)), None)
        return self._events[key]

    def _prune(self, key: str, window_seconds: int, now: datetime) -> deque:
        events = self._events.get(key)
        if events is None:
            return deque()
        cutoff = now - timedelta(seconds=window_seconds)
        while events and events[0] < cutoff:
            events.popleft()
        if not events:
            self._events.pop(key, None)
            return deque()
        return events

    def available(self, key: str, limit: int, window_seconds: int) -> bool:
        """Check a limit without charging a successful login attempt."""
        now = datetime.now(timezone.utc)
        with self._lock:
            return len(self._prune(key, window_seconds, now)) < limit

    def allowed(self, key: str, limit: int, window_seconds: int) -> bool:
        now = datetime.now(timezone.utc)
        with self._lock:
            events = self._prune(key, window_seconds, now)
            if len(events) >= limit:
                return False
            if key not in self._events:
                events = self._reserve_key(key)
            events.append(now)
            return True

    def clear(self, key: str) -> None:
        with self._lock:
            self._events.pop(key, None)


rate_limiter = MemoryRateLimiter()


class SQLiteRateLimiter:
    """Persist limits across restarts and local workers without storing identifiers."""

    def __init__(self, path: str):
        self.path = str(path)
        with closing(self._connect()) as connection:
            with connection:
                connection.execute('CREATE TABLE IF NOT EXISTS rate_limit_events (key_hash TEXT NOT NULL, occurred REAL NOT NULL, expires REAL NOT NULL)')
                connection.execute('CREATE INDEX IF NOT EXISTS rate_limit_key_time ON rate_limit_events (key_hash, occurred)')
                connection.execute('CREATE INDEX IF NOT EXISTS rate_limit_expiry ON rate_limit_events (expires)')

    def _connect(self):
        return sqlite3.connect(self.path, timeout=5)

    def _check(self, key: str, limit: int, window_seconds: int, consume: bool) -> bool:
        digest = hashlib.sha256(key.encode('utf-8')).hexdigest()
        now = time.time()
        try:
            with closing(self._connect()) as connection:
                with connection:
                    connection.execute('BEGIN IMMEDIATE')
                    connection.execute('DELETE FROM rate_limit_events WHERE expires <= ?', (now,))
                    count = connection.execute(
                        'SELECT COUNT(*) FROM rate_limit_events WHERE key_hash = ? AND occurred >= ?',
                        (digest, now - window_seconds),
                    ).fetchone()[0]
                    if count >= limit:
                        return False
                    if consume:
                        connection.execute('INSERT INTO rate_limit_events VALUES (?, ?, ?)',
                                           (digest, now, now + window_seconds))
                    return True
        except sqlite3.Error:
            return False

    def available(self, key: str, limit: int, window_seconds: int) -> bool:
        return self._check(key, limit, window_seconds, False)

    def allowed(self, key: str, limit: int, window_seconds: int) -> bool:
        return self._check(key, limit, window_seconds, True)

    def clear(self, key: str) -> None:
        digest = hashlib.sha256(key.encode('utf-8')).hexdigest()
        try:
            with closing(self._connect()) as connection:
                with connection:
                    connection.execute('DELETE FROM rate_limit_events WHERE key_hash = ?', (digest,))
        except sqlite3.Error:
            pass


def environment_is_production(environ=None) -> bool:
    """Return true only for an explicit production deployment."""
    environ = environ if environ is not None else os.environ
    value = (environ.get("SENTRIAI_ENV") or environ.get("FLASK_ENV") or "").strip().lower()
    return value in {"production", "prod"}


def trusted_proxy_hops(environ=None) -> int:
    """Return explicitly configured reverse-proxy hops, defaulting to none.

    Forwarded headers are user-controlled unless the application is actually
    behind a known proxy. Keeping this opt-in prevents a direct client from
    pretending that an HTTP request arrived over HTTPS.
    """
    environ = environ if environ is not None else os.environ
    raw_value = str(environ.get("SENTRIAI_TRUST_PROXY_HOPS", "0")).strip()
    try:
        hops = int(raw_value)
    except (TypeError, ValueError) as error:
        raise RuntimeError("SENTRIAI_TRUST_PROXY_HOPS must be an integer from 0 to 3.") from error
    if not 0 <= hops <= 3:
        raise RuntimeError("SENTRIAI_TRUST_PROXY_HOPS must be an integer from 0 to 3.")
    return hops


def validate_production_secret(secret: str | None, environ=None) -> None:
    """Fail closed when a public deployment has no durable session secret."""
    if not environment_is_production(environ):
        return
    if not secret or len(secret) < 32 or secret.startswith("replace-with-"):
        raise RuntimeError(
            "Production requires FLASK_SECRET_KEY with at least 32 random characters. "
            "Do not use the example placeholder."
        )


def validate_production_debug(environ=None) -> None:
    """Reject Flask's development debugger in an explicit production deployment."""
    environ = environ if environ is not None else os.environ
    debug_value = str(environ.get("FLASK_DEBUG", "")).strip().lower()
    if environment_is_production(environ) and debug_value in {"1", "true", "yes", "on"}:
        raise RuntimeError(
            "Production must not enable FLASK_DEBUG. Set FLASK_DEBUG=0 before starting SentriAI."
        )


def security_response_headers(*, https_enabled: bool, script_nonce: str | None = None) -> dict[str, str]:
    """Return browser controls compatible with the app's local assets and fonts."""
    headers = {
        "Content-Security-Policy": (
            "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; "
            "form-action 'self'; img-src 'self' data:; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' data: https://fonts.gstatic.com; "
            "script-src 'self'" + (f" 'nonce-{script_nonce}'" if script_nonce else "") + "; connect-src 'self'"
        ),
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
        "X-Frame-Options": "DENY",
    }
    if https_enabled:
        headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return headers


def client_address(request) -> str:
    """Use proxy forwarding only when the deployment explicitly trusts it."""
    return request.remote_addr or "unknown"
