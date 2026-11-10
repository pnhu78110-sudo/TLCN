"""Small security controls that work for the local Flask deployment.

For horizontally scaled production, replace the in-memory limiter with Redis.
"""

import os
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


def security_response_headers(*, https_enabled: bool) -> dict[str, str]:
    """Return browser controls compatible with the app's local assets and fonts."""
    headers = {
        "Content-Security-Policy": (
            "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; "
            "form-action 'self'; img-src 'self' data:; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' data: https://fonts.gstatic.com; "
            "script-src 'self' 'unsafe-inline'; connect-src 'self'"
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
