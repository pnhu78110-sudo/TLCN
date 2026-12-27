"""Conservative same-origin and path checks for DAST URLs."""

import re
from urllib.parse import urlsplit


def _safe_path(path):
    path = path or '/'
    if (not path.startswith('/') or '\\' in path or '//' in path
            or re.search(r'(?i)%(?:2e|2f|5c|25|00)', path)
            or any(ord(char) < 32 for char in path)
            or any(part in {'.', '..'} for part in path.split('/'))):
        return None
    return path


def is_dast_url_in_scope(url, target):
    try:
        candidate, configured = urlsplit(url), urlsplit(target)
        if (candidate.scheme.lower() not in {'http', 'https'}
                or candidate.scheme.lower() != configured.scheme.lower()
                or not candidate.hostname or not configured.hostname
                or candidate.hostname.lower() != configured.hostname.lower()
                or candidate.username or candidate.password or configured.username or configured.password):
            return False
        def port(parts):
            return parts.port or (443 if parts.scheme.lower() == 'https' else 80)
        if port(candidate) != port(configured):
            return False
        path, base = _safe_path(candidate.path), _safe_path(configured.path)
        if path is None or base is None:
            return False
        base = base.rstrip('/')
        return not base or path == base or path.startswith(base + '/')
    except (TypeError, ValueError):
        return False
