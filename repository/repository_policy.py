"""Repository URL validation and safe display helpers."""

from __future__ import annotations

import os
import re
from urllib.parse import urlsplit, urlunsplit


class RepositoryUrlError(ValueError):
    """The supplied repository URL is not safe for SentriAI to clone."""


_DEFAULT_HOSTS = {"github.com", "gitlab.com", "bitbucket.org"}
_HOST_RE = re.compile(r"^[a-z0-9][a-z0-9.-]*[a-z0-9]$")
_PATH_RE = re.compile(r"^/[A-Za-z0-9._~/-]+$")
_SSH_RE = re.compile(r"^git@(?P<host>[A-Za-z0-9.-]+):(?P<path>[A-Za-z0-9._~/-]+)$")


def allowed_repository_hosts(environ=None) -> set[str]:
    environ = environ if environ is not None else os.environ
    configured = {
        item.strip().lower()
        for item in (environ.get("SENTRIAI_ALLOWED_GIT_HOSTS") or "").split(",")
        if item.strip()
    }
    return configured or set(_DEFAULT_HOSTS)


def validate_project_name(value: str, *, maximum: int = 150) -> str:
    name = (value or "").strip()
    if not name or len(name) > maximum or any(ord(char) < 32 for char in name):
        raise ValueError("Tên dự án phải có từ 1 đến 150 ký tự hợp lệ.")
    return name


def _validate_host(host: str, allowed_hosts: set[str]) -> str:
    normalized = (host or "").lower().rstrip(".")
    if not _HOST_RE.fullmatch(normalized) or normalized not in allowed_hosts:
        raise RepositoryUrlError(
            "Repository chỉ hỗ trợ URL GitHub, GitLab hoặc Bitbucket đã được cho phép."
        )
    return normalized


def _validate_path(path: str) -> str:
    normalized = path.rstrip("/")
    segments = normalized.split("/")[1:]
    if (not _PATH_RE.fullmatch(normalized) or len(segments) != 2 or
            any(segment in {"", ".", ".."} for segment in segments)):
        raise RepositoryUrlError("Đường dẫn repository không hợp lệ.")
    return normalized


def normalize_repository_url(value: str, environ=None) -> str:
    """Validate and canonicalise a public HTTPS or SSH clone URL."""
    raw = (value or "").strip()
    if not raw or len(raw) > 500 or any(ord(char) < 32 for char in raw):
        raise RepositoryUrlError("Git repository URL phải có tối đa 500 ký tự hợp lệ.")
    allowed_hosts = allowed_repository_hosts(environ)
    ssh_match = _SSH_RE.fullmatch(raw)
    if ssh_match:
        host = _validate_host(ssh_match.group("host"), allowed_hosts)
        path = _validate_path("/" + ssh_match.group("path"))
        return f"git@{host}:{path.lstrip('/')}"
    try:
        parsed = urlsplit(raw)
        port = parsed.port
    except ValueError as error:
        raise RepositoryUrlError("Repository URL không hợp lệ.") from error
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise RepositoryUrlError("Repository phải dùng HTTPS hoặc SSH Git, không kèm tài khoản/mật khẩu.")
    if port is not None or parsed.query or parsed.fragment:
        raise RepositoryUrlError("Repository không được kèm cổng, query hoặc fragment.")
    host = _validate_host(parsed.hostname, allowed_hosts)
    path = _validate_path(parsed.path)
    return urlunsplit(("https", host, path, "", ""))


def repository_url_for_display(value: str) -> str:
    """Render legacy URLs without revealing embedded credentials."""
    raw = (value or "").strip()
    ssh_match = _SSH_RE.fullmatch(raw)
    if ssh_match:
        return f"git@{ssh_match.group('host').lower()}:{ssh_match.group('path').rstrip('/')}"
    try:
        parsed = urlsplit(raw)
    except ValueError:
        return "Repository URL không hợp lệ"
    if parsed.scheme in {"http", "https"} and parsed.hostname:
        return urlunsplit((parsed.scheme, parsed.hostname.lower(), parsed.path.rstrip("/"), "", ""))
    return "Repository URL không hợp lệ"
