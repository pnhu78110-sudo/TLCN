"""Validate and describe GitHub webhook provenance without queueing a scan."""

import hashlib
import hmac
import os
import re
from urllib.parse import urlparse

from models import Project


# GitHub webhook
def verify_github_signature(payload_body: bytes, signature_header: str, secret: str) -> bool:
    """
    Xác thực request THẬT SỰ đến từ GitHub, không phải ai đó giả mạo gọi vào
    endpoint để kích hoạt quét khống. GitHub ký mỗi request bằng HMAC-SHA256
    dùng webhook_secret đã cấu hình - ta tự tính lại chữ ký, so sánh xem có
    khớp không (dùng hmac.compare_digest để tránh timing attack).
    """
    if not isinstance(signature_header, str) or not re.fullmatch(r"sha256=[0-9a-f]{64}", signature_header):
        return False
    expected = "sha256=" + hmac.new(
        secret.encode(), payload_body, hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(expected, signature_header)


def normalize_webhook_public_base_url(value: str) -> str:
    """Accept only a public HTTPS base URL for the GitHub callback address."""
    value = (value or "").strip().rstrip("/")
    if not value:
        return ""
    parsed = urlparse(value)
    hostname = (parsed.hostname or "").lower()
    if (parsed.scheme != "https" or not parsed.netloc or parsed.query or parsed.fragment
            or hostname in {"localhost", "127.0.0.1", "::1"}):
        raise ValueError("URL webhook công khai phải là HTTPS, không dùng localhost và không có query.")
    return value


def webhook_callback_url(project: Project) -> str:
    """Return the externally reachable callback URL when one is configured."""
    configured = project.webhook_public_base_url or os.environ.get("SECPIPE_PUBLIC_URL", "")
    try:
        base_url = normalize_webhook_public_base_url(configured)
    except ValueError:
        base_url = ""
    return f"{base_url}/webhook/{project.id}" if base_url else ""


def canonical_github_repo_url(value: str) -> str:
    """Normalize GitHub HTTPS/SSH URLs before comparing webhook provenance."""
    value = (value or "").strip().rstrip("/")
    if value.startswith("git@github.com:"):
        value = "https://github.com/" + value.split(":", 1)[1]
    parsed = urlparse(value)
    if parsed.hostname and parsed.hostname.lower() == "github.com":
        path = parsed.path.rstrip("/")
        if path.endswith(".git"):
            path = path[:-4]
        return f"github.com{path}".lower()
    return value.removesuffix(".git").lower()
