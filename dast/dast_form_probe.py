"""Read-only detection of conventional server-rendered login forms.

This module intentionally only extracts form *names* and a named submit
button. It never posts credentials, replays hidden tokens, or turns a dynamic
browser flow into a fake Form POST configuration.
"""

from __future__ import annotations

import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit, urlunsplit

import requests


_MAX_HTML_BYTES = 384 * 1024
_FORM_FIELD_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\-\[\]]{0,99}$")
_USER_NAME_HINT = re.compile(r"(?:email|e-mail|user(?:name)?|login|identifier|account)", re.I)
_CSRF_NAME_HINT = re.compile(r"(?:csrf|xsrf|authenticity|anti[_-]?forgery)", re.I)
_SUBMIT_NAME_HINT = re.compile(r"(?:login|log[_-]?in|sign[_-]?in|submit|action)", re.I)


class FormProbeError(ValueError):
    """The login page cannot safely yield a conventional Form POST setup."""

    def __init__(self, message: str, *, kind: str = "unsupported"):
        super().__init__(message)
        self.kind = kind


def _effective_port(parts):
    return parts.port or (443 if parts.scheme.lower() == "https" else 80)


def _same_scope(candidate_url: str, target_url: str) -> bool:
    """Return whether a URL stays at the target origin and path prefix."""
    try:
        candidate, target = urlsplit(candidate_url), urlsplit(target_url)
        if candidate.scheme.lower() != target.scheme.lower():
            return False
        if (candidate.hostname or "").lower() != (target.hostname or "").lower():
            return False
        if _effective_port(candidate) != _effective_port(target):
            return False
        target_path = target.path.rstrip("/")
        return not target_path or candidate.path == target_path or candidate.path.startswith(target_path + "/")
    except ValueError:
        return False


class _FormParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms: list[dict] = []
        self._current: dict | None = None

    @staticmethod
    def _attrs(attrs) -> dict[str, str]:
        return {str(key).lower(): "" if value is None else str(value) for key, value in attrs}

    def handle_starttag(self, tag, attrs):
        values = self._attrs(attrs)
        tag = tag.lower()
        if tag == "form":
            self._current = {
                "method": values.get("method", "get").lower().strip(),
                "action": values.get("action", "").strip(),
                "fields": [],
            }
            self.forms.append(self._current)
            return
        if not self._current:
            return
        if tag == "input":
            name = values.get("name", "").strip()
            if name:
                self._current["fields"].append({
                    "kind": "input", "name": name,
                    "type": values.get("type", "text").lower().strip(),
                    "value": values.get("value", ""),
                })
        elif tag == "button":
            name = values.get("name", "").strip()
            button_type = values.get("type", "submit").lower().strip()
            if name and button_type == "submit":
                self._current["fields"].append({
                    "kind": "button", "name": name, "type": "submit",
                    "value": values.get("value", ""),
                })

    def handle_endtag(self, tag):
        if tag.lower() == "form":
            self._current = None


def _field_name(field: dict) -> str:
    return str(field.get("name") or "").strip()


def _select_login_form(forms: list[dict]) -> dict:
    candidates = []
    for form in forms:
        password = next((field for field in form["fields"]
                         if field.get("kind") == "input" and field.get("type") == "password"
                         and _FORM_FIELD_NAME.fullmatch(_field_name(field))), None)
        if password:
            candidates.append((form, password))
    if not candidates:
        raise FormProbeError(
            "Không tìm thấy form HTML có ô password. Trang có thể dùng JavaScript/SSO; hãy dùng Đăng nhập trình duyệt hoặc API/JWT.",
            kind="not_form",
        )
    post_candidates = [item for item in candidates if item[0].get("method") == "post"]
    if not post_candidates:
        raise FormProbeError(
            "Đã thấy ô password nhưng form không dùng POST. Không tự cấu hình Form POST; hãy kiểm tra flow đăng nhập.",
            kind="not_form",
        )
    # Prefer a recognizable POST login form.
    def rank(item):
        form, _password = item
        user_hint = any(_USER_NAME_HINT.search(_field_name(field)) for field in form["fields"]
                        if field.get("kind") == "input" and field.get("type") in {"email", "text", "tel"})
        return 0 if user_hint else 1
    return sorted(post_candidates, key=rank)[0][0]


def _choose_username_field(fields: list[dict]) -> str | None:
    candidates = [field for field in fields
                  if field.get("kind") == "input"
                  and field.get("type") in {"email", "text", "tel"}
                  and _FORM_FIELD_NAME.fullmatch(_field_name(field))]
    if not candidates:
        return None
    candidates.sort(key=lambda field: (
        0 if _USER_NAME_HINT.search(_field_name(field)) else 1,
        0 if field.get("type") == "email" else 1,
    ))
    return _field_name(candidates[0])


def _choose_csrf_field(fields: list[dict]) -> str | None:
    for field in fields:
        if (field.get("kind") == "input" and field.get("type") == "hidden"
                and _FORM_FIELD_NAME.fullmatch(_field_name(field))
                and _CSRF_NAME_HINT.search(_field_name(field))):
            return _field_name(field)
    return None


def _choose_submit_fields(fields: list[dict]) -> list[str]:
    """Return at most one named submit field; do not replay arbitrary hidden data."""
    candidates = [field for field in fields
                  if field.get("type") == "submit" and _FORM_FIELD_NAME.fullmatch(_field_name(field))]
    if not candidates:
        return []
    candidates.sort(key=lambda field: 0 if _SUBMIT_NAME_HINT.search(_field_name(field)) else 1)
    chosen = candidates[0]
    # Copy only literal submit fields; keep CSRF dynamic.
    return [f"{_field_name(chosen)}={str(chosen.get('value') or '')}"]


def _read_html(response) -> str:
    content_type = str(response.headers.get("Content-Type", "")).lower()
    if content_type and "html" not in content_type:
        raise FormProbeError("Login URL không trả về HTML; hãy chọn API JSON/JWT hoặc nhập đúng trang đăng nhập.", kind="not_form")
    chunks, total = [], 0
    for chunk in response.iter_content(chunk_size=16_384, decode_unicode=False):
        if not chunk:
            continue
        total += len(chunk)
        if total > _MAX_HTML_BYTES:
            raise FormProbeError("Trang đăng nhập quá lớn để tự nhận form an toàn.", kind="unsupported")
        chunks.append(chunk)
    charset = getattr(response, "encoding", None) or "utf-8"
    return b"".join(chunks).decode(charset, errors="replace")


def detect_form_post_fields(target_url: str, login_url: str, *, http_get=requests.get) -> dict:
    """Fetch an in-scope login page and return conservative Form POST suggestions.

    The caller must validate target authorization. No credentials are accepted
    by this function and no HTTP POST is ever made.
    """
    if not _same_scope(login_url, target_url):
        raise FormProbeError("Login URL phải cùng domain, port và path scope với Target DAST.", kind="scope")
    response = None
    current_url = login_url
    try:
        # Validate redirects before following them.
        for _redirect_count in range(4):
            response = http_get(
                current_url, timeout=(3, 10), allow_redirects=False,
                headers={"User-Agent": "SentriAI-Form-Probe/1.0", "Accept": "text/html,application/xhtml+xml"},
                stream=True,
            )
            if not (300 <= response.status_code < 400):
                break
            location = str(response.headers.get("Location") or "").strip()
            close = getattr(response, "close", None)
            if callable(close):
                close()
            response = None
            if not location:
                raise FormProbeError("Trang đăng nhập chuyển hướng không có URL đích.", kind="redirect")
            current_url = urljoin(current_url, location)
            if not _same_scope(current_url, target_url):
                raise FormProbeError("Trang đăng nhập chuyển hướng ra ngoài phạm vi Target DAST.", kind="redirect")
        else:
            raise FormProbeError("Trang đăng nhập chuyển hướng quá nhiều lần.", kind="redirect")
    except requests.RequestException as error:
        raise FormProbeError("Không thể mở trang đăng nhập để tự nhận form. Kiểm tra URL và ứng dụng đang chạy.", kind="unavailable") from error
    if response is None:
        raise FormProbeError("Không thể mở trang đăng nhập để tự nhận form.", kind="unavailable")
    try:
        if response.status_code < 200 or response.status_code >= 400:
            raise FormProbeError(f"Login URL trả HTTP {response.status_code}; chưa thể đọc form.", kind="http_status")
        final_url = str(getattr(response, "url", "") or current_url)
        if not _same_scope(final_url, target_url):
            raise FormProbeError("Trang đăng nhập chuyển hướng ra ngoài phạm vi Target DAST.", kind="redirect")
        html = _read_html(response)
    finally:
        close = getattr(response, "close", None)
        if callable(close):
            close()

    parser = _FormParser()
    try:
        parser.feed(html)
        parser.close()
    except Exception as error:  # HTMLParser is tolerant; this is defensive.
        raise FormProbeError("Không thể phân tích HTML trang đăng nhập.", kind="unsupported") from error
    form = _select_login_form(parser.forms)
    fields = form["fields"]
    password = next(field for field in fields
                    if field.get("kind") == "input" and field.get("type") == "password"
                    and _FORM_FIELD_NAME.fullmatch(_field_name(field)))
    username = _choose_username_field(fields)
    if not username:
        raise FormProbeError("Đã thấy ô password nhưng không nhận ra ô email/username; không tự đoán bãi.", kind="not_form")
    action = str(form.get("action") or "").strip()
    action_url = urljoin(final_url, action) if action else final_url
    action_parts = urlsplit(action_url)
    action_url = urlunsplit((action_parts.scheme, action_parts.netloc, action_parts.path, action_parts.query, ""))
    if not _same_scope(action_url, target_url):
        # Keep the current page when the action is out of scope.
        action_url = final_url
        warning = "Form action nằm ngoài phạm vi target nên không được tự điền."
    else:
        warning = None
    result = {
        "login_url": action_url,
        "username_field": username,
        "password_field": _field_name(password),
        "csrf_field": _choose_csrf_field(fields) or "",
        "extra_fields": "\n".join(_choose_submit_fields(fields)),
        "form_method": "POST",
        "form_count": len(parser.forms),
    }
    if warning:
        result["warning"] = warning
    return result
