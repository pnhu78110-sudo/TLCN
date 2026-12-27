import re
from urllib.parse import unquote, urlsplit


_REDACTED = re.compile(r"\[(?:redacted|masked|filtered|removed)[^\]]*\]", re.IGNORECASE)
_ACTION = (
    r"(?:admin|administrator|management|moderation|moderate|action|actions|ban|unban|edit|create|"
    r"add|save|update|delete|remove|enable|disable|rotate|reset|revoke|upload|submit|"
    r"approve|reject|publish|unpublish|confirm|cancel|activate|deactivate|logout|log-out|signout|sign-out|"
    r"write|block|unblock|purge|merge|assign|unassign|invite|subscribe|unsubscribe|checkout|purchase|pay|resend)"
)
_ACTION_PATH = re.compile(rf"(?:^|[/._-]){_ACTION}(?:$|[/._-])", re.IGNORECASE)
_VERIFY_ACTION = re.compile(
    r"(?:^|[/._-])(?:new|change|modify|destroy|password|passwd|pwd|changePassword|resetPassword|"
    r"passwordChange|passwordReset|sign[._-]?out|log[._-]?out|log[._-]?in|sign[._-]?in|"
    r"register|sign[._-]?up|forgot)(?:$|[/._-])", re.IGNORECASE,
)
UNSAFE_VERIFY_MESSAGE = (
    "Baseline yêu cầu URL kiểm tra phiên là đường dẫn đọc, không có tham số truy vấn "
    "hoặc dấu hiệu thay đổi dữ liệu hay phiên đăng nhập."
)
_NAVIGATION_PATH = re.compile(r"/[a-zA-Z0-9/._~-]*\Z")
_HTTP_AUTHORITY = re.compile(r"(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(?::[0-9]+)?\Z")
_AUTHORITY = r"https?://[^/?#]+"
BASELINE_EXCLUDE_PATHS = (
    rf"(?i)^{_AUTHORITY}(?:(?:/[^?#]*)?[?#].*|/[a-zA-Z0-9/._~-]*[^a-zA-Z0-9/._~-].*|/(?:.*/)?/.*)$",
    rf"(?i)^{_AUTHORITY}/(?:[^?#]*[/._-])?{_ACTION}(?:[/._-].*)?$",
)


def _decode_url(value):
    for _ in range(4):
        decoded = unquote(value)
        if decoded == value:
            break
        value = decoded
    return value


def has_dast_execution_placeholder(value):
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            pending.extend(item)
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)
        elif isinstance(item, str) and _REDACTED.search(_decode_url(item)):
            return True
    return False


def is_executable_dast_url(value):
    """Validate an execution URL without normalizing evidence or disclosing its values."""
    if not isinstance(value, str) or not value or re.search(r"[\s\x00-\x1f\x7f\\]|%(?![0-9A-Fa-f]{2})", value):
        return False
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError:
        return False
    if (parsed.scheme not in {"http", "https"} or not _HTTP_AUTHORITY.fullmatch(parsed.netloc)
            or "#" in value or (port is not None and port < 1)):
        return False
    if re.search(r"[<>\[\]{}|^`\"\\]", parsed.path + parsed.query):
        return False
    decoded = _decode_url(parsed.path + "?" + parsed.query)
    return not (_REDACTED.search(decoded) or re.search(r"[<>{}\\\x00-\x1f\x7f]|%[a-fA-F0-9]{2}", decoded))


def is_baseline_navigation(url):
    """Limit automatic browsing to simple paths without known action markers."""
    if not is_executable_dast_url(url) or "?" in url:
        return False
    path = urlsplit(url).path or "/"
    return bool(_NAVIGATION_PATH.fullmatch(path) and "//" not in path and not _ACTION_PATH.search(path))


def is_read_only_verify_url(url):
    """Reject unsafe session controls without changing the crawler's policy."""
    if not is_baseline_navigation(url):
        return False
    path = urlsplit(url).path
    return not _VERIFY_ACTION.search(path) and not any(part in {".", ".."} for part in path.split("/"))

BASELINE_PUBLIC_ONLY = "Baseline chỉ hỗ trợ quét công khai và không sử dụng tài khoản kiểm thử."
BASELINE_RESAVE = "Hãy lưu lại cấu hình Baseline công khai trước khi kiểm tra hoặc quét."


def baseline_auth_blocked(profile, configured):
    return profile == "baseline" and bool(configured)


def baseline_request_error(form, project=None):
    """Reject account fields before looking up credentials, including conflicting profiles."""
    profiles = form.getlist("dast_profile")
    saved = getattr(project, "dast_profile", None) or "baseline"
    if len(profiles) > 1:
        return "DAST profile không hợp lệ."
    if (profiles or [saved])[0] == "baseline" or (project is not None and saved == "baseline"):
        if any(key.lower().startswith("dast_auth_") or key.lower() in {
                "confirm_login_url", "confirm_verify_url", "confirm_mode",
                "username", "password", "token", "authorization", "cookie", "auth"
        } for key in form):
            return BASELINE_PUBLIC_ONLY
    if project is not None and baseline_auth_blocked(saved, project.dast_auth_enabled):
        return BASELINE_RESAVE
    return None


def auth_issue(profile, auth, extra_origin=None, target=None):
    """Return a public, non-secret configuration error, never a login verdict."""
    if not auth:
        return None
    mode = auth.get('mode')
    if baseline_auth_blocked(profile, auth):
        return "AUTH_MODE_UNSUPPORTED", BASELINE_PUBLIC_ONLY, BASELINE_RESAVE
    if extra_origin and mode not in {'browser', 'api_jwt', 'oauth2_password'}:
        return 'AUTH_MODE_UNSUPPORTED', 'Phương thức không hỗ trợ hai địa chỉ gốc', 'Kiểm tra cấu hình xác thực. Form POST chỉ hỗ trợ một địa chỉ gốc.'
    if target and auth.get("login_url") and auth.get("verify_url"):
        from .dast_scope import is_dast_url_in_scope
        origins = [target]
        if extra_origin and mode in {"api_jwt", "oauth2_password"}:
            origins = [extra_origin]
        if (not is_dast_url_in_scope(auth["login_url"], origins[0]) or
                not any(is_dast_url_in_scope(auth["verify_url"], base) for base in
                        (origins + ([extra_origin] if mode == "browser" and extra_origin else [])))):
            return "AUTH_ORIGIN_MISMATCH", "Địa chỉ xác thực ngoài phạm vi", "Kiểm tra máy chủ, cổng và đường dẫn đã cấp quyền."
    return None
