"""Conservative automatic selection of a DAST authentication strategy.

The configuration screen should not make a user identify implementation
details such as a PHP submit flag or whether a repository is an SPA.  This
module chooses a *stored* strategy from evidence available locally:

* a real, same-scope HTML login form wins over every heuristic;
* source architecture is used only as a fallback for modern browser flows;
* an explicit OAuth token endpoint or API-shaped login URL is treated as an
  API flow, with conventional non-secret defaults.

It never submits credentials.  The existing readiness check is still the
first operation that verifies a login with the supplied test account.
"""

from __future__ import annotations

import json
import re
from urllib.parse import urljoin, urlsplit

import requests

from .dast_form_probe import FormProbeError, detect_form_post_fields
from .dast_scope import is_dast_url_in_scope


_OAUTH_PATH = re.compile(r"(?:^|/)(?:oauth2?|openid-connect|connect)/(?:token|v\d+/token)(?:/|$)|(?:^|/)token(?:/|$)", re.I)
_API_PATH = re.compile(r"(?:^|/)(?:api|v\d+)(?:/|$)|(?:login|signin|sign-in|auth)(?:/|$)", re.I)
_MODERN_ARCHITECTURES = {"spa", "full_stack_hybrid", "spa_separate_backend"}
_MAX_OPENAPI_BYTES = 512 * 1024
_OPENAPI_CANDIDATES = ("openapi.json", "swagger.json", "v3/api-docs", "api-docs", "docs")
_USERNAME_KEYS = ("email", "username", "identifier", "login", "account", "user")
_PASSWORD_KEYS = ("password", "passcode", "passwd")
_TOKEN_KEY = re.compile(r"^(?:access[_-]?token|token|jwt|id[_-]?token)$", re.I)


def _effective_port(parts) -> int:
    return parts.port or (443 if parts.scheme.lower() == "https" else 80)


def _same_scope(candidate_url: str, target_url: str) -> bool:
    """Keep the optional OpenAPI read inside the submitted target scope."""
    return is_dast_url_in_scope(candidate_url, target_url)


def _openapi_urls(target_url: str, explicit_url: str = "") -> list[str]:
    """Return bounded same-scope JSON candidates, explicit URL first."""
    candidates = [explicit_url.strip()] if explicit_url and explicit_url.strip() else []
    base = target_url.rstrip("/") + "/"
    candidates.extend(urljoin(base, path) for path in _OPENAPI_CANDIDATES)
    unique = []
    for candidate in candidates:
        if candidate and candidate not in unique and _same_scope(candidate, target_url):
            unique.append(candidate)
    return unique


def _read_json_response(response) -> dict | None:
    """Decode a small JSON object without trusting an unbounded response body."""
    content_type = str(getattr(response, "headers", {}).get("Content-Type", "")).lower()
    if content_type and "json" not in content_type:
        return None
    chunks, total = [], 0
    iterator = getattr(response, "iter_content", None)
    if not callable(iterator):
        try:
            document = response.json()
        except (AttributeError, TypeError, ValueError):
            return None
        return document if isinstance(document, dict) else None
    for chunk in iterator(chunk_size=16_384, decode_unicode=False):
        if not chunk:
            continue
        total += len(chunk)
        if total > _MAX_OPENAPI_BYTES:
            return None
        chunks.append(chunk)
    try:
        document = json.loads(b"".join(chunks).decode(getattr(response, "encoding", None) or "utf-8"))
    except (TypeError, UnicodeDecodeError, ValueError):
        return None
    return document if isinstance(document, dict) else None


def _load_openapi_document(target_url: str, explicit_url: str = "", *, http_get=requests.get) -> dict | None:
    """Best-effort same-scope JSON OpenAPI read used only for auth field hints.

    This is deliberately independent from the ZAP OpenAPI import.  Saving a
    DAST configuration must not require Docker/ZAP, and an unavailable or
    unsupported document must never stop a normal web configuration.
    """
    candidates = _openapi_urls(target_url, explicit_url)
    seen = set()
    while candidates:
        candidate = candidates.pop(0)
        if candidate in seen:
            continue
        seen.add(candidate)
        response = None
        try:
            response = http_get(
                candidate, timeout=(1.5, 2), allow_redirects=False,
                headers={"User-Agent": "SentriAI-OpenAPI-Auth-Hints/1.0", "Accept": "application/json"},
                stream=True,
            )
            if not (200 <= response.status_code < 300):
                continue
            final_url = str(getattr(response, "url", "") or candidate)
            if not _same_scope(final_url, target_url):
                continue
            content_type = str(getattr(response, 'headers', {}).get('Content-Type', '')).lower()
            if 'html' in content_type and urlsplit(candidate).path.rstrip('/').endswith('/docs'):
                chunks, size = [], 0
                for chunk in response.iter_content(chunk_size=16_384, decode_unicode=False):
                    if not chunk:
                        continue
                    size += len(chunk)
                    if size > _MAX_OPENAPI_BYTES:
                        break
                    chunks.append(chunk)
                if size <= _MAX_OPENAPI_BYTES:
                    html = b''.join(chunks).decode('utf-8', 'replace')
                    if 'SwaggerUIBundle' in html:
                        match = re.search(r'''\burl\s*:\s*["']([^"']+)["']''', html)
                        spec = urljoin(candidate, match.group(1)) if match else ''
                        if spec and _same_scope(spec, target_url) and not urlsplit(spec).query and not urlsplit(spec).fragment:
                            candidates.insert(0, spec)
                continue
            document = _read_json_response(response)
            if isinstance(document, dict) and isinstance(document.get("paths"), dict) and (
                    isinstance(document.get("openapi"), str) or isinstance(document.get("swagger"), str)):
                return document
        except requests.RequestException:
            # OpenAPI is optional; readiness reports connection errors.
            return None
        finally:
            close = getattr(response, "close", None)
            if callable(close):
                close()
    return None


def _resolve_local_ref(document: dict, value, seen: set[str] | None = None):
    """Resolve only a local JSON pointer; never retrieve a remote reference."""
    if not isinstance(value, dict):
        return value
    ref = value.get("$ref")
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return value
    seen = seen or set()
    if ref in seen:
        return value
    current = document
    try:
        for part in ref[2:].split("/"):
            current = current[part.replace("~1", "/").replace("~0", "~")]
    except (KeyError, TypeError):
        return value
    return _resolve_local_ref(document, current, seen | {ref})


def _schema_properties(document: dict, schema) -> dict:
    schema = _resolve_local_ref(document, schema)
    if not isinstance(schema, dict):
        return {}
    properties = schema.get("properties")
    if isinstance(properties, dict):
        return properties
    # Common OpenAPI composition: retain a shallow, deterministic merge.
    merged = {}
    for item in schema.get("allOf", []) if isinstance(schema.get("allOf"), list) else []:
        merged.update(_schema_properties(document, item))
    return merged


def _operation_for_login(document: dict, target_url: str, login_url: str) -> dict | None:
    paths = document.get("paths")
    if not isinstance(paths, dict):
        return None
    login_path = urlsplit(login_url).path.rstrip("/") or "/"
    target_path = urlsplit(target_url).path.rstrip("/")
    candidates = [login_path]
    if target_path and login_path.startswith(target_path + "/"):
        candidates.append(login_path[len(target_path):] or "/")
    for path, path_item in paths.items():
        if not isinstance(path, str) or path.rstrip("/") not in candidates:
            continue
        path_item = _resolve_local_ref(document, path_item)
        if not isinstance(path_item, dict):
            continue
        for method in ("post", "put"):
            operation = _resolve_local_ref(document, path_item.get(method))
            if isinstance(operation, dict):
                return operation
    return None


def _request_schema(document: dict, operation: dict):
    request_body = _resolve_local_ref(document, operation.get("requestBody"))
    if isinstance(request_body, dict):
        content = request_body.get("content")
        if isinstance(content, dict):
            for content_type, media in content.items():
                if "json" not in str(content_type).lower() or not isinstance(media, dict):
                    continue
                return media.get("schema")
    # Swagger 2.0 body parameter.
    parameters = operation.get("parameters")
    if isinstance(parameters, list):
        for parameter in parameters:
            parameter = _resolve_local_ref(document, parameter)
            if isinstance(parameter, dict) and parameter.get("in") == "body":
                return parameter.get("schema")
    return None


def _response_schema(document: dict, operation: dict):
    responses = operation.get("responses")
    if not isinstance(responses, dict):
        return None
    for status in ("200", "201", "202", "default"):
        response = _resolve_local_ref(document, responses.get(status))
        if not isinstance(response, dict):
            continue
        content = response.get("content")
        if isinstance(content, dict):
            for content_type, media in content.items():
                if "json" in str(content_type).lower() and isinstance(media, dict):
                    return media.get("schema")
        if response.get("schema") is not None:  # Swagger 2.0
            return response.get("schema")
    return None


def _preferred_property(properties: dict, choices: tuple[str, ...]) -> str | None:
    if not isinstance(properties, dict):
        return None
    lowered = {str(name).lower(): str(name) for name in properties}
    for choice in choices:
        if choice in lowered:
            return lowered[choice]
    return None


def _token_path(document: dict, schema, prefix: str = "", depth: int = 0) -> str | None:
    if depth > 3:
        return None
    properties = _schema_properties(document, schema)
    candidates = []
    for name, child in properties.items():
        name = str(name)
        path = f"{prefix}.{name}" if prefix else name
        if _TOKEN_KEY.fullmatch(name):
            # Prefer an access token over generic or refresh tokens.
            rank = 0 if re.fullmatch(r"access[_-]?token", name, re.I) else 1
            candidates.append((rank, path))
        nested = _token_path(document, child, path, depth + 1)
        if nested:
            candidates.append((2, nested))
    return sorted(candidates, key=lambda item: (item[0], item[1]))[0][1] if candidates else None


def _openapi_auth_hints(document: dict | None, target_url: str, login_url: str) -> dict:
    """Extract only declarative field *names* from an inline OpenAPI operation."""
    if not isinstance(document, dict):
        return {}
    operation = _operation_for_login(document, target_url, login_url)
    if not operation:
        return {}
    try:
        request_properties = _schema_properties(document, _request_schema(document, operation))
    except RecursionError:
        return {}
    username_field = _preferred_property(request_properties, _USERNAME_KEYS)
    password_field = _preferred_property(request_properties, _PASSWORD_KEYS)
    try:
        token_path = _token_path(document, _response_schema(document, operation))
    except RecursionError:
        token_path = None
    hints = {key: value for key, value in {
        "username_field": username_field,
        "password_field": password_field,
        "token_path": token_path,
    }.items() if value}
    if hints:
        hints["source"] = "OpenAPI/Swagger cùng phạm vi"
    return hints


def _looks_like_oauth_token_url(login_url: str) -> bool:
    return bool(_OAUTH_PATH.search(urlsplit(login_url).path or ""))


def _openapi_password_token_url(document, target_url, login_url):
    if not isinstance(document, dict):
        return False
    components = document.get('components')
    schemes = components.get('securitySchemes', {}) if isinstance(components, dict) else {}
    if not isinstance(schemes, dict):
        return False
    for scheme in schemes.values():
        scheme = _resolve_local_ref(document, scheme)
        flows = scheme.get('flows', {}) if isinstance(scheme, dict) and scheme.get('type') == 'oauth2' else {}
        password = flows.get('password', {}) if isinstance(flows, dict) else {}
        token_url = password.get('tokenUrl') if isinstance(password, dict) else None
        if isinstance(token_url, str):
            try:
                resolved = urljoin(target_url.rstrip('/') + '/', token_url)
            except ValueError:
                continue
            if _same_scope(resolved, target_url) and resolved.rstrip('/') == login_url.rstrip('/'):
                return True
    return False


def _looks_like_api_url(login_url: str) -> bool:
    return bool(_API_PATH.search(urlsplit(login_url).path or ""))


def _api_username_field(username: str) -> str:
    """Choose the least surprising standard key without inspecting a secret."""
    return "email" if "@" in (username or "") else "username"


def detect_dast_auth_configuration(
    target_url: str,
    login_url: str,
    *,
    username: str = "",
    architecture: dict | None = None,
    api_definition_url: str = "",
    form_detector=detect_form_post_fields,
    openapi_loader=_load_openapi_document,
    api_backend_hint=False,
) -> dict:
    """Return a non-secret DAST authentication configuration suggestion.

    The return value intentionally contains names and mode only.  Passwords,
    tokens and values from hidden fields are never read, returned or stored by
    this helper.
    """
    openapi_document = None
    openapi_loaded = False
    try:
        form = form_detector(target_url, login_url)
    except FormProbeError as error:
        if getattr(error, 'kind', '') == 'method_not_allowed' and not api_backend_hint:
            openapi_document = openapi_loader(target_url, api_definition_url) if openapi_loader else None
            openapi_loaded = True
            hints = _openapi_auth_hints(openapi_document, target_url, login_url)
            if not (_looks_like_oauth_token_url(login_url) or
                    _openapi_password_token_url(openapi_document, target_url, login_url)) and not (
                    hints.get('username_field') and hints.get('password_field')):
                raise
        # Keep an unreachable login URL as an explicit error.
        if getattr(error, "kind", "unsupported") in {
            "scope", "unavailable", "http_status", "redirect",
        }:
            raise
    else:
        return {
            "mode": "form",
            "login_url": form["login_url"],
            "username_field": form["username_field"],
            "password_field": form["password_field"],
            "csrf_field": form["csrf_field"],
            "extra_fields": form["extra_fields"],
            "token_path": "token",
            "header_name": "Authorization",
            "header_prefix": "Bearer ",
            "label": "Form POST",
            "reason": "Đã đọc được form POST có ô tài khoản và mật khẩu từ trang đăng nhập.",
        }

    classification = str((architecture or {}).get("classification") or "")
    # Prefer same-scope OpenAPI field hints when available.
    if not openapi_loaded:
        openapi_document = openapi_loader(target_url, api_definition_url) if openapi_loader else None
    openapi_hints = _openapi_auth_hints(openapi_document, target_url, login_url)
    username_field = _api_username_field(username)
    username_field = openapi_hints.get("username_field", username_field)
    password_field = openapi_hints.get("password_field", "password")
    token_path = openapi_hints.get("token_path", "token")
    hint_reason = (" " + openapi_hints["source"] + " đã cung cấp tên field/token."
                   if openapi_hints else "")
    if _looks_like_oauth_token_url(login_url) or _openapi_password_token_url(openapi_document, target_url, login_url):
        return {
            "mode": "oauth2_password",
            "login_url": login_url,
            "username_field": openapi_hints.get("username_field", "username"),
            "password_field": password_field,
            "csrf_field": "",
            "extra_fields": "",
            "token_path": openapi_hints.get("token_path", "access_token"),
            "header_name": "Authorization",
            "header_prefix": "Bearer ",
            "label": "OAuth2 Password Flow",
            "reason": "URL đăng nhập có dạng OAuth2/OIDC token endpoint." + hint_reason,
        }
    # Prefer repository evidence over an API-like login path.
    if classification in _MODERN_ARCHITECTURES and not api_backend_hint:
        return {
            "mode": "browser",
            "login_url": login_url,
            "username_field": "",
            "password_field": "",
            "csrf_field": "",
            "extra_fields": "",
            "token_path": "token",
            "header_name": "Authorization",
            "header_prefix": "Bearer ",
            "label": "Đăng nhập trình duyệt",
            "reason": "Mã nguồn có dấu hiệu SPA/full-stack; không thấy form POST truyền thống.",
        }
    if api_backend_hint or _looks_like_api_url(login_url) or classification == "api_service_or_unknown":
        return {
            "mode": "api_jwt",
            "login_url": login_url,
            "username_field": username_field,
            "password_field": password_field,
            "csrf_field": "",
            "extra_fields": "",
            "token_path": token_path,
            "header_name": "Authorization",
            "header_prefix": "Bearer ",
            "label": "API JSON / JWT",
            "reason": ("URL đăng nhập hoặc mã nguồn có dấu hiệu endpoint API; "
                       "sẽ xác minh ở bước sẵn sàng DAST." + hint_reason),
        }
    # Use browser verification for a form-free login page.
    return {
        "mode": "browser",
        "login_url": login_url,
        "username_field": "",
        "password_field": "",
        "csrf_field": "",
        "extra_fields": "",
        "token_path": "token",
        "header_name": "Authorization",
        "header_prefix": "Bearer ",
        "label": "Đăng nhập trình duyệt",
        "reason": "Không thấy form POST hay endpoint API rõ ràng; dùng xác minh bằng trình duyệt thay vì đoán field đăng nhập.",
    }
