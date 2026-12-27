"""Flask request and response hooks for CSRF and browser security headers."""

import hmac
import secrets

from flask import abort, g, request, session as flask_session
from flask_login import current_user

from .security import security_response_headers


def csrf_token():
    """Session-bound token used by every browser POST except signed webhooks."""
    token = flask_session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        flask_session["_csrf_token"] = token
    return token


def csp_nonce():
    if not hasattr(g, "csp_nonce"):
        g.csp_nonce = secrets.token_urlsafe(24)
    return g.csp_nonce


def verify_csrf_token():
    if request.method != "POST" or request.endpoint == "github_webhook":
        return
    supplied = request.form.get("_csrf_token") or request.headers.get("X-CSRF-Token")
    expected = flask_session.get("_csrf_token")
    if (not isinstance(expected, str) or not expected or not expected.isascii()
            or not supplied or not supplied.isascii() or not hmac.compare_digest(expected, supplied)):
        abort(400, description="CSRF token không hợp lệ hoặc đã hết phiên. Hãy tải lại trang và thử lại.")


def inject_csrf_fields(response):
    """Add a hidden CSRF field to every rendered HTML form without duplicating it in templates.

    JavaScript must be enabled for POST forms. If it is disabled, the server
    deliberately rejects state-changing requests rather than weakening CSRF.
    """
    if response.mimetype != "text/html" or response.direct_passthrough:
        return response
    body = response.get_data(as_text=True)
    if "</body>" not in body:
        return response
    token = csrf_token()
    script = (
        "<script nonce='" + csp_nonce() + "'>(function(){const t='" + token + "';"
        "document.querySelectorAll('form[method=post],form[method=POST]').forEach(function(f){"
        "if(!f.querySelector('input[name=_csrf_token]')){const i=document.createElement('input');"
        "i.type='hidden';i.name='_csrf_token';i.value=t;f.appendChild(i);}});})();</script>"
    )
    response.set_data(body.replace("</body>", script + "</body>"))
    return response


def apply_security_response_headers(response, *, https_enabled):
    """Set browser hardening headers without exposing any application secret."""
    for name, value in security_response_headers(https_enabled=https_enabled, script_nonce=csp_nonce()).items():
        response.headers.setdefault(name, value)
    if current_user.is_authenticated and request.endpoint != "static":
        response.headers.setdefault("Cache-Control", "no-store")
    return response


def request_too_large(_error):
    return "Yêu cầu vượt quá kích thước cho phép.", 413, {"Content-Type": "text/plain; charset=utf-8"}
