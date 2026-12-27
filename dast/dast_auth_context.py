"""Authentication snapshots for display and current-credential checks."""
import json

from core.request_memo import request_memo
from dast.dast_config import matches_current_dast_target


@request_memo(32)
def _snapshot(value):
    try:
        data = json.loads(value or "{}")
    except (TypeError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def saved_auth_kind(run):
    return _saved_auth_kind(run.dast_discovery_json, getattr(run, "dast_preflight_json", None))


@request_memo(64)
def _saved_auth_kind(discovery_json, preflight_json):
    discovery = _snapshot(discovery_json)
    kind = discovery.get("auth_context_kind")
    if kind in ("public", "authenticated"):
        return kind
    if discovery.get("api_jwt_runtime_checks") == "before_and_after_scan":
        return "authenticated"
    metadata = discovery.get("scan_metadata")
    preflight = _snapshot(preflight_json)
    mode = (metadata.get("auth_mode") if isinstance(metadata, dict) else None) or preflight.get("auth_mode")
    if mode in ("public", "none"):
        return "public"
    if mode in ("form", "browser", "api_jwt", "oauth2_password"):
        return "authenticated"
    return "unknown"


def saved_auth_identity(run):
    return _snapshot(run.dast_discovery_json).get("auth_identity_key")


def auth_context_label(run):
    return {"public": "Không đăng nhập", "authenticated": "Có đăng nhập",
            "unknown": "Chưa lưu ngữ cảnh đăng nhập"}[saved_auth_kind(run)]


def latest_dast_context_runs(runs, target_url, is_empty_stopped_result):
    """Select the newest usable result per profile and recorded login mode."""
    available = sorted(
        (run for run in runs if run.scan_scope == "dast"
         and run.status in {"completed", "partial", "stopped"}
         and not is_empty_stopped_result(run)),
        key=lambda run: (run.created_at, run.id), reverse=True,
    )
    if not target_url:
        target_url = next((run.dast_target_snapshot for run in available if run.dast_target_snapshot), None)
    latest = {}
    for run in available:
        if not matches_current_dast_target(run, target_url):
            continue
        kind = saved_auth_kind(run)
        identity = saved_auth_identity(run)
        account = identity if kind == "authenticated" and isinstance(identity, str) else None
        key = (run.scan_profile or "legacy", kind, account)
        previous = latest.get(key)
        if previous is None or (previous.status != "completed" and run.status == "completed"):
            latest[key] = run
    return sorted(latest.values(), key=lambda run: (run.created_at, run.id), reverse=True)


def matches_current_dast_auth_context(run, project):
    saved = _snapshot(run.dast_discovery_json)
    jwt_run = saved.get('api_jwt_runtime_checks') == 'before_and_after_scan'
    current_jwt = bool(project.dast_auth_enabled and project.dast_auth_mode in {'api_jwt', 'oauth2_password'}
                       and project.dast_extra_origin)
    if not jwt_run and not current_jwt:
        return True
    if not jwt_run or not current_jwt:
        return False
    try:
        from core.secrets_store import decrypt_secret
        from scanning.pipeline import (
            _dast_auth_context_key,
            validate_dast_extra_origin,
            validate_dast_target,
        )
        username = decrypt_secret(project.dast_auth_username_enc)
        if not username:
            return False
        auth = {'mode': project.dast_auth_mode, 'username': username,
                'login_url': project.dast_auth_login_url, 'verify_url': project.dast_auth_verify_url,
                'header_name': project.dast_auth_header_name or 'Authorization'}
        # Use the same canonical origin values as run creation. In particular,
        # validate_dast_extra_origin strips its trailing slash while
        # normalize_dast_target preserves/adds one; mixing them hides valid
        # authenticated runs from current-project aggregates.
        key = _dast_auth_context_key(
            project.id,
            auth,
            None,
            validate_dast_target(project.dast_target_url),
            validate_dast_extra_origin(project.dast_extra_origin),
            None,
        )
        return bool(key and saved.get('auth_identity_key') == key)
    except (RuntimeError, TypeError, ValueError, AttributeError):
        return False
