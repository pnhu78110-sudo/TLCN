"""
app.py - Flask app đọc dữ liệu thật từ DB (models.py), thay cho mockup tĩnh trước đó.

Chạy:
    pip install flask sqlalchemy requests
    python app.py
Mở trình duyệt: http://127.0.0.1:5000

Lần đầu chạy sẽ tự tạo app.db + seed dữ liệu demo (nếu DB đang trống) để bạn
có cái để xem ngay, không cần đợi webhook/scan thật chạy trước.
"""

import hashlib
import json
import os
import re
import secrets
import threading
import time
from datetime import datetime, timezone, timedelta
from urllib.parse import urlparse, parse_qsl

from dotenv import load_dotenv

from flask import Flask, redirect, url_for, request, abort, flash, session as flask_session
from flask_login import current_user, login_required
from sqlalchemy import create_engine, event, null
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import sessionmaker, scoped_session
from werkzeug.middleware.proxy_fix import ProxyFix

from models import (
    Base, User, Team, TeamMember, Project, ScanRun, Finding, FindingStatusLog,
    AuditLog, AIFeedback, Notification, AIExplanationVersion,
    ScanToolRun, PendingCodeChange,
)
from core.db_migrations import migrate_schema
from core.task_lifetime import task_note, is_timeout
from core.scan_display import VIETNAM_TZ, format_scan_duration, format_vietnam_time
from core.security_hooks import (
    apply_security_response_headers as _apply_security_response_headers,
    csp_nonce,
    csrf_token,
    inject_csrf_fields,
    request_too_large,
    verify_csrf_token,
)
from scanning.pipeline import (run_full_scan, validate_dast_target, validate_dast_extra_origin,
                      ScannerError, _redact_scan_diagnostic,
                      dast_failure_notice, summarize_dast_failure, zap_semantic_alert_key)
from core.auth import init_login, hash_password, get_user_role, \
    require_project_access, require_role
from services.ai_service import (AIServiceError, generate_gemini_text,
                        finding_evidence_pack, generate_grounded_remediation, validate_evidence_citations, remediation_warnings,
                        project_assistant_prompt, remediation_request_bundle, remediation_prompt_version,
                        redact_sensitive_text, compact_assistant_reply)
from services.ai_quota import reserve_gemini_request
from services.ai_policy import filter_detailed_text, finding_snapshot_hash, project_policy
from core.security import (rate_limiter, SQLiteRateLimiter, client_address, environment_is_production,
                           validate_production_debug,
                           validate_production_secret, trusted_proxy_hops)
from core.secrets_store import decrypt_secret
from scanning.severity_evidence import (severity_evidence, scanner_evidence_state, is_scanner_diagnostic,
                                        unverified_target_finding_count)
from scanning.fingerprints import sast_fingerprint
from dast.dast_runtime import docker_runtime_status
from dast.dast_execution_policy import BASELINE_RESAVE, baseline_auth_blocked
from dast.dast_auth_context import auth_context_label, saved_auth_kind
from dast.dast_config import dast_preset_label, dast_preset_needs_reselection, effective_dast_scan_preset, matches_current_dast_target
from dast.dast_readiness import check_dast_readiness
from dast.dast_auth_auto import detect_dast_auth_configuration
from dast.dast_coverage import _safe_comparison_display_url
from dast.dast_endpoint_inventory import rebuild_endpoint_inventory_from_history
from repository.repo_setup_guide import (RepositoryGuideError, cached_repository_setup_context,
                              cached_repository_setup_run_card, github_repository_identity,
                              repository_url_from_question)
from repository.runtime_readiness import is_runtime_setup_question, render_runtime_setup_answer
from repository.github_webhook import (
    canonical_github_repo_url,
    normalize_webhook_public_base_url,
    verify_github_signature,
    webhook_callback_url,
)
from repository.repository_policy import repository_url_for_display
from services.ai_dast_context import _ai_dast_context
from services.demo_seed import seed_demo_data
from services.finding_summary import (
    _finding_summary_groups,
    _finding_summary_key,
    _is_empty_stopped_result,
    _summary_representatives,
    evidence_backed_findings,
)
from services.reporting import ReportService
from routes.auth_routes import register_auth_routes
from routes.team_routes import register_team_routes
from routes.project_routes import register_project_routes
from routes.report_routes import register_report_routes
from routes.scan_routes import register_scan_routes
from routes.scan_history_routes import register_scan_history_routes
from routes.collaboration_routes import register_collaboration_routes
from routes.assistant_routes import register_assistant_routes
from routes.overview_routes import register_overview_routes
from routes.dast_config_routes import register_dast_config_routes
from routes.finding_routes import register_finding_routes

load_dotenv()

app = Flask(__name__)
_trusted_proxy_hops = trusted_proxy_hops()
if _trusted_proxy_hops:
    # Only enabled by an explicit deployment setting (for example one local Caddy proxy).
    app.wsgi_app = ProxyFix(
        app.wsgi_app,
        x_for=_trusted_proxy_hops,
        x_proto=_trusted_proxy_hops,
        x_host=_trusted_proxy_hops,
    )
app.jinja_env.globals["severity_evidence"] = severity_evidence
app.jinja_env.globals["scanner_evidence_state"] = scanner_evidence_state
app.jinja_env.filters["repository_url_display"] = repository_url_for_display
app.jinja_env.filters["safe_discovery_url"] = _safe_comparison_display_url
app.jinja_env.filters["task_note"] = task_note
app.jinja_env.filters["dast_failure_notice"] = dast_failure_notice
from core.task_lifetime import STATUS_LABELS as SCAN_STATUS_LABELS
app.jinja_env.filters["scan_status_label"] = lambda status: SCAN_STATUS_LABELS.get(status, "Chưa xác định")

# Workflow status is separate from scan comparison.
FINDING_WORKFLOW_LABELS = {
    "new": "Chưa phân công",
    "assigned": "Chờ nhận việc",
    "in_progress": "Đang xử lý",
    "reassignment_requested": "Chờ phân công lại",
    "pending_verification": "Chờ xác minh",
    "fixed": "Đã xác minh khắc phục",
    "ignored": "Bỏ qua có lý do",
}
def finding_status_label(status: str | None) -> str:
    return FINDING_WORKFLOW_LABELS.get(status or "", "Chưa xác định")


app.jinja_env.globals["finding_status_label"] = finding_status_label
app.jinja_env.globals["dast_preset_label"] = dast_preset_label
app.jinja_env.globals["dast_preset_needs_reselection"] = dast_preset_needs_reselection
app.jinja_env.globals["effective_dast_scan_preset"] = effective_dast_scan_preset
# Local development may use an ephemeral key; public deployments must provide one.
_configured_flask_secret = os.environ.get("FLASK_SECRET_KEY")
validate_production_secret(_configured_flask_secret)
validate_production_debug()
app.secret_key = _configured_flask_secret or secrets.token_hex(32)
_secure_transport_enabled = environment_is_production() or os.environ.get("FLASK_COOKIE_SECURE", "0") == "1"
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=_secure_transport_enabled,
)
DAST_READINESS_TTL_SECONDS = 10 * 60


def _bounded_positive_env_int(name: str, default: int, minimum: int, maximum: int) -> int:
    """Read an operational limit without letting a malformed `.env` stop Flask."""
    try:
        value = int(os.environ.get(name, str(default)))
    except (TypeError, ValueError):
        value = default
    return max(minimum, min(maximum, value))


AI_HOURLY_REQUEST_LIMIT = _bounded_positive_env_int("SENTRIAI_AI_HOURLY_LIMIT", 12, 1, 100)
app.config["MAX_CONTENT_LENGTH"] = _bounded_positive_env_int(
    "SENTRIAI_MAX_REQUEST_BYTES", 2 * 1024 * 1024, 64 * 1024, 16 * 1024 * 1024,
)


def _reserve_gemini_request(session, project_id: int, user_id: int, action: str) -> bool:
    return reserve_gemini_request(session, project_id, user_id, action, hourly_limit=AI_HOURLY_REQUEST_LIMIT)


def _gemini_quota_message() -> str:
    return (f"Đã đạt giới hạn {AI_HOURLY_REQUEST_LIMIT} lần gọi Gemini mỗi giờ cho project này. "
            "Câu trả lời có sẵn từ cache không tính vào giới hạn.")


def _dast_readiness_signature(project: Project) -> str:
    """Bind an owner-session readiness result to non-secret DAST settings."""
    snapshot = {
        "readiness_policy": 8, "project_id": project.id,
        "repository_generation": project.repository_generation,
        "enabled": bool(project.dast_enabled), "authorized": bool(project.dast_authorized),
        "target": project.dast_target_url or "", "extra": project.dast_extra_origin or "",
        "profile": project.dast_profile or "", "preset": effective_dast_scan_preset(project.dast_scan_preset),
        "target_type": project.dast_target_type or "", "discovery": project.dast_web_discovery or "",
        "auth_enabled": bool(project.dast_auth_enabled),
        "auth_mode": project.dast_auth_mode or "", "login": project.dast_auth_login_url or "",
        "verify": project.dast_auth_verify_url or "", "username_field": project.dast_auth_username_field or "",
        "password_field": project.dast_auth_password_field or "", "csrf_field": project.dast_auth_csrf_field or "",
        "extra_fields": project.dast_auth_extra_fields or "", "token_path": project.dast_auth_token_path or "",
        "header_name": project.dast_auth_header_name or "", "header_prefix": project.dast_auth_header_prefix or "",
        "credentials_revision": hashlib.sha256(
            json.dumps([project.dast_auth_username_enc or "", project.dast_auth_password_enc or ""]).encode("utf-8")
        ).hexdigest() if project.dast_auth_enabled else "",
    }
    return hashlib.sha256(json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def _dast_readiness_session_key(project_id: int) -> str:
    return f"dast_readiness:{project_id}"


def _current_dast_readiness(project: Project) -> dict | None:
    """Return a fresh readiness result for this browser session only."""
    if baseline_auth_blocked(project.dast_profile, project.dast_auth_enabled):
        return None
    if dast_preset_needs_reselection(project.dast_scan_preset):
        return None
    stored = flask_session.get(_dast_readiness_session_key(project.id))
    if not isinstance(stored, dict) or stored.get("signature") != _dast_readiness_signature(project):
        return None
    try:
        age = time.time() - float(stored.get("checked_at_epoch", 0))
    except (TypeError, ValueError):
        return None
    if not 0 <= age < DAST_READINESS_TTL_SECONDS:
        return None
    result = stored.get("result")
    if not isinstance(result, dict) or not isinstance(result.get("items"), list):
        return None
    return dict(result, checked_at_label=stored.get("checked_at_label", "vừa kiểm tra"),
                seconds_remaining=max(0, int(DAST_READINESS_TTL_SECONDS - age)))


def _dast_auth_for_readiness(project: Project) -> tuple[dict | None, str | None]:
    """Build the in-memory auth configuration without exposing its secrets."""
    if baseline_auth_blocked(project.dast_profile, project.dast_auth_enabled):
        return None, BASELINE_RESAVE
    if not project.dast_auth_enabled:
        return None, None
    try:
        username = decrypt_secret(project.dast_auth_username_enc)
        password = decrypt_secret(project.dast_auth_password_enc)
    except RuntimeError:
        return None, "Không đọc được test account đã mã hóa; Owner hãy lưu lại cấu hình đăng nhập."
    if not username or not password:
        return None, "Thiếu test account đã mã hóa; Owner hãy lưu lại cấu hình đăng nhập."
    return {
        "mode": project.dast_auth_mode or "form",
        "login_url": project.dast_auth_login_url,
        "verify_url": project.dast_auth_verify_url,
        "username": username,
        "password": password,
        "username_field": project.dast_auth_username_field,
        "password_field": project.dast_auth_password_field,
        "csrf_field": project.dast_auth_csrf_field or "",
        "extra_fields": project.dast_auth_extra_fields or "",
        "token_path": project.dast_auth_token_path or "token",
        "header_name": project.dast_auth_header_name or "Authorization",
        "header_prefix": project.dast_auth_header_prefix or "Bearer ",
    }, None


def _rebuild_project_endpoint_inventory(session, project: Project, excluded_run_ids=()):
    """Rebuild derived DAST guidance after scan history changes.

    The cache must never retain a URL solely because its source run was
    deleted. Invalid current DAST configuration is not allowed to block a
    history deletion; in that case only reproducible Code Scan routes return.
    """
    target = extra_origin = None
    if project.dast_target_url:
        try:
            target = validate_dast_target(project.dast_target_url)
            extra_origin = validate_dast_extra_origin(project.dast_extra_origin)
        except ScannerError:
            target = extra_origin = None
    return rebuild_endpoint_inventory_from_history(
        session, project.id, project.repository_generation,
        target_snapshot=project.dast_target_url, target=target,
        extra_origin=extra_origin, excluded_run_ids=excluded_run_ids,
    )


app.jinja_env.globals["csp_nonce"] = csp_nonce
app.before_request(verify_csrf_token)
app.after_request(inject_csrf_fields)


@app.after_request
def apply_security_response_headers(response):
    return _apply_security_response_headers(response, https_enabled=_secure_transport_enabled)


app.register_error_handler(413, request_too_large)


def _rate_limit_key(scope: str, identifier: str) -> str:
    return f"{scope}:{client_address(request)}:{identifier or '-'}"


def rate_limit_or_abort(scope: str, identifier: str, limit: int, seconds: int, *, consume: bool = True) -> bool:
    """Return False with a generic flash message, avoiding account enumeration."""
    key = _rate_limit_key(scope, identifier)
    permitted = (rate_limiter.allowed(key, limit, seconds) if consume
                 else rate_limiter.available(key, limit, seconds))
    if permitted:
        return True
    flash("Bạn đã thử quá nhiều lần. Vui lòng chờ ít phút rồi thử lại.", "error")
    return False


def clear_rate_limit(scope: str, identifier: str) -> None:
    rate_limiter.clear(_rate_limit_key(scope, identifier))


def _reject_transient_dast_auth_url(value: str, label: str) -> None:
    """Reject framework-internal browser requests as durable DAST config.

    For example, Next.js adds a changing ``?_rsc=...`` request when loading a
    React Server Component. It is not the login endpoint or a reliable
    post-login URL. Other query parameters are left intact because an
    application may legitimately require them.
    """
    if not value:
        return
    try:
        pairs = parse_qsl(urlparse(value).query, keep_blank_values=True)
    except ValueError:
        return
    if any(key.lower() == "_rsc" for key, _ in pairs):
        raise ScannerError(
            f"{label} đang là request nội bộ Next.js (?_rsc=...). "
            "Hãy nhập URL trang ổn định, ví dụ /login hoặc một trang được bảo vệ như /app."
        )


app.add_template_filter(auth_context_label, "dast_auth_label")


app.add_template_filter(format_vietnam_time, "vn_time")
app.add_template_filter(format_scan_duration, "scan_duration")


engine = create_engine(os.environ.get("SECPIPE_DATABASE_URL", "sqlite:///app.db"))
if environment_is_production():
    limiter_path = os.environ.get("SENTRIAI_RATE_LIMIT_DB")
    if not limiter_path:
        if engine.dialect.name != "sqlite" or not engine.url.database or engine.url.database == ":memory:":
            raise RuntimeError("SENTRIAI_RATE_LIMIT_DB is required for production without a file-based SQLite database.")
        limiter_path = engine.url.database + ".rate-limits.sqlite3"
    rate_limiter = SQLiteRateLimiter(limiter_path)


@event.listens_for(engine, "connect")
def _enable_sqlite_foreign_keys(dbapi_connection, _connection_record):
    """Keep SQLite relationships enforced on every pooled connection."""
    if engine.dialect.name == "sqlite":
        dbapi_connection.execute("PRAGMA foreign_keys=ON")


Base.metadata.create_all(engine)
migrate_schema(engine)
SessionLocal = scoped_session(sessionmaker(bind=engine))


def mark_interrupted_scan_jobs():
    """Recover local-thread jobs left behind by a process restart.

    Celery workers import this module too; marking every queued job failed at
    import time would race with a real worker in production.
    """
    if os.environ.get("SCAN_WORKER_MODE", "thread").lower() == "celery":
        return
    session = SessionLocal()
    stale_runs = (session.query(ScanRun).filter(
        ScanRun.status.in_(["queued", "running", "stopping", "cancelling"])
    ).all())
    for run in stale_runs:
        run.status = "failed"
        run.finished_at = datetime.now(timezone.utc)
        run.task_end_reason = "interrupted"
        run.error_message = "Scan bị dừng vì ứng dụng SentriAI đã được khởi động lại."
        session.query(ScanToolRun).filter_by(scan_run_id=run.id, status="running").update(
            {ScanToolRun.status: "failed", ScanToolRun.finished_at: run.finished_at},
            synchronize_session=False)
    if stale_runs:
        session.commit()
    SessionLocal.remove()


def scrub_scan_error_secrets():
    """Redact historical diagnostics and shorten old, noisy ZAP failures."""
    session = SessionLocal()
    changed = False
    for run in session.query(ScanRun).filter(ScanRun.error_message.isnot(None)).all():
        redacted = _redact_scan_diagnostic(run.error_message)
        if run.scan_scope == "dast":
            redacted = summarize_dast_failure(redacted)
        if redacted != run.error_message:
            run.error_message = redacted
            changed = True
    for tool_run in session.query(ScanToolRun).filter(
            ScanToolRun.tool == "zap", ScanToolRun.error_message.isnot(None)).all():
        summarized = summarize_dast_failure(tool_run.error_message)
        if summarized != tool_run.error_message:
            tool_run.error_message = summarized
            changed = True
    if changed:
        session.commit()
    SessionLocal.remove()


mark_interrupted_scan_jobs()
scrub_scan_error_secrets()
init_login(app, SessionLocal)
project_access_required = require_project_access(SessionLocal)
editor_required = require_role(SessionLocal, {"owner", "member"})  # Viewer bị chặn
owner_required = require_role(SessionLocal, {"owner"})


@app.context_processor
def inject_current_role():
    """Cho mọi template biết role hiện tại của user trong project đang xem,
    để ẨN (không phải chặn - chặn thật đã làm ở decorator) các nút Viewer
    không được dùng. Đây chỉ là UX phụ, không thay thế kiểm tra ở backend."""
    if current_user.is_authenticated:
        session = SessionLocal()
        projects = (session.query(Project.id, Project.name).join(TeamMember, TeamMember.team_id == Project.team_id)
                    .filter(TeamMember.user_id == current_user.id)
                    .order_by(Project.name).all())
        project_id = request.view_args["project_id"] if request.view_args and "project_id" in request.view_args else None
        role = get_user_role(session, current_user.id, project_id) if project_id else None
        latest_scan_detail_run = None
        if project_id:
            latest_scan_detail_run = (session.query(ScanRun.id)
                                      .filter(ScanRun.project_id == project_id,
                                              ScanRun.status.in_(["completed", "partial", "stopped"]))
                                      .order_by(ScanRun.created_at.desc()).first())
        unread_notifications = 0
        if role is not None:
            unread_notifications = session.query(Notification).filter_by(
                project_id=project_id, user_id=current_user.id, is_read=0,
            ).count()
        return {"current_role": role, "available_projects": projects, "csrf_token": csrf_token,
                "unread_notification_count": unread_notifications,
                "latest_scan_detail_run": latest_scan_detail_run}
    return {"current_role": None, "available_projects": [], "csrf_token": csrf_token,
            "unread_notification_count": 0, "latest_scan_detail_run": None}


@app.teardown_appcontext
def remove_session(exception=None):
    SessionLocal.remove()


register_auth_routes(app, SessionLocal, rate_limit_or_abort, clear_rate_limit, seed_demo_data)


# Helpers
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unknown": 4, "informational": 5}


def assign_project_scan_numbers(session, project_id: int) -> dict[int, int]:
    return ScanRun.project_display_numbers(session, project_id, refresh=True)


def _next_project_scan_display_order(session, project_id: int) -> int:
    return len(assign_project_scan_numbers(session, project_id)) + 1


def get_latest_run(session, project_id):
    return (
        session.query(ScanRun)
        .filter_by(project_id=project_id)
        .order_by(ScanRun.created_at.desc(), ScanRun.id.desc())
        .first()
    )


report_service = ReportService(
    assign_project_scan_numbers=assign_project_scan_numbers,
    evidence_backed_findings=evidence_backed_findings,
    summary_representatives=_summary_representatives,
    finding_summary_groups=_finding_summary_groups,
    is_empty_stopped_result=_is_empty_stopped_result,
    severity_order=SEVERITY_ORDER,
    format_vietnam_time=format_vietnam_time,
    finding_status_label=finding_status_label,
)


def write_audit_log(session, action: str, *, team_id: int | None = None,
                    project_id: int | None = None, details: str | None = None) -> None:
    """Queue an audit entry in the caller's transaction; never log secrets."""
    session.add(AuditLog(team_id=team_id, project_id=project_id,
                         actor_user_id=current_user.id if current_user.is_authenticated else None,
                         action=action, details=details))


register_team_routes(app, SessionLocal, write_audit_log)


def _restore_auto_closed_findings(session, project_id: int) -> None:
    """Undo statuses written by the retired scan-diff auto-close behaviour.

    An absent fingerprint is only an observation; it does not prove a fix was
    deployed. The prior audit entry is retained and a restoration entry is
    added. A manually confirmed fix is never changed here.
    """
    candidates = (session.query(Finding)
                  .join(ScanRun)
                  .filter(ScanRun.project_id == project_id, Finding.status == "fixed")
                  .all())
    changed = False
    for finding in candidates:
        latest_log = (session.query(FindingStatusLog)
                      .filter_by(finding_id=finding.id)
                      .order_by(FindingStatusLog.changed_at.desc(), FindingStatusLog.id.desc())
                      .first())
        if not latest_log or latest_log.changed_by is not None:
            continue
        if latest_log.new_status != "fixed" or not (latest_log.note or "").startswith("Tự động đánh dấu"):
            continue
        finding.status = "new"
        session.add(FindingStatusLog(
            finding_id=finding.id, old_status="fixed", new_status="new",
            changed_by=None,
            note="Khôi phục: finding chỉ được xác nhận đã fix khi người dùng bấm xác nhận.",
        ))
        changed = True
    if changed:
        session.commit()


def _project_assignable_members(session, project: Project):
    """Owners and members can be assigned; viewers remain read-only."""
    return (session.query(TeamMember).filter(TeamMember.team_id == project.team_id,
                                              TeamMember.role.in_(["owner", "member"])).all())


register_collaboration_routes(
    app, SessionLocal, project_access_required, editor_required, owner_required,
    _project_assignable_members, write_audit_log, get_user_role,
)

register_overview_routes(
    app, SessionLocal, project_access_required, _current_dast_readiness,
    _restore_auto_closed_findings, assign_project_scan_numbers, get_latest_run,
    _is_empty_stopped_result, evidence_backed_findings, _summary_representatives,
    _finding_summary_groups, SEVERITY_ORDER,
)


def _ai_quality_stats(session, project_id: int) -> dict[str, int | None]:
    """Small, auditable quality summary for AI finding analyses in one project."""
    versions = (session.query(AIExplanationVersion)
                .join(Finding, AIExplanationVersion.finding_id == Finding.id)
                .join(ScanRun, Finding.scan_run_id == ScanRun.id)
                .filter(ScanRun.project_id == project_id).all())
    total = len(versions)
    checked = sum(1 for item in versions if item.citation_checked == 1)
    verified = sum(1 for item in versions if item.citation_verified == 1)
    feedback = (session.query(AIFeedback)
                .join(Finding, AIFeedback.finding_id == Finding.id)
                .join(ScanRun, Finding.scan_run_id == ScanRun.id)
                .filter(ScanRun.project_id == project_id).all())
    helpful = sum(1 for item in feedback if item.rating == "helpful")
    not_helpful = sum(1 for item in feedback if item.rating == "not_helpful")
    return {
        "total": total, "checked": checked, "verified": verified,
        "unverified": checked - verified, "legacy": total - checked,
        "helpful": helpful, "not_helpful": not_helpful,
        "helpful_rate": round(helpful * 100 / (helpful + not_helpful)) if helpful + not_helpful else None,
    }


def _dast_origin_aggregation(finding: Finding) -> dict | None:
    """Return safe display metadata for a grouped ZAP finding.

    The scanner evidence remains in ``raw_output``. This exposes only a
    validated count and fixed explanation, never request bodies, headers,
    query values or credentials from the raw payload.
    """
    if finding.tool != "zap":
        return None
    try:
        raw = json.loads(finding.raw_output or "{}")
    except (TypeError, ValueError):
        return None
    aggregation = raw.get("aggregation") if isinstance(raw, dict) else None
    if not isinstance(aggregation, dict) or aggregation.get("kind") not in {
        "origin_configuration", "semantic_alert",
    }:
        return None
    count = aggregation.get("affected_url_count")
    if not isinstance(count, int) or count < 2 or count > 100_000:
        return None
    return {
        "affected_url_count": count,
        "note": (
            "Cùng cấu hình HTTP/header được ZAP ghi nhận trên nhiều URL của một origin; "
            "SentriAI gộp thành một finding để tránh đếm lặp."
            if aggregation.get("kind") == "origin_configuration" else
            "ZAP ghi nhận cùng chữ ký nội dung lỗi ứng dụng trên nhiều URL của một origin."
            if str(finding.rule_id) == "90022" else
            "Cùng dấu hiệu ZAP có thể khắc phục chung được ghi nhận trên nhiều URL; "
            "SentriAI gộp thành một finding để tránh đếm lặp."
        ),
    }


def _ai_remediation_view(finding, version=None, fallback_response: str = "") -> dict:
    """Prepare one stored remediation answer with the evidence it received.

    Quick and detailed guidance can be generated at different times. Their
    citations are therefore validated against their individual snapshots, not
    against whichever AI response happens to be newest.
    """
    response = str(getattr(version, "response", "") or fallback_response or "")
    evidence = finding_evidence_pack(finding)
    snapshot = getattr(version, "evidence_snapshot", None)
    if snapshot:
        try:
            parsed = json.loads(snapshot)
            if isinstance(parsed, dict) and isinstance(parsed.get("sources"), list):
                evidence = parsed
        except (TypeError, ValueError):
            pass
    return {
        "response": response,
        "version": version,
        "evidence": evidence,
        "citation_check": validate_evidence_citations(response, evidence),
        "warnings": remediation_warnings(response),
    }


def build_project_report_data(session, project_id, scan_scope: str = "all",
                              scan_run_id: int | None = None, *, preview=False):
    return report_service.build_data(session, project_id, scan_scope, scan_run_id, preview=preview)


def _report_source_descriptions(data: dict) -> list[str]:
    return report_service.source_descriptions(data)


def project_report_markdown(project, data):
    return report_service.markdown(project, data)


def project_report_pdf(project, data):
    return report_service.pdf(project, data)


def project_report_docx(project, data):
    return report_service.docx(project, data)


register_report_routes(
    app, SessionLocal, project_access_required,
    build_project_report_data, project_report_markdown, project_report_pdf, project_report_docx,
)


@app.route("/project/<int:project_id>/findings/<int:finding_id>/ai-review/<int:version_id>", methods=["POST"])
@login_required
@project_access_required
@editor_required
def save_ai_review(project_id, finding_id, version_id):
    from models import AIResponseReview
    from services.ai_preview_store import ai_policy_lock
    from services.ai_reviews import parse_review
    from sqlalchemy.exc import SQLAlchemyError

    scores, comment = parse_review(request.form)
    with ai_policy_lock:
        db = SessionLocal()
        version = db.get(AIExplanationVersion, version_id)
        if (not version or version.finding_id != finding_id or version.mode not in {"quick", "detail"}
                or not version.response.strip() or version.finding.scan_run.project_id != project_id):
            abort(404)
        review = db.get(AIResponseReview, (version_id, current_user.id))
        if review is None:
            review = AIResponseReview(version_id=version_id, user_id=current_user.id)
            db.add(review)
        review.scores, review.comment = scores, comment
        write_audit_log(db, "ai_review_saved", project_id=project_id,
                        details=f"finding={finding_id} version={version_id}")
        try:
            db.commit()
            flash("Đã lưu đánh giá phản hồi AI.", "success")
        except SQLAlchemyError:
            db.rollback()
            flash("Không lưu được đánh giá. Hãy tải lại trang.", "error")
    return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id,
                            _anchor=f"review-{version_id}"))


def _generate_finding_remediation_response(project_id: int, finding_id: int, mode: str, preview=None):
    """Generate and persist one evidence-gated remediation mode."""
    session = SessionLocal()
    finding = session.get(Finding, finding_id)
    if not finding or finding.scan_run.project_id != project_id:
        abort(404)
    if mode not in {"quick", "detail"}:
        abort(400)
    if is_scanner_diagnostic(finding):
        flash("Đây là cảnh báo về công cụ quét, không phải finding của website.", "error")
        return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))
    if not scanner_evidence_state(finding)["severity_consistent"]:
        flash("Finding này thiếu raw output scanner hoặc mức độ không khớp dữ liệu gốc; không dùng làm dữ liệu cho AI. Hãy quét lại để tạo evidence xác thực.", "error")
        return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))
    try:
        if (not preview or preview.get("evidence_hash") != finding_snapshot_hash(finding)):
            abort(400, description="Bằng chứng đã thay đổi; hãy xem trước lại.")
        from services.ai_reviews import check_review
        check_review(session, finding, current_user.id, preview)
        prepared = (preview["prompt"], preview["evidence"], preview["input_hash"])
        _prompt, evidence_pack, input_hash = prepared
        model_name = os.environ.get("GEMINI_MODEL", "gemini-2.5-flash")
        prompt_version = remediation_prompt_version(mode)
        project = session.get(Project, project_id)
        # Reuse only evidence-matched, citation-checked responses.
        cached = None
        if project and not preview.get("review"):
            cached = (session.query(AIExplanationVersion)
                      .join(Finding, AIExplanationVersion.finding_id == Finding.id)
                      .join(ScanRun, Finding.scan_run_id == ScanRun.id)
                      .filter(
                          ScanRun.project_id == project_id,
                          ScanRun.repository_generation == project.repository_generation,
                          AIExplanationVersion.input_hash == input_hash,
                          AIExplanationVersion.mode == mode,
                          AIExplanationVersion.model_name == model_name,
                          AIExplanationVersion.prompt_version == prompt_version,
                          AIExplanationVersion.citation_verified == 1,
                      )
                      .order_by(AIExplanationVersion.created_at.desc()).first())
        reused_cache = False
        if cached:
            candidate_check = validate_evidence_citations(cached.response, evidence_pack)
            if candidate_check["verified"] and not remediation_warnings(cached.response):
                answer, citation_check, reused_cache = cached.response, candidate_check, True
            else:
                cached = None
        if not cached:
            quota_action = "remediation_quick" if mode == "quick" else "remediation_detail"
            if not _reserve_gemini_request(session, project_id, current_user.id, quota_action):
                flash(_gemini_quota_message(), "error")
                return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))
            session.expire_all()
            project = session.get(Project, project_id)
            if (not project or get_user_role(session, current_user.id, project_id) not in {"owner", "member"}
                    or project_policy(project) != preview["policy"] or project_policy(project)["mode"] == "off"):
                abort(403, description="Quyền truy cập hoặc chính sách AI đã thay đổi.")
            check_review(session, finding, current_user.id, preview)
            answer, evidence_pack, citation_check = generate_grounded_remediation(
                finding, mode, prepared=prepared,
            )
        answer = filter_detailed_text(answer, mask_literals=False)
        # Keep detailed and quick answers in separate versions.
        if mode == "detail":
            finding.ai_explanation = answer
        stored_evidence = evidence_pack
        if preview['policy']['mode'] == 'detailed':
            stored_evidence = {'version': evidence_pack['version'], 'sources': [
                dict(source, content=(source['content'] if source['id'] == 'E1' else '[Đã gửi; nội dung không được lưu lại]'))
                for source in evidence_pack['sources']]}
        session.add(AIExplanationVersion(
            finding_id=finding.id, requested_by_user_id=current_user.id,
            model_name=model_name, prompt_version=prompt_version, input_hash=input_hash,
            mode=mode, response=answer,
            evidence_snapshot=json.dumps(stored_evidence, ensure_ascii=False),
            citation_checked=1, citation_verified=1 if citation_check["verified"] else 0,
            citation_ids=",".join(citation_check["cited_ids"]),
        ))
        if preview.get("review"):
            write_audit_log(session, "ai_review_regenerated", project_id=project_id,
                            details=f"finding={finding_id} source_version={preview['review']['version_id']}")
        session.commit()
        action = "khắc phục nhanh" if mode == "quick" else "khắc phục chi tiết"
        if reused_cache:
            flash(f"Đã dùng lại {action} đã xác minh từ evidence trùng khớp; không gọi thêm Gemini.", "success")
        else:
            flash(f"Đã tạo {action} từ Gemini.", "success")
    except AIServiceError as error:
        flash(str(error), "error")
    return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))


def _ai_repository_setup_context(project: Project, question: str) -> str:
    """Read a short-lived public GitHub guide only for a setup-related chat.

    A typed GitHub link is guidance-only: it never changes this project's
    repository URL, never launches a clone and never contributes to scan data.
    """
    requested_url = repository_url_from_question(question, project.repo_url)
    if not requested_url:
        return ""
    try:
        return cached_repository_setup_context(requested_url)
    except RepositoryGuideError as error:
        return (
            "Không có metadata repository đủ để hướng dẫn chạy. "
            f"Lý do: {str(error)[:700]}"
        )


def _local_runtime_setup_answer(session, project: Project, question: str) -> str | None:
    """Answer start-command questions deterministically when Code Scan has proof.

    This path intentionally bypasses Gemini and therefore does not consume the
    project AI quota.  It is used only for an explicit setup/run question and
    only when the current repository generation has static runtime evidence.
    """
    if not is_runtime_setup_question(question):
        return None
    code_run = (session.query(ScanRun)
                .filter(ScanRun.project_id == project.id,
                        ScanRun.repository_generation == project.repository_generation,
                        ScanRun.scan_scope == "code",
                        ScanRun.status.in_(["completed", "partial", "stopped"]))
                .order_by(ScanRun.created_at.desc()).first())
    if not code_run or not code_run.code_coverage_json:
        return None
    try:
        coverage = json.loads(code_run.code_coverage_json)
    except (TypeError, ValueError):
        return None
    readiness = coverage.get("runtime_readiness") if isinstance(coverage, dict) else None
    if not isinstance(readiness, dict) or not readiness.get("version"):
        return None
    try:
        clone_url = github_repository_identity(project.repo_url).clone_url
    except RepositoryGuideError:
        clone_url = ""
    return render_runtime_setup_answer(readiness, clone_url=clone_url)


def _public_runtime_setup_answer(project: Project, question: str) -> str | None:
    """Return a deterministic public-GitHub Run Card before falling back to Gemini.

    This applies only to an explicit install/run/start request. It never clones
    or executes the repository; the card is built from a small allow-list of
    root manifest facts and gives an honest boundary for nested workspaces.
    """
    if not is_runtime_setup_question(question):
        return None
    requested_url = repository_url_from_question(question, project.repo_url)
    if not requested_url:
        return None
    try:
        return cached_repository_setup_run_card(requested_url)
    except RepositoryGuideError as error:
        return (
            "## Chưa có Run Card đủ căn cứ\n\n"
            f"Không đọc được metadata GitHub để sinh lệnh: {str(error)[:700]}\n\n"
            "Hãy kiểm tra link GitHub công khai hoặc chạy **Code Scan** trước. "
            "SentriAI sẽ không nhờ Gemini đoán lệnh chạy, cổng, `.env` hoặc database."
        )


def _manual_fixed_reappearance(session, finding: Finding) -> dict | None:
    """Return a prior manual ``fixed`` occurrence of this exact fingerprint.

    This is evidence only, never an automatic workflow transition. Restrict
    the lookup to one repository generation and one compatible DAST stream so
    an old repository or target cannot be mistaken for a regression.
    """
    current_run = finding.scan_run
    if (not finding.fingerprint or current_run.status != "completed" or
            not scanner_evidence_state(finding).get("severity_consistent")):
        return None

    candidates = (session.query(Finding).join(ScanRun)
                  .filter(ScanRun.project_id == current_run.project_id,
                          ScanRun.repository_generation == current_run.repository_generation,
                          ScanRun.scan_scope == current_run.scan_scope,
                          ScanRun.status == "completed",
                          ScanRun.created_at < current_run.created_at,
                          Finding.tool == finding.tool,
                          Finding.status == "fixed")
                  .order_by(ScanRun.created_at.desc()).all())
    for prior in candidates:
        prior_run = prior.scan_run
        if current_run.scan_scope == "code":
            from services.finding_verification import same_code_finding
            if (not same_code_finding(prior, finding) or
                    (finding.tool in {"bandit", "semgrep"} and prior.fingerprint != finding.fingerprint)):
                continue
        if current_run.scan_scope == "dast":
            from services.finding_verification import _same_dast_auth_context
            if prior.fingerprint != finding.fingerprint or not _same_dast_auth_context(prior_run, current_run):
                continue
            if (prior_run.scan_profile != current_run.scan_profile or
                    prior_run.dast_target_snapshot != current_run.dast_target_snapshot or
                    prior_run.dast_target_type != current_run.dast_target_type):
                continue
        if not scanner_evidence_state(prior).get("severity_consistent"):
            continue
        manual_fix = (session.query(FindingStatusLog)
                      .filter(FindingStatusLog.finding_id == prior.id,
                              FindingStatusLog.new_status == "fixed",
                              FindingStatusLog.old_status == "pending_verification",
                              FindingStatusLog.changed_by.is_not(None),
                              FindingStatusLog.verification_run_id.is_not(None),
                              FindingStatusLog.changed_at <= current_run.created_at)
                      .order_by(FindingStatusLog.changed_at.desc()).first())
        if not manual_fix:
            continue
        from services.finding_verification import rescan_verification_state
        checked = rescan_verification_state(session, prior, candidate_run_id=manual_fix.verification_run_id,
                                            as_of=manual_fix.changed_at)
        if (not checked["can_verify"] or not checked["run"].created_at
                or checked["run"].created_at >= current_run.created_at):
            continue
        configuration_changed = current_run.scan_scope == "dast" and any(
            getattr(prior_run, field) != getattr(current_run, field)
            for field in ("dast_scan_preset", "dast_web_discovery")
        )
        return {
            "prior": prior,
            "fixed_at": manual_fix.changed_at,
            "configuration_changed": configuration_changed,
        }
    return None


def _reappearance_assistant_question(finding: Finding, reappearance: dict) -> str:
    """Create a short, non-conclusive assistant question from trusted metadata."""
    prior = reappearance["prior"]
    return (
        "Finding tái xuất sau khi người dùng đã đánh dấu fix. Hãy dùng dữ liệu project để "
        "đối chiếu finding hiện tại với lần trước, nêu các khả năng cần kiểm tra "
        "và cách kiểm chứng. Không kết luận bản vá thất bại nếu chưa có evidence. "
        f"Metadata: scope={finding.scan_run.scan_scope}, tool={finding.tool}, "
        f"finding hiện tại #{finding.id}, finding đã được đánh dấu fix trước đó #{prior.id}."
    )


def _ai_finding_summaries(session, project_id: int) -> str:
    """Use only the current SAST/SCA and DAST baselines, never stale history."""
    project = session.get(Project, project_id)
    if not project:
        return ""
    from dast.saved_evidence_view import unresolved_active_history
    from dast.dast_auth_context import latest_dast_context_runs
    from dast.finding_presentation import RISK_SEVERITIES
    from services.fixed_statistics import confirmed_fix_findings

    runs = (session.query(ScanRun)
            .filter(ScanRun.project_id == project_id,
                    ScanRun.repository_generation == project.repository_generation,
                    ScanRun.status.in_(["completed", "partial", "stopped"]))
            .order_by(ScanRun.created_at.desc(), ScanRun.id.desc()).all())
    latest_code = next((run for run in runs if run.scan_scope == "code"
                        and run.scan_mode == "full" and not _is_empty_stopped_result(run)), None)
    dast_runs = [run for run in runs if run.scan_scope == "dast"]
    selected = latest_dast_context_runs(dast_runs, project.dast_target_url, _is_empty_stopped_result)
    verified_dast_runs = {}
    confirmed_fix_findings(session, project, _finding_summary_groups, scope="dast", verified_dast_runs=verified_dast_runs)
    observed = [item for run in selected for item in evidence_backed_findings(run.findings)]
    observed.extend(unresolved_active_history(
        dast_runs, selected, project.dast_target_url, evidence_backed_findings, _finding_summary_groups,
        verified_dast_runs=verified_dast_runs,
    ))
    if latest_code:
        observed.extend(evidence_backed_findings(latest_code.findings))
    recent_findings = sorted(_summary_representatives(item for item in observed if item.severity in RISK_SEVERITIES),
                             key=lambda item: (SEVERITY_ORDER.get(item.severity, 9), item.created_at))[:12]
    lines = []
    for item in recent_findings:
        reappearance = _manual_fixed_reappearance(session, item)
        reappearance_note = (
            f" · TÁI XUẤT sau finding #{reappearance['prior'].id} được người dùng đánh dấu đã fix"
            if reappearance else ""
        )
        lines.append(
            f"- [{item.severity}] {item.tool}: {item.title} "
            f"({item.file_path or 'unknown'}:{item.line_number or '-'}, rule={item.rule_id or '-'})"
            f"{reappearance_note}"
        )
    return "\n".join(lines)


def _ai_scan_summary_context(session, project: Project) -> str:
    """Build a small, evidence-backed scan summary for the project assistant.

    This deliberately tracks each independent stream (Code, DAST Baseline,
    DAST Active) instead of treating a later web scan as a newer Code Scan.
    Only the active repository generation is included, so an imported repo's
    history cannot influence the assistant's remediation order.
    """
    usable_statuses = ("completed", "partial", "stopped")
    runs = (session.query(ScanRun)
            .filter(ScanRun.project_id == project.id,
                    ScanRun.repository_generation == project.repository_generation,
                    ScanRun.status.in_(usable_statuses))
            .order_by(ScanRun.created_at.desc()).all())
    if not runs:
        return "Chưa có lượt Code Scan hoặc DAST có kết quả cho repository hiện tại."
    assign_project_scan_numbers(session, project.id)
    from dast.saved_evidence_view import is_discovery_only_active

    latest_code = next((run for run in runs if run.scan_scope == "code" and run.scan_mode == "full"), None)
    latest_dast_by_profile = {}
    for run in runs:
        if run.scan_scope == "dast" and matches_current_dast_target(run, project.dast_target_url):
            stream = "discovery_only" if is_discovery_only_active(run) else run.scan_profile or "legacy"
            latest_dast_by_profile.setdefault(stream, run)

    def render_stream(label: str, run: ScanRun) -> str:
        all_findings = list(run.findings)
        verified = evidence_backed_findings(all_findings)
        counts = {severity: 0 for severity in SEVERITY_ORDER}
        representatives = _summary_representatives(verified) if run.scan_scope == "dast" else verified
        for finding in representatives:
            if finding.severity in counts:
                counts[finding.severity] += 1
        severity_text = ", ".join(
            f"{severity}={count}" for severity, count in counts.items() if count
        ) or "không có finding evidence-backed"
        unverified = unverified_target_finding_count(all_findings)
        tool_states = ", ".join(
            f"{item.tool}:{item.status}" for item in sorted(run.tool_runs, key=lambda item: item.tool)
        ) or "không có trạng thái tool chi tiết"
        return (
            f"{label} · lượt #{run.display_number} · trạng thái={run.status}; "
            f"finding evidence-backed={len(representatives)} ({severity_text}); "
            f"loại do thiếu/không khớp raw evidence={unverified}; tool={tool_states}."
        )

    lines = ["Chỉ gồm dữ liệu của repository generation hiện tại; finding phải khớp raw output scanner."]
    if latest_code:
        lines.append(render_stream("Code Scan", latest_code))
    for profile, label in (("baseline", "DAST Baseline"), ("active", "DAST Active"),
                           ("discovery_only", "DAST chỉ khám phá và phân tích thụ động"), ("legacy", "DAST cũ")):
        run = latest_dast_by_profile.get(profile)
        if run:
            lines.append(render_stream(f"{label} · {auth_context_label(run)}", run))
    return "\n".join(lines)


register_finding_routes(
    app, SessionLocal, project_access_required, _restore_auto_closed_findings,
    assign_project_scan_numbers, _is_empty_stopped_result, evidence_backed_findings,
    _summary_representatives, _finding_summary_key, _finding_summary_groups, SEVERITY_ORDER, _manual_fixed_reappearance,
    _reappearance_assistant_question, _ai_quality_stats, _ai_remediation_view,
    _dast_origin_aggregation, _project_assignable_members,
)

register_assistant_routes(
    app, SessionLocal, project_access_required, editor_required,
    _generate_finding_remediation_response, _reserve_gemini_request, _gemini_quota_message,
    redact_sensitive_text, lambda prompt: generate_gemini_text(prompt), compact_assistant_reply,
    project_assistant_prompt, _ai_finding_summaries, _ai_dast_context,
    _ai_repository_setup_context, _ai_scan_summary_context,
    _local_runtime_setup_answer, _public_runtime_setup_answer,
)


register_project_routes(
    app, SessionLocal, project_access_required, owner_required, write_audit_log,
    normalize_webhook_public_base_url, webhook_callback_url, canonical_github_repo_url,
)


def _queue_scan(session, project_id: int, commit_hash: str | None, trigger: str,
                scan_scope: str = "code", scan_profile: str | None = None,
                dast_scan_preset: str | None = None, dast_target_type: str | None = None,
                dast_api_definition_url: str | None = None,
                dast_web_discovery: str | None = None,
                code_scan_include_paths: str | None = None,
                scan_mode: str = "full", task_limit_seconds: int | None = None) -> ScanRun | None:
    """Persist a visible queued job before starting the worker thread."""
    if scan_scope == "dast":
        # Serialize the second check and INSERT, even for simultaneous POSTs.
        connection = session.connection()
        if connection.dialect.name == "sqlite":
            if not connection.connection.driver_connection.in_transaction:
                connection.exec_driver_sql("BEGIN IMMEDIATE")
        else:
            session.query(Project.id).filter_by(id=project_id).with_for_update().one()
        busy = session.query(ScanRun.id).filter(
            ScanRun.project_id == project_id, ScanRun.scan_scope == "dast",
            ScanRun.status.in_(("queued", "running", "stopping", "cancelling")),
        ).first()
        if busy:
            session.rollback()
            return None
    project = session.get(Project, project_id)
    scan_run = ScanRun(
        project_id=project_id, commit_hash=commit_hash, trigger=trigger,
        display_order=_next_project_scan_display_order(session, project_id),
        task_limit_seconds=task_limit_seconds if scan_scope == "dast" else None,
        created_at=datetime.now(timezone.utc), started_at=null(), status="queued", scan_scope=scan_scope,
        repository_generation=(project.repository_generation if project else 1),
        scan_profile=scan_profile or ("code" if scan_scope == "code" else "legacy"),
        dast_scan_preset=dast_scan_preset if scan_scope == "dast" else None,
        dast_target_snapshot=(project.dast_target_url if project and scan_scope == "dast" else None),
        dast_target_type=dast_target_type if scan_scope == "dast" else None,
        dast_api_definition_url=dast_api_definition_url if scan_scope == "dast" else None,
        dast_web_discovery=dast_web_discovery if scan_scope == "dast" else None,
        scan_mode=(scan_mode if scan_scope == "code" and scan_mode in {"full", "changed"} else "full"),
        code_scan_include_paths=(
            code_scan_include_paths if scan_scope == "code" and code_scan_include_paths is not None
            else (project.code_scan_include_paths if project and scan_scope == "code" else None)
        ),
        code_scan_exclude_paths=(project.code_scan_exclude_paths if project and scan_scope == "code" else None),
        code_scan_include_tests=(project.code_scan_include_tests if project and scan_scope == "code" else None),
    )
    session.add(scan_run)
    session.commit()
    return scan_run


def _run_scan_in_background(project_id: int, scan_run_id: int):
    """Run a persisted job in an isolated SQLAlchemy session."""
    session = SessionLocal()
    project = session.get(Project, project_id)
    scan_run = session.get(ScanRun, scan_run_id)
    scan_scope = scan_run.scan_scope if scan_run else None
    if not project or not scan_run or scan_run.project_id != project_id:
        SessionLocal.remove()
        return
    try:
        completed_run = run_full_scan(
            session, project, commit_hash=scan_run.commit_hash,
            trigger=scan_run.trigger, scan_run=scan_run, scan_scope=scan_run.scan_scope,
        )
        if scan_scope == "code":
            pending_change = (session.query(PendingCodeChange)
                              .filter_by(project_id=project_id, scan_run_id=scan_run_id).first())
            if pending_change:
                pending_change.status = (
                    "scanned" if completed_run.status == "completed" else "failed"
                )
                pending_change.reviewed_at = datetime.now(timezone.utc)
                session.commit()
    except Exception as e:
        session.rollback()
        scan_run = session.query(ScanRun).filter_by(id=scan_run_id, project_id=project_id).first()
        if not scan_run or scan_run.status not in {"queued", "running", "stopping", "cancelling"}:
            return
        scan_run.status = "failed"
        scan_run.finished_at = datetime.now(timezone.utc)
        storage_error = scan_scope == "dast" and isinstance(e, SQLAlchemyError)
        if storage_error:
            scan_run.task_end_reason = "storage_error"
        elif is_timeout(e):
            scan_run.task_end_reason = "tool_timeout"
        elif scan_scope == "dast":
            scan_run.task_end_reason = "execution_error"
        scan_run.error_message = ("Không lưu được kết quả của lượt quét." if storage_error else
                                  "Công cụ hết thời gian chờ." if is_timeout(e) else
                                  summarize_dast_failure(e) if scan_run.scan_scope == "dast" else str(e))
        session.query(ScanToolRun).filter_by(scan_run_id=scan_run_id, status="running").update(
            {ScanToolRun.status: "failed", ScanToolRun.finished_at: scan_run.finished_at},
            synchronize_session=False)
        session.commit()
        if scan_scope == "code":
            pending_change = (session.query(PendingCodeChange)
                              .filter_by(project_id=project_id, scan_run_id=scan_run_id).first())
            if pending_change:
                pending_change.status = "failed"
                pending_change.reviewed_at = datetime.now(timezone.utc)
                session.commit()
    finally:
        SessionLocal.remove()
        if scan_scope == "code":
            _dispatch_next_queued_code_scan(project_id)


def _dispatch_next_queued_code_scan(project_id: int) -> None:
    """Start the oldest waiting code scan only after the project is idle."""
    session = SessionLocal()
    try:
        active = (session.query(ScanRun).filter(
            ScanRun.project_id == project_id,
            ScanRun.scan_scope == "code",
            ScanRun.status.in_(["running", "stopping", "cancelling"]),
        ).first())
        if active:
            return
        next_run = (session.query(ScanRun).filter(
            ScanRun.project_id == project_id,
            ScanRun.scan_scope == "code",
            ScanRun.status == "queued",
        ).order_by(ScanRun.created_at.asc()).first())
        next_run_id = next_run.id if next_run else None
    finally:
        SessionLocal.remove()
    if not next_run_id:
        return
    try:
        dispatch_scan_job(project_id, next_run_id)
    except Exception as error:
        session = SessionLocal()
        try:
            queued_run = session.get(ScanRun, next_run_id)
            if queued_run and queued_run.status == "queued":
                queued_run.status = "failed"
                queued_run.finished_at = datetime.now(timezone.utc)
                queued_run.error_message = f"Không thể đưa scan vào worker: {error}"
                session.commit()
        finally:
            SessionLocal.remove()


def dispatch_scan_job(project_id: int, scan_run_id: int) -> str:
    """Use Celery/Redis in production, retaining threads as the local-demo default."""
    if os.environ.get("SCAN_WORKER_MODE", "thread").lower() == "celery":
        from scanning.scan_tasks import run_scan_task
        run_scan_task.delay(project_id, scan_run_id)
        return "celery"
    thread = threading.Thread(target=_run_scan_in_background, args=(project_id, scan_run_id), daemon=True)
    thread.start()
    return "thread"


register_scan_routes(
    app, SessionLocal, project_access_required, editor_required, owner_required,
    _queue_scan, lambda project_id, scan_run_id: dispatch_scan_job(project_id, scan_run_id),
    verify_github_signature, canonical_github_repo_url, _current_dast_readiness,
    _dast_auth_for_readiness, _dast_readiness_signature, _dast_readiness_session_key,
    VIETNAM_TZ, docker_runtime_status, check_dast_readiness, write_audit_log, DAST_READINESS_TTL_SECONDS,
)

register_scan_history_routes(
    app, SessionLocal, project_access_required, editor_required, owner_required,
    _rebuild_project_endpoint_inventory, write_audit_log,
)

register_dast_config_routes(
    app, SessionLocal, project_access_required, owner_required, write_audit_log,
    _reject_transient_dast_auth_url, _dast_readiness_session_key,
    lambda *args, **kwargs: detect_dast_auth_configuration(*args, **kwargs),
    _dast_readiness_signature,
)


if __name__ == "__main__":
    debug_enabled = (not environment_is_production()
                     and os.environ.get("FLASK_DEBUG", "0") == "1")
    app.run(host=os.environ.get("FLASK_HOST", "127.0.0.1"),
            debug=debug_enabled, use_reloader=False)
