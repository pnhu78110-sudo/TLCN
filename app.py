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
import hmac
import json
import os
import secrets
import threading
import time
from datetime import datetime, timezone, timedelta
from zoneinfo import ZoneInfo
from urllib.parse import urlparse, parse_qsl

from dotenv import load_dotenv

from flask import Flask, render_template, redirect, url_for, request, abort, jsonify, flash, Response, session as flask_session
from flask_login import login_required, current_user
from sqlalchemy import create_engine, func
from sqlalchemy.orm import sessionmaker, scoped_session
from werkzeug.middleware.proxy_fix import ProxyFix

from models import (
    Base, User, Team, TeamMember, Project, ScanRun, Finding, FindingStatusLog,
    AIChatMessage, AIUsageEvent, AuditLog, FindingComment, AIFeedback, Notification, AIExplanationVersion,
    DastEndpointInventory, ScanToolRun, PendingCodeChange,
)
from core.db_migrations import migrate_schema
from scanning.diff_logic import diff_latest_two_runs
from scanning.pipeline import (run_full_scan, validate_dast_target, validate_dast_extra_origin,
                      ScannerError, _redact_scan_diagnostic, _bootstrap_dast_endpoint_inventory,
                      summarize_dast_failure, zap_semantic_alert_key)
from core.auth import init_login, hash_password, get_user_role, \
    require_project_access, require_role
from services.ai_service import (AIServiceError, chat_prompt, generate_gemini_text, scanner_guidance,
                        finding_evidence_pack, generate_grounded_remediation, validate_evidence_citations,
                        project_assistant_prompt, remediation_request_bundle, remediation_prompt_version,
                        redact_sensitive_text, compact_assistant_reply)
from core.security import (rate_limiter, client_address, environment_is_production,
                           security_response_headers, validate_production_debug,
                           validate_production_secret, trusted_proxy_hops)
from core.secrets_store import encrypt_secret, decrypt_secret
from scanning.severity_evidence import severity_evidence, scanner_evidence_state
from repository.route_inventory import suggest_auth_urls
from dast.dast_runtime import docker_runtime_status
from dast.dast_config import matches_current_dast_target
from dast.dast_readiness import check_dast_readiness
from dast.dast_form_probe import FormProbeError
from dast.dast_auth_auto import detect_dast_auth_configuration
from dast.dast_endpoint_inventory import (coverage_state, endpoint_inventory_summary,
                                     rebuild_endpoint_inventory_from_history)
from repository.repo_setup_guide import (RepositoryGuideError, cached_repository_setup_context,
                              cached_repository_setup_run_card, github_repository_identity,
                              repository_url_from_question)
from repository.runtime_readiness import is_runtime_setup_question, render_runtime_setup_answer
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

# Workflow status is separate from scan comparison.
FINDING_WORKFLOW_LABELS = {
    "new": "Chưa phân công",
    "assigned": "Chờ nhận việc",
    "in_progress": "Đang xử lý",
    "reassignment_requested": "Yêu cầu giao lại",
    "pending_verification": "Chờ xác minh",
    "fixed": "Đã xác minh đã sửa",
    "ignored": "Bỏ qua có lý do",
}
def finding_status_label(status: str | None) -> str:
    return FINDING_WORKFLOW_LABELS.get(status or "", "Chưa xác định")


app.jinja_env.globals["finding_status_label"] = finding_status_label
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
VIETNAM_TZ = ZoneInfo("Asia/Ho_Chi_Minh")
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
_AI_QUOTA_LOCK = threading.Lock()


def _reserve_gemini_request(session, project_id: int, user_id: int, action: str) -> bool:
    """Reserve one real Gemini call within the project/user hourly allowance.

    The reservation is committed before calling the provider.  A failed
    provider request is intentionally still counted: it may already have
    reached the provider, and this prevents retry loops from bypassing the
    free-tier limit.  Cached or deterministic local answers never call this
    helper and therefore do not consume quota.
    """
    # Thread lock protects local quota reservations.
    with _AI_QUOTA_LOCK:
        cutoff = datetime.now(timezone.utc) - timedelta(hours=1)
        request_count = (session.query(AIUsageEvent)
                         .filter(AIUsageEvent.project_id == project_id,
                                 AIUsageEvent.user_id == user_id,
                                 AIUsageEvent.created_at >= cutoff).count())
        if request_count >= AI_HOURLY_REQUEST_LIMIT:
            return False
        session.add(AIUsageEvent(project_id=project_id, user_id=user_id, action=action))
        session.commit()
        return True


def _gemini_quota_message() -> str:
    return (f"Đã đạt giới hạn {AI_HOURLY_REQUEST_LIMIT} lần gọi Gemini mỗi giờ cho project này. "
            "Câu trả lời có sẵn từ cache không tính vào giới hạn.")


def _dast_readiness_signature(project: Project) -> str:
    """Bind an owner-session readiness result to non-secret DAST settings."""
    snapshot = {
        "repository_generation": project.repository_generation,
        "enabled": bool(project.dast_enabled), "authorized": bool(project.dast_authorized),
        "target": project.dast_target_url or "", "extra": project.dast_extra_origin or "",
        "profile": project.dast_profile or "", "preset": project.dast_scan_preset or "",
        "target_type": project.dast_target_type or "", "discovery": project.dast_web_discovery or "",
        "openapi": project.dast_api_definition_url or "", "auth_enabled": bool(project.dast_auth_enabled),
        "auth_mode": project.dast_auth_mode or "", "login": project.dast_auth_login_url or "",
        "verify": project.dast_auth_verify_url or "", "username_field": project.dast_auth_username_field or "",
        "password_field": project.dast_auth_password_field or "", "csrf_field": project.dast_auth_csrf_field or "",
        "extra_fields": project.dast_auth_extra_fields or "", "token_path": project.dast_auth_token_path or "",
        "header_name": project.dast_auth_header_name or "", "header_prefix": project.dast_auth_header_prefix or "",
    }
    return hashlib.sha256(json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def _dast_readiness_session_key(project_id: int) -> str:
    return f"dast_readiness:{project_id}"


def _current_dast_readiness(project: Project) -> dict | None:
    """Return a fresh readiness result for this browser session only."""
    stored = flask_session.get(_dast_readiness_session_key(project.id))
    if not isinstance(stored, dict) or stored.get("signature") != _dast_readiness_signature(project):
        return None
    try:
        age = time.time() - float(stored.get("checked_at_epoch", 0))
    except (TypeError, ValueError):
        return None
    if age < 0 or age > DAST_READINESS_TTL_SECONDS:
        return None
    result = stored.get("result")
    if not isinstance(result, dict) or not isinstance(result.get("items"), list):
        return None
    return dict(result, checked_at_label=stored.get("checked_at_label", "vừa kiểm tra"),
                seconds_remaining=max(0, int(DAST_READINESS_TTL_SECONDS - age)))


def _dast_auth_for_readiness(project: Project) -> tuple[dict | None, str | None]:
    """Build the in-memory auth configuration without exposing its secrets."""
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


def csrf_token():
    """Session-bound token used by every browser POST except signed webhooks."""
    token = flask_session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        flask_session["_csrf_token"] = token
    return token


@app.before_request
def verify_csrf_token():
    if request.method != "POST" or request.endpoint == "github_webhook":
        return
    supplied = request.form.get("_csrf_token") or request.headers.get("X-CSRF-Token")
    expected = flask_session.get("_csrf_token")
    if not expected or not supplied or not hmac.compare_digest(expected, supplied):
        abort(400, description="CSRF token không hợp lệ hoặc đã hết phiên. Hãy tải lại trang và thử lại.")


@app.after_request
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
        "<script>(function(){const t='" + token + "';"
        "document.querySelectorAll('form[method=post],form[method=POST]').forEach(function(f){"
        "if(!f.querySelector('input[name=_csrf_token]')){const i=document.createElement('input');"
        "i.type='hidden';i.name='_csrf_token';i.value=t;f.appendChild(i);}});})();</script>"
    )
    response.set_data(body.replace("</body>", script + "</body>"))
    return response


@app.after_request
def apply_security_response_headers(response):
    """Set browser hardening headers without exposing any application secret."""
    for name, value in security_response_headers(https_enabled=_secure_transport_enabled).items():
        response.headers.setdefault(name, value)
    if current_user.is_authenticated and request.endpoint != "static":
        response.headers.setdefault("Cache-Control", "no-store")
    return response


@app.errorhandler(413)
def request_too_large(_error):
    return "Yêu cầu vượt quá kích thước cho phép.", 413, {"Content-Type": "text/plain; charset=utf-8"}


def rate_limit_or_abort(scope: str, identifier: str, limit: int, seconds: int) -> bool:
    """Return False with a generic flash message, avoiding account enumeration."""
    key = f"{scope}:{client_address(request)}:{identifier or '-'}"
    if rate_limiter.allowed(key, limit, seconds):
        return True
    flash("Bạn đã thử quá nhiều lần. Vui lòng chờ ít phút rồi thử lại.", "error")
    return False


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


@app.template_filter("vn_time")
def format_vietnam_time(value, format_string="%d/%m/%Y %H:%M"):
    """SQLite drops timezone metadata, so stored timestamps are treated as UTC."""
    if value is None:
        return "-"
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(VIETNAM_TZ).strftime(format_string)


@app.template_filter("scan_duration")
def format_scan_duration(scan_run):
    """Render elapsed wall time for one persisted scan without exposing logs."""
    if not scan_run or not scan_run.started_at or not scan_run.finished_at:
        return "Đang chờ" if scan_run and scan_run.status == "queued" else "-"
    started_at, finished_at = scan_run.started_at, scan_run.finished_at
    if started_at.tzinfo is None:
        started_at = started_at.replace(tzinfo=timezone.utc)
    if finished_at.tzinfo is None:
        finished_at = finished_at.replace(tzinfo=timezone.utc)
    total_seconds = max(0, int((finished_at - started_at).total_seconds()))
    hours, remainder = divmod(total_seconds, 3600)
    minutes, seconds = divmod(remainder, 60)
    if hours:
        return f"{hours} giờ {minutes:02d} phút"
    if minutes:
        return f"{minutes} phút {seconds:02d} giây"
    return f"{seconds} giây"

engine = create_engine(os.environ.get("SECPIPE_DATABASE_URL", "sqlite:///app.db"))
Base.metadata.create_all(engine)
migrate_schema(engine)
SessionLocal = scoped_session(sessionmaker(bind=engine))


def mark_interrupted_scan_jobs():
    """Recover only genuinely stale local-thread jobs.

    Celery workers import this module too; marking every queued job failed at
    import time would race with a real worker in production.
    """
    if os.environ.get("SCAN_WORKER_MODE", "thread").lower() == "celery":
        return
    session = SessionLocal()
    stale_after = max(5, int(os.environ.get("SCAN_STALE_AFTER_MINUTES", "60")))
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=stale_after)
    stale_runs = (session.query(ScanRun).filter(ScanRun.status.in_(["queued", "running", "stopping", "cancelling"]),
                                                ScanRun.created_at < cutoff).all())
    for run in stale_runs:
        run.status = "failed"
        run.finished_at = datetime.now(timezone.utc)
        run.error_message = "Scan bị dừng vì ứng dụng SentriAI đã được khởi động lại."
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
        projects = (session.query(Project).join(TeamMember, TeamMember.team_id == Project.team_id)
                    .filter(TeamMember.user_id == current_user.id)
                    .order_by(Project.name).all())
        project_id = request.view_args["project_id"] if request.view_args and "project_id" in request.view_args else None
        role = get_user_role(session, current_user.id, project_id) if project_id else None
        latest_scan_detail_run = None
        if project_id:
            latest_scan_detail_run = (session.query(ScanRun)
                                      .filter(ScanRun.project_id == project_id,
                                              ScanRun.status.in_(["completed", "partial", "stopped"]))
                                      .order_by(ScanRun.created_at.desc()).first())
        project_ids = [project.id for project in projects]
        unread_notifications = (session.query(Notification).filter(
            Notification.user_id == current_user.id,
            Notification.is_read == 0,
            Notification.project_id.in_(project_ids or [-1]),
        ).count())
        return {"current_role": role, "available_projects": projects, "csrf_token": csrf_token,
                "unread_notification_count": unread_notifications,
                "latest_scan_detail_run": latest_scan_detail_run}
    return {"current_role": None, "available_projects": [], "csrf_token": csrf_token,
            "unread_notification_count": 0, "latest_scan_detail_run": None}


@app.teardown_appcontext
def remove_session(exception=None):
    SessionLocal.remove()


# Demo seed
def seed_demo_data(session):
    # Seed only when the demo environment is enabled.
    if os.environ.get("SECPIPE_SEED_DEMO", "").lower() not in {"1", "true", "yes"}:
        return
    if session.query(Project).count() > 0:
        return  # đã có dữ liệu rồi, không seed lại

    user = User(name="DDung", email="ddung@student.edu.vn",
                password_hash=hash_password("demo1234"), is_email_verified=1)
    viewer_user = User(name="GVHD", email="gvhd@school.edu.vn",
                        password_hash=hash_password("demo1234"), is_email_verified=1)
    team = Team(name="Khóa luận TLCN")
    session.add_all([user, viewer_user, team])
    session.commit()

    session.add(TeamMember(team_id=team.id, user_id=user.id, role="owner"))
    session.add(TeamMember(team_id=team.id, user_id=viewer_user.id, role="viewer"))
    session.commit()

    print("=" * 60)
    # ASCII-only so a legacy Windows cp1252 terminal cannot crash seeding.
    print("DEMO ACCOUNTS (login at /login):")
    print("  Owner : ddung@student.edu.vn / demo1234")
    print("  Viewer: gvhd@school.edu.vn / demo1234") 
    print("=" * 60)

    project = Project(
        team_id=team.id, name="ecommerce-api",
        repo_url="https://github.com/pnhu78110-sudo/vuln-test-repo",
        webhook_secret=secrets.token_hex(20),
    )
    session.add(project)
    session.commit()

    now = datetime.now(timezone.utc)

    # Demo scan history.
    run1 = ScanRun(project_id=project.id, commit_hash="1cd88af", trigger="push", status="completed",
                    created_at=now - timedelta(days=6), finished_at=now - timedelta(days=6))
    session.add(run1)
    session.commit()
    session.add_all([
        Finding(scan_run_id=run1.id, tool="bandit", severity="high", status="new",
                title="Hardcoded database credential", file_path="config/db.py",
                line_number=14, rule_id="B105", fingerprint="fp-secret"),
        Finding(scan_run_id=run1.id, tool="semgrep", severity="medium", status="new",
                title="Flask debug=True trong production", file_path="app.py",
                line_number=9, rule_id="flask.debug-true", fingerprint="fp-debug"),
    ])
    session.commit()

    run2 = ScanRun(project_id=project.id, commit_hash="e71bb02", trigger="manual", status="completed",
                    created_at=now - timedelta(days=2), finished_at=now - timedelta(days=2))
    session.add(run2)
    session.commit()
    session.add_all([
        Finding(scan_run_id=run2.id, tool="bandit", severity="high", status="new",
                title="Hardcoded database credential", file_path="config/db.py",
                line_number=14, rule_id="B105", fingerprint="fp-secret"),
        Finding(scan_run_id=run2.id, tool="zap", severity="high", status="new",
                title="Path traversal khi tải file đính kèm", file_path="routes/upload.py",
                line_number=41, rule_id="cwe-22", fingerprint="fp-traversal"),
    ])
    session.commit()

    run3 = ScanRun(project_id=project.id, commit_hash="a3f9c1e", trigger="push", status="completed",
                    created_at=now - timedelta(minutes=12), finished_at=now - timedelta(minutes=12))
    session.add(run3)
    session.commit()
    session.add_all([
        Finding(scan_run_id=run3.id, tool="semgrep", severity="critical", status="new",
                title="SQL Injection qua tham số truy vấn", file_path="routes/orders.py",
                line_number=88, rule_id="python.flask.security.injection.sql",
                fingerprint="fp-sqli",
                code_snippet=(
                    "86  query = \"SELECT * FROM orders WHERE id = \"\n"
                    "87  order_id = request.args.get('order_id')\n"
                    "88  query = query + order_id\n"
                    "89  cursor.execute(query)"
                ),
                ai_explanation=(
                    "Tham số order_id được nối trực tiếp vào câu lệnh SQL bằng "
                    "cộng chuỗi, cho phép chèn SQL tùy ý qua URL. Nên dùng "
                    "parameterized query thay vì string concatenation:\n\n"
                    "query = \"SELECT * FROM orders WHERE id = %s\"\n"
                    "cursor.execute(query, (order_id,))"
                )),
        Finding(scan_run_id=run3.id, tool="osv-scanner", severity="high", status="new",
                title="requests==2.19.1 dính CVE-2018-18074", file_path="requirements.txt",
                line_number=4, rule_id="CVE-2018-18074", fingerprint="fp-cve-requests",
                code_snippet=(
                    "2  flask==2.3.0\n"
                    "3  sqlalchemy==2.0.0\n"
                    "4  requests==2.19.1\n"
                    "5  jinja2==3.1.0"
                ),
                ai_explanation=(
                    "Phiên bản requests==2.19.1 dính lỗ hổng lộ HTTP Authorization "
                    "header khi bị redirect từ https sang http cùng hostname. "
                    "Nâng cấp lên requests>=2.20.0 để vá lỗi này:\n\n"
                    "requests==2.31.0"
                )),
    ])
    session.commit()

    # Run 3 omits two fingerprints for diff examples.


register_auth_routes(app, SessionLocal, rate_limit_or_abort, seed_demo_data)


# Helpers
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unknown": 4, "informational": 5}


def evidence_backed_findings(findings):
    """Return only findings whose saved severity recomputes from scanner JSON.

    Historic/sample records without raw scanner output remain inspectable by a
    direct link, but never contribute to dashboard, report, export or AI
    summary numbers. This prevents a template from presenting a hand-written
    row as if a scanner had returned it.
    """
    return [finding for finding in findings
            if scanner_evidence_state(finding)["severity_consistent"]]


def _finding_summary_key(finding: Finding) -> tuple:
    """Return the identity used only for project-level risk totals.

    Baseline and Active runs remain separate evidence streams in their cards
    and history. If ZAP gives both streams the same stable fingerprint, though,
    presenting it twice in a single "all scans" total is double counting one
    risk. Code findings are already sourced from exactly one latest Code Scan
    and therefore retain their individual row identity.
    """
    run = getattr(finding, "scan_run", None)
    if getattr(run, "scan_scope", None) == "dast":
        instance = {}
        if finding.tool == "zap":
            try:
                raw = json.loads(finding.raw_output or "{}")
                instance = raw.get("instance", {}) if isinstance(raw, dict) else {}
            except (TypeError, ValueError):
                instance = {}
            semantic_key = zap_semantic_alert_key(
                finding.title, finding.file_path, finding.rule_id, instance,
            )
            if semantic_key is not None:
                # Collapse only summary counters; keep raw evidence visible.
                return ("dast-semantic", *semantic_key)
        if finding.fingerprint:
            return ("dast", finding.tool, finding.fingerprint)
    return ("row", finding.id)


def _finding_summary_groups(findings) -> list[list[Finding]]:
    """Group cross-profile DAST duplicates without mutating their evidence."""
    groups = {}
    for finding in findings:
        groups.setdefault(_finding_summary_key(finding), []).append(finding)
    return list(groups.values())


def _summary_representatives(findings) -> list[Finding]:
    """Pick one newest row for each cross-profile DAST risk group.

    This is for aggregate counters and exports only. Individual Baseline and
    Active records remain available in scan history and the findings view.
    """
    return [max(group, key=lambda finding: finding.id or 0)
            for group in _finding_summary_groups(findings)]


def _is_empty_stopped_result(run: ScanRun) -> bool:
    """A stopped scan with no verified output cannot replace a usable result."""
    return run.status == "stopped" and not evidence_backed_findings(run.findings)


def assign_project_scan_numbers(session, project_id: int) -> dict[int, int]:
    """Attach stable, project-local presentation numbers to loaded ScanRun objects.

    Database IDs are intentionally global and must not be reset: other tables
    reference them and a reset risks linking a finding to the wrong scan.  The
    display order below is only the label shown to people. It starts at 1 for
    every project, remains meaningful whether the run is Code Scan or DAST,
    and does not rewrite other labels when an old run is deleted.
    """
    ordered_runs = (session.query(ScanRun)
                    .filter(ScanRun.project_id == project_id)
                    .order_by(ScanRun.created_at.asc(), ScanRun.id.asc()).all())
    numbers, used = {}, set()
    for run in ordered_runs:
        number = int(run.display_order or 0)
        if number <= 0 or number in used:
            number = 1
            while number in used:
                number += 1
        numbers[run.id] = number
        used.add(number)
    # Keep project-local labels stable during this request.
    session.info[("project_scan_numbers", project_id)] = numbers
    for run in ordered_runs:
        run._display_number = numbers[run.id]
        run._display_number_by_id = numbers
    return numbers


def _next_project_scan_display_order(session, project_id: int) -> int:
    """Find the first free visible label; internal IDs are never reused."""
    used = {
        int(number) for (number,) in session.query(ScanRun.display_order).filter(
            ScanRun.project_id == project_id,
            ScanRun.display_order.isnot(None),
        ).all() if int(number or 0) > 0
    }
    number = 1
    while number in used:
        number += 1
    return number


def get_latest_run(session, project_id):
    return (
        session.query(ScanRun)
        .filter_by(project_id=project_id)
        .order_by(ScanRun.created_at.desc())
        .first()
    )


report_service = ReportService(
    assign_project_scan_numbers=assign_project_scan_numbers,
    evidence_backed_findings=evidence_backed_findings,
    summary_representatives=_summary_representatives,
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


def _sla_hours_for(project, severity: str) -> int | None:
    """Return the configured remediation target for a severity."""
    return {
        "critical": project.sla_critical_hours,
        "high": project.sla_high_hours,
        "medium": project.sla_medium_hours,
    }.get(severity)


def _is_sla_overdue(finding: Finding, now=None) -> bool:
    if not finding.due_at or finding.status in {"fixed", "ignored"}:
        return False
    now = now or datetime.now(timezone.utc)
    due = finding.due_at.replace(tzinfo=timezone.utc) if finding.due_at.tzinfo is None else finding.due_at
    return due < now


def _ensure_sla_deadlines(session, project: Project, findings) -> None:
    """Backfill an SLA due date for historical findings before evaluating risk."""
    changed = False
    for finding in findings:
        if finding.due_at:
            continue
        hours = _sla_hours_for(project, finding.severity)
        if not hours:
            continue
        created = finding.created_at or datetime.now(timezone.utc)
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        finding.due_at = created + timedelta(hours=hours)
        changed = True
    if changed:
        session.commit()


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
    _finding_summary_groups, _ensure_sla_deadlines, _is_sla_overdue, SEVERITY_ORDER,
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
    }


def build_project_report_data(session, project_id, scan_scope: str = "code",
                              scan_run_id: int | None = None):
    return report_service.build_data(session, project_id, scan_scope, scan_run_id)


def _report_source_descriptions(data: dict) -> list[str]:
    return report_service.source_descriptions(data)


def project_report_markdown(project, data):
    return report_service.markdown(project, data)


def project_report_pdf(project, data):
    return report_service.pdf(project, data)


register_report_routes(
    app, SessionLocal, project_access_required,
    build_project_report_data, project_report_markdown, project_report_pdf,
)


def _generate_finding_remediation_response(project_id: int, finding_id: int, mode: str):
    """Generate and persist one evidence-gated remediation mode."""
    session = SessionLocal()
    finding = session.get(Finding, finding_id)
    if not finding or finding.scan_run.project_id != project_id:
        abort(404)
    if mode not in {"quick", "detail"}:
        abort(400)
    if not scanner_evidence_state(finding)["severity_consistent"]:
        flash("Finding này thiếu raw output scanner hoặc mức độ không khớp dữ liệu gốc; không dùng làm dữ liệu cho AI. Hãy quét lại để tạo evidence xác thực.", "error")
        return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))
    try:
        prepared = remediation_request_bundle(finding, mode)
        _prompt, evidence_pack, input_hash = prepared
        model_name = os.environ.get("GEMINI_MODEL", "gemini-2.5-flash")
        prompt_version = remediation_prompt_version(mode)
        project = session.get(Project, project_id)
        # Reuse only evidence-matched, citation-checked responses.
        cached = None
        if project:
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
            if candidate_check["verified"]:
                answer, citation_check, reused_cache = cached.response, candidate_check, True
            else:
                cached = None
        if not cached:
            quota_action = "remediation_quick" if mode == "quick" else "remediation_detail"
            if not _reserve_gemini_request(session, project_id, current_user.id, quota_action):
                flash(_gemini_quota_message(), "error")
                return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))
            answer, evidence_pack, citation_check = generate_grounded_remediation(
                finding, mode, prepared=prepared,
            )
        # Keep detailed and quick answers in separate versions.
        if mode == "detail":
            finding.ai_explanation = answer
        session.add(AIExplanationVersion(
            finding_id=finding.id, requested_by_user_id=current_user.id,
            model_name=model_name, prompt_version=prompt_version, input_hash=input_hash,
            mode=mode, response=answer,
            evidence_snapshot=json.dumps(evidence_pack, ensure_ascii=False),
            citation_checked=1, citation_verified=1 if citation_check["verified"] else 0,
            citation_ids=",".join(citation_check["cited_ids"]),
        ))
        session.commit()
        action = "khắc phục nhanh" if mode == "quick" else "khắc phục chi tiết"
        if reused_cache:
            flash(f"Đã dùng lại {action} đã xác minh từ evidence trùng khớp; không gọi thêm Gemini.", "success")
        else:
            flash(f"Đã tạo {action} từ Gemini.", "success")
    except AIServiceError as error:
        flash(str(error), "error")
    return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))


def _ai_dast_context(session, project: Project) -> str:
    """Return bounded, non-secret DAST context for the project assistant.

    This makes the assistant useful for configuration without turning it into a
    source of invented URLs or leaking the saved test-account credentials.
    """
    route_catalog, architecture, runtime_readiness = {}, {}, {}
    code_run = (session.query(ScanRun)
                .filter(ScanRun.project_id == project.id,
                        ScanRun.repository_generation == project.repository_generation,
                        ScanRun.scan_scope == "code",
                        ScanRun.status.in_(["completed", "partial", "stopped"]))
                .order_by(ScanRun.created_at.desc()).first())
    if code_run and code_run.code_coverage_json:
        try:
            coverage = json.loads(code_run.code_coverage_json)
            route_catalog = coverage.get("routes", {})
            architecture = coverage.get("architecture", {})
            runtime_readiness = coverage.get("runtime_readiness", {})
        except (TypeError, ValueError, AttributeError):
            route_catalog = {}
    suggestions = suggest_auth_urls(project.dast_target_url, route_catalog)
    lines = [
        "Đây là metadata DAST của project, không phải bằng chứng quét hoàn tất.",
        f"DAST đang {'bật' if project.dast_enabled else 'tắt'}; profile={project.dast_profile or 'chưa chọn'}; "
        f"preset={project.dast_scan_preset or 'chưa chọn'}.",
        (f"Đăng nhập được cấu hình: mode={project.dast_auth_mode or 'form'}; "
         f"đã bật={'có' if project.dast_auth_enabled else 'không'}. "
         "Không cung cấp hoặc suy luận credential/token."),
    ]
    # Inventory distinguishes source routes from ZAP observations.
    inventory = endpoint_inventory_summary(session, project.id, project.repository_generation)
    lines.append(
        "Endpoint inventory DAST: "
        f"{inventory['total']} endpoint lưu an toàn; "
        f"{inventory['observed_by_zap']} đã ZAP quan sát; "
        f"{inventory['from_code']} từ Code Scan; "
        f"{inventory['not_observed']} có trong nguồn nhưng chưa quan sát; "
        f"{inventory['needs_manual_input']} cần request mẫu/thao tác nghiệp vụ."
    )
    if route_catalog:
        lines.append(f"Code Scan #{getattr(code_run, 'display_number', code_run.id)} có "
                     f"{len(route_catalog.get('items', []))} ứng viên route tĩnh.")
    if isinstance(architecture, dict) and architecture.get("label"):
        lines.append("Nhận diện kiến trúc tự động: "
                     f"{architecture['label']} (độ tin cậy {architecture.get('confidence', 'không rõ')}).")
        evidence = architecture.get("evidence")
        if isinstance(evidence, list) and evidence:
            lines.append("Bằng chứng tĩnh: " + "; ".join(str(item) for item in evidence[:5]) + ".")
        lines.append("Đây là phân loại từ source/manifest, không phải kết luận về cấu hình triển khai thực tế.")
    else:
        lines.append("Chưa có dữ liệu nhận diện kiến trúc; cần một Code Scan mới để phân tích manifest/cấu trúc repo.")
    if isinstance(runtime_readiness, dict) and runtime_readiness.get("version"):
        lines.append("Chuẩn bị runtime từ phân tích tĩnh: "
                     f"{runtime_readiness.get('label', 'không rõ')}. "
                     "Đây không phải bằng chứng ứng dụng đang chạy.")
        methods = runtime_readiness.get("methods")
        if isinstance(methods, list) and methods:
            rendered = []
            for method in methods[:4]:
                if not isinstance(method, dict):
                    continue
                label = str(method.get("label") or "runtime")
                command = str(method.get("command") or "")
                rendered.append(f"{label}: {command}" if command else label)
            if rendered:
                lines.append("Lệnh gợi ý đọc từ manifest: " + "; ".join(rendered) + ".")
        lines.append("Không tự chạy lệnh, tạo .env, import database hoặc suy luận URL hoạt động; hãy dùng log runtime và preflight DAST để xác minh.")
    if suggestions["login"]:
        lines.append("Ứng viên trang login từ mã nguồn: " + ", ".join(
            item["path"] for item in suggestions["login"]))
    if suggestions["verify"]:
        lines.append("Ứng viên URL kiểm tra phiên từ mã nguồn (chưa xác minh): " + ", ".join(
            item["path"] for item in suggestions["verify"]))
    if not suggestions["login"] and not suggestions["verify"]:
        lines.append("Chưa có route login/kiểm tra phiên đủ dữ liệu từ Code Scan; không tự đoán URL.")

    dast_candidates = (session.query(ScanRun)
                       .filter(ScanRun.project_id == project.id,
                               ScanRun.repository_generation == project.repository_generation,
                               ScanRun.scan_scope == "dast",
                               ScanRun.status.in_(["completed", "partial", "stopped", "failed"]))
                       .order_by(ScanRun.created_at.desc()).all())
    dast_run = next((run for run in dast_candidates
                     if matches_current_dast_target(run, project.dast_target_url)), None)
    if not dast_run:
        lines.append("Chưa có lượt DAST hoàn tất/thất bại để tham chiếu.")
        return "\n".join(lines)
    lines.append(f"Lượt DAST gần nhất: trạng thái={dast_run.status}; profile={dast_run.scan_profile or 'không rõ'}.")
    # Redact diagnostics before exposing them to the assistant.
    if dast_run.status in {"failed", "partial", "stopped"} and dast_run.error_message:
        diagnostic = _redact_scan_diagnostic(str(dast_run.error_message)).strip()
        if diagnostic:
            lines.append("Chẩn đoán an toàn từ lượt này: " + diagnostic[:1200])
    try:
        preflight = json.loads(dast_run.dast_preflight_json or "{}")
    except (TypeError, ValueError):
        preflight = {}
    if isinstance(preflight, dict):
        lines.append(f"Xác minh đăng nhập trước quét: {preflight.get('auth_status', 'không có dữ liệu')}.")
        checks = preflight.get("checks", {})
        if isinstance(checks, dict):
            check_labels = {"target": "target", "login": "login", "auth_check": "URL kiểm tra"}
            states = []
            for key, label in check_labels.items():
                check = checks.get(key)
                if isinstance(check, dict):
                    states.append(f"{label}=" + (f"HTTP {check.get('http_status')}" if check.get("reachable")
                                                   else "không kết nối"))
            if states:
                lines.append("Preflight: " + "; ".join(states) + ".")
    try:
        discovery = json.loads(dast_run.dast_discovery_json or "{}")
    except (TypeError, ValueError):
        discovery = {}
    requests = discovery.get("requests", {}) if isinstance(discovery, dict) else {}
    if isinstance(requests, dict) and isinstance(requests.get("total"), int):
        lines.append(f"Lượt DAST này quan sát {requests['total']} method + đường dẫn trước Active; "
                     "không đồng nghĩa tất cả đã được Active kiểm thử.")
    seed = discovery.get("seed_guidance", {}) if isinstance(discovery, dict) else {}
    if isinstance(seed, dict) and isinstance(seed.get("total"), int):
        lines.append(
            "Dẫn đường DAST: dùng "
            f"{seed.get('from_unobserved_catalogue', 0)} GET từ Code Scan/OpenAPI chưa quan sát và "
            f"{seed.get('from_observed_inventory', 0)} GET lịch sử; crawler vẫn tự khám phá URL mới."
        )
        if isinstance(seed.get("inventory_observed_by_zap_after"), int):
            lines.append(
                "Inventory sau lượt: "
                f"{seed['inventory_observed_by_zap_after']} đã ZAP quan sát, "
                f"{seed.get('inventory_not_observed_after', 0)} chưa quan sát, "
                f"{seed.get('inventory_needs_manual_input_after', 0)} cần dữ liệu mẫu/thao tác."
            )
    return "\n".join(lines)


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
                          Finding.fingerprint == finding.fingerprint,
                          Finding.status == "fixed")
                  .order_by(ScanRun.created_at.desc()).all())
    for prior in candidates:
        prior_run = prior.scan_run
        if current_run.scan_scope == "dast":
            if (prior_run.scan_profile != current_run.scan_profile or
                    prior_run.dast_target_snapshot != current_run.dast_target_snapshot or
                    prior_run.dast_target_type != current_run.dast_target_type):
                continue
        if not scanner_evidence_state(prior).get("severity_consistent"):
            continue
        manual_fix = (session.query(FindingStatusLog)
                      .filter(FindingStatusLog.finding_id == prior.id,
                              FindingStatusLog.new_status == "fixed",
                              FindingStatusLog.changed_by.is_not(None),
                              FindingStatusLog.changed_at <= current_run.created_at)
                      .order_by(FindingStatusLog.changed_at.desc()).first())
        if not manual_fix:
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
    baseline_runs = []
    for scope in ("code", "dast"):
        candidates = (session.query(ScanRun).filter(ScanRun.project_id == project_id,
                                                     ScanRun.repository_generation == project.repository_generation,
                                                     ScanRun.scan_scope == scope,
                                                     ScanRun.status.in_(["completed", "partial", "stopped"]))
                      .order_by(ScanRun.created_at.desc()).all())
        run = next((candidate for candidate in candidates
                    if scope != "dast" or matches_current_dast_target(candidate, project.dast_target_url)), None)
        if run:
            baseline_runs.append(run)
    recent_findings = sorted((finding for run in baseline_runs for finding in evidence_backed_findings(run.findings)),
                             key=lambda item: (SEVERITY_ORDER.get(item.severity, 9), item.created_at), reverse=False)[:12]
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
    latest_code = next((run for run in runs if run.scan_scope == "code"), None)
    latest_dast_by_profile = {}
    for run in runs:
        if run.scan_scope == "dast" and matches_current_dast_target(run, project.dast_target_url):
            latest_dast_by_profile.setdefault(run.scan_profile or "legacy", run)

    def render_stream(label: str, run: ScanRun) -> str:
        all_findings = list(run.findings)
        verified = evidence_backed_findings(all_findings)
        counts = {severity: 0 for severity in SEVERITY_ORDER}
        for finding in verified:
            if finding.severity in counts:
                counts[finding.severity] += 1
        severity_text = ", ".join(
            f"{severity}={count}" for severity, count in counts.items() if count
        ) or "không có finding evidence-backed"
        unverified = len(all_findings) - len(verified)
        tool_states = ", ".join(
            f"{item.tool}:{item.status}" for item in sorted(run.tool_runs, key=lambda item: item.tool)
        ) or "không có trạng thái tool chi tiết"
        return (
            f"{label} · lượt #{run.display_number} · trạng thái={run.status}; "
            f"finding evidence-backed={len(verified)} ({severity_text}); "
            f"loại do thiếu/không khớp raw evidence={unverified}; tool={tool_states}."
        )

    lines = ["Chỉ gồm dữ liệu của repository generation hiện tại; finding phải khớp raw output scanner."]
    if latest_code:
        lines.append(render_stream("Code Scan", latest_code))
    for profile in ("baseline", "active", "legacy"):
        run = latest_dast_by_profile.get(profile)
        if run:
            profile_label = "DAST cũ" if profile == "legacy" else f"DAST {profile.capitalize()}"
            lines.append(render_stream(profile_label, run))
    return "\n".join(lines)


register_finding_routes(
    app, SessionLocal, project_access_required, _restore_auto_closed_findings,
    assign_project_scan_numbers, _is_empty_stopped_result, evidence_backed_findings,
    _summary_representatives, SEVERITY_ORDER, _manual_fixed_reappearance,
    _reappearance_assistant_question, _ai_quality_stats, _ai_remediation_view,
    _dast_origin_aggregation, _project_assignable_members, _is_sla_overdue,
)

register_assistant_routes(
    app, SessionLocal, project_access_required, editor_required,
    _generate_finding_remediation_response, _reserve_gemini_request, _gemini_quota_message,
    redact_sensitive_text, lambda prompt: generate_gemini_text(prompt), compact_assistant_reply,
    project_assistant_prompt, _ai_finding_summaries, _ai_dast_context,
    _ai_repository_setup_context, _ai_scan_summary_context,
    _local_runtime_setup_answer, _public_runtime_setup_answer,
)


# GitHub webhook
def verify_github_signature(payload_body: bytes, signature_header: str, secret: str) -> bool:
    """
    Xác thực request THẬT SỰ đến từ GitHub, không phải ai đó giả mạo gọi vào
    endpoint để kích hoạt quét khống. GitHub ký mỗi request bằng HMAC-SHA256
    dùng webhook_secret đã cấu hình - ta tự tính lại chữ ký, so sánh xem có
    khớp không (dùng hmac.compare_digest để tránh timing attack).
    """
    if not signature_header or not signature_header.startswith("sha256="):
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
                scan_mode: str = "full") -> ScanRun:
    """Persist a visible queued job before starting the worker thread."""
    project = session.get(Project, project_id)
    scan_run = ScanRun(
        project_id=project_id, commit_hash=commit_hash, trigger=trigger,
        display_order=_next_project_scan_display_order(session, project_id),
        created_at=datetime.now(timezone.utc), status="queued", scan_scope=scan_scope,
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
    if not project or not scan_run:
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
                    "scanned" if completed_run.status in {"completed", "partial", "stopped"} else "failed"
                )
                pending_change.reviewed_at = datetime.now(timezone.utc)
                session.commit()
    except Exception as e:
        session.expire(scan_run)
        if scan_run.status in {"queued", "running", "stopping", "cancelling"}:
            scan_run.status = "failed"
            scan_run.finished_at = datetime.now(timezone.utc)
            scan_run.error_message = (summarize_dast_failure(e)
                                      if scan_run.scan_scope == "dast" else str(e))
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
    VIETNAM_TZ, docker_runtime_status, check_dast_readiness, write_audit_log,
)

register_scan_history_routes(
    app, SessionLocal, project_access_required, editor_required, owner_required,
    _rebuild_project_endpoint_inventory, write_audit_log,
)

register_dast_config_routes(
    app, SessionLocal, project_access_required, owner_required, write_audit_log,
    _reject_transient_dast_auth_url, _dast_readiness_session_key,
    lambda *args, **kwargs: detect_dast_auth_configuration(*args, **kwargs),
)


if __name__ == "__main__":
    debug_enabled = (not environment_is_production()
                     and os.environ.get("FLASK_DEBUG", "0") == "1")
    app.run(host=os.environ.get("FLASK_HOST", "127.0.0.1"),
            debug=debug_enabled, use_reloader=False)
