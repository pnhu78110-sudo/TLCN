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
from datetime import datetime, timezone, timedelta
from zoneinfo import ZoneInfo
from urllib.parse import urlparse, parse_qsl

from dotenv import load_dotenv

from flask import Flask, render_template, redirect, url_for, request, abort, jsonify, flash, Response, session as flask_session
from flask_login import login_user, logout_user, login_required, current_user
from sqlalchemy import create_engine, func
from sqlalchemy.orm import sessionmaker, scoped_session
from werkzeug.security import check_password_hash

from models import (
    Base, User, Team, TeamMember, Project, ScanRun, Finding, FindingStatusLog, EmailVerificationOTP,
    AIChatMessage, AuditLog, FindingComment, AIFeedback, Notification, AIExplanationVersion,
    DastEndpointInventory,
)
from db_migrations import migrate_schema
from diff_logic import diff_latest_two_runs
from pipeline import (run_full_scan, validate_dast_target, validate_dast_extra_origin,
                      ScannerError, _redact_scan_diagnostic, _bootstrap_dast_endpoint_inventory)
from auth import init_login, hash_password, verify_password, get_user_role, \
    require_project_access, require_role
from email_service import send_verification_otp, send_password_reset_otp, EmailDeliveryError
from ai_service import (AIServiceError, chat_prompt, generate_gemini_text, scanner_guidance,
                        finding_evidence_pack, generate_grounded_finding_analysis, validate_evidence_citations,
                        project_assistant_prompt)
from security import rate_limiter, client_address
from secrets_store import encrypt_secret, decrypt_secret
from severity_evidence import severity_evidence, scanner_evidence_state
from route_inventory import suggest_auth_urls
from dast_runtime import docker_runtime_status
from dast_endpoint_inventory import coverage_state, endpoint_inventory_summary
from repo_setup_guide import (RepositoryGuideError, cached_repository_setup_context,
                              repository_url_from_question)

load_dotenv()

app = Flask(__name__)
app.jinja_env.globals["severity_evidence"] = severity_evidence
app.jinja_env.globals["scanner_evidence_state"] = scanner_evidence_state
# A stable value keeps sessions valid across restarts.  Local development may
# fall back to a random value, but deployment must set FLASK_SECRET_KEY.
app.secret_key = os.environ.get("FLASK_SECRET_KEY", secrets.token_hex(32))
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    # Set FLASK_COOKIE_SECURE=1 on Render/HTTPS.  Keeping the default false
    # preserves the documented http://127.0.0.1 development flow.
    SESSION_COOKIE_SECURE=os.environ.get("FLASK_COOKIE_SECURE", "0") == "1",
)
VIETNAM_TZ = ZoneInfo("Asia/Ho_Chi_Minh")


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
    """Remove JWTs from historical diagnostics created by older scan code."""
    session = SessionLocal()
    changed = False
    for run in session.query(ScanRun).filter(ScanRun.error_message.isnot(None)).all():
        redacted = _redact_scan_diagnostic(run.error_message)
        if redacted != run.error_message:
            run.error_message = redacted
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


# ---------------------------------------------------------------------------
# Seed dữ liệu demo nếu DB đang trống - để bạn xem giao diện có dữ liệu ngay
# ---------------------------------------------------------------------------
def seed_demo_data(session):
    # Sample findings must never appear in an ordinary installation. This is
    # available only for an explicitly requested UI-demo environment.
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

    # 3 lần quét giả, mô phỏng dữ liệu Bandit/Semgrep/ZAP/OSV-Scanner đã chạy thật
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

    # fp-secret và fp-debug KHÔNG xuất hiện ở run3 -> sẽ tự bị đánh dấu "fixed"
    # bởi apply_diff_to_status khi trang overview được load lần đầu.


# ---------------------------------------------------------------------------
# Helper
# ---------------------------------------------------------------------------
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


def assign_project_scan_numbers(session, project_id: int) -> dict[int, int]:
    """Attach chronological, project-local numbers to loaded ScanRun objects.

    Database IDs are intentionally global and must not be reset: other tables
    reference them and a reset risks linking a finding to the wrong scan.  The
    ordinal below is only the label shown to people.  It starts at 1 for every
    project and remains meaningful whether the run is Code Scan or DAST.
    """
    ordered_runs = (session.query(ScanRun)
                    .filter(ScanRun.project_id == project_id)
                    .order_by(ScanRun.created_at.asc(), ScanRun.id.asc()).all())
    numbers = {run.id: position for position, run in enumerate(ordered_runs, start=1)}
    # SQLAlchemy's identity map holds objects weakly. Store the map in the
    # request/session so later queries for the same ScanRun still render the
    # same local number even when an earlier temporary object was collected.
    session.info[("project_scan_numbers", project_id)] = numbers
    for run in ordered_runs:
        run._display_number = numbers[run.id]
        run._display_number_by_id = numbers
    return numbers


def get_latest_run(session, project_id):
    return (
        session.query(ScanRun)
        .filter_by(project_id=project_id)
        .order_by(ScanRun.created_at.desc())
        .first()
    )


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    session = SessionLocal()
    seed_demo_data(session)
    if not current_user.is_authenticated:
        return redirect(url_for("login"))
    project = (session.query(Project).join(TeamMember, TeamMember.team_id == Project.team_id)
               .filter(TeamMember.user_id == current_user.id)
               .order_by(Project.created_at.desc()).first())
    if not project:
        return redirect(url_for("create_project"))
    return redirect(url_for("overview", project_id=project.id))


@app.route("/login", methods=["GET", "POST"])
def login():
    session = SessionLocal()
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if not rate_limit_or_abort("login", email, 8, 15 * 60):
            return render_template("login.html"), 429
        user = session.query(User).filter_by(email=email).first()
        if user and verify_password(user, password) and user.is_email_verified:
            login_user(user)
            return redirect(url_for("index"))
        if user and verify_password(user, password):
            flash("Bạn cần xác nhận OTP trước khi đăng nhập.", "error")
            return redirect(url_for("verify_email", email=user.email))
        flash("Sai email hoặc mật khẩu.", "error")
    return render_template("login.html")


def _issue_verification_otp(session, user: User) -> None:
    """Invalidate older codes, persist a hashed six-digit code, then email it."""
    now = datetime.utcnow()
    session.query(EmailVerificationOTP).filter_by(user_id=user.id, used_at=None).update(
        {EmailVerificationOTP.used_at: now}
    )
    code = f"{secrets.randbelow(1_000_000):06d}"
    session.add(EmailVerificationOTP(
        user_id=user.id,
        code_hash=hash_password(code),
        expires_at=now + timedelta(minutes=10),
    ))
    session.commit()
    send_verification_otp(user.email, code)


def _issue_password_reset_otp(session, user: User) -> None:
    now = datetime.utcnow()
    session.query(EmailVerificationOTP).filter_by(user_id=user.id, purpose="password_reset", used_at=None).update({EmailVerificationOTP.used_at: now})
    code = f"{secrets.randbelow(1_000_000):06d}"
    session.add(EmailVerificationOTP(user_id=user.id, code_hash=hash_password(code), purpose="password_reset", expires_at=now + timedelta(minutes=10)))
    session.commit()
    send_password_reset_otp(user.email, code)


@app.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("index"))
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")
        if not rate_limit_or_abort("register", email, 5, 60 * 60):
            return render_template("register.html"), 429
        if len(name) < 2 or "@" not in email:
            flash("Hãy nhập họ tên và email hợp lệ.", "error")
        elif len(password) < 10:
            flash("Mật khẩu cần ít nhất 10 ký tự.", "error")
        elif password != confirm_password:
            flash("Xác nhận mật khẩu chưa khớp.", "error")
        else:
            session = SessionLocal()
            user = session.query(User).filter_by(email=email).first()
            if user and user.is_email_verified:
                flash("Email này đã được đăng ký. Hãy đăng nhập.", "error")
            else:
                if not user:
                    user = User(name=name, email=email, password_hash=hash_password(password))
                    session.add(user)
                    session.commit()
                try:
                    _issue_verification_otp(session, user)
                    flash("Đã gửi mã OTP gồm 6 số. Mã có hiệu lực 10 phút.", "success")
                    return redirect(url_for("verify_email", email=email))
                except EmailDeliveryError as error:
                    flash(f"Không gửi được OTP: {error}", "error")
    return render_template("register.html")


@app.route("/verify-email", methods=["GET", "POST"])
def verify_email():
    email = request.values.get("email", "").strip().lower()
    if request.method == "POST":
        code = request.form.get("code", "").strip()
        if not rate_limit_or_abort("verify_otp", email, 8, 15 * 60):
            return render_template("verify_email.html", email=email), 429
        session = SessionLocal()
        user = session.query(User).filter_by(email=email).first()
        otp = (session.query(EmailVerificationOTP)
               .filter_by(user_id=user.id if user else None, used_at=None)
               .order_by(EmailVerificationOTP.created_at.desc()).first())
        now = datetime.utcnow()
        if not user or not otp or otp.expires_at < now or otp.attempts >= 5:
            flash("Mã OTP không hợp lệ hoặc đã hết hạn. Hãy gửi lại mã mới.", "error")
        elif not check_password_hash(otp.code_hash, code):
            otp.attempts += 1
            session.commit()
            flash("Mã OTP không đúng.", "error")
        else:
            otp.used_at = now
            user.is_email_verified = 1
            # A verified user needs an Owner workspace before creating their
            # first project; otherwise they would land on an empty dead end.
            if not session.query(TeamMember).filter_by(user_id=user.id).first():
                personal_team = Team(name=f"Không gian của {user.name}")
                session.add(personal_team)
                session.flush()
                session.add(TeamMember(team_id=personal_team.id, user_id=user.id, role="owner"))
            session.commit()
            flash("Xác nhận email thành công. Bạn có thể đăng nhập để tạo dự án đầu tiên.", "success")
            return redirect(url_for("login"))
    return render_template("verify_email.html", email=email)


@app.route("/verify-email/resend", methods=["POST"])
def resend_verification_email():
    email = request.form.get("email", "").strip().lower()
    if not rate_limit_or_abort("resend_otp", email, 3, 15 * 60):
        return redirect(url_for("verify_email", email=email))
    session = SessionLocal()
    user = session.query(User).filter_by(email=email).first()
    if not user or user.is_email_verified:
        abort(404)
    try:
        _issue_verification_otp(session, user)
        flash("Đã gửi mã OTP mới.", "success")
    except EmailDeliveryError as error:
        flash(f"Không gửi được OTP: {error}", "error")
    return redirect(url_for("verify_email", email=email))


@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        if not rate_limit_or_abort("forgot_password", email, 3, 30 * 60):
            return render_template("forgot_password.html"), 429
        session = SessionLocal()
        user = session.query(User).filter_by(email=email, is_email_verified=1).first()
        if user:
            try:
                _issue_password_reset_otp(session, user)
            except EmailDeliveryError:
                flash("Không thể gửi email lúc này. Hãy thử lại sau.", "error")
                return render_template("forgot_password.html")
        flash("Nếu email tồn tại, mã đặt lại mật khẩu đã được gửi.", "success")
        return redirect(url_for("reset_password", email=email))
    return render_template("forgot_password.html")


@app.route("/reset-password", methods=["GET", "POST"])
def reset_password():
    email = request.values.get("email", "").strip().lower()
    if request.method == "POST":
        password, confirm, code = request.form.get("password", ""), request.form.get("confirm_password", ""), request.form.get("code", "").strip()
        if not rate_limit_or_abort("reset_otp", email, 8, 15 * 60):
            return render_template("reset_password.html", email=email), 429
        session = SessionLocal(); user = session.query(User).filter_by(email=email).first()
        otp = session.query(EmailVerificationOTP).filter_by(user_id=user.id if user else None, purpose="password_reset", used_at=None).order_by(EmailVerificationOTP.created_at.desc()).first()
        if len(password) < 10 or password != confirm:
            flash("Mật khẩu cần ít nhất 10 ký tự và phải khớp xác nhận.", "error")
        elif not otp or otp.expires_at < datetime.utcnow() or otp.attempts >= 5 or not check_password_hash(otp.code_hash, code):
            if otp: otp.attempts += 1; session.commit()
            flash("Mã OTP không hợp lệ hoặc đã hết hạn.", "error")
        else:
            otp.used_at = datetime.utcnow(); user.password_hash = hash_password(password); session.commit()
            flash("Đặt lại mật khẩu thành công. Hãy đăng nhập.", "success")
            return redirect(url_for("login"))
    return render_template("reset_password.html", email=email)


@app.route("/forgot-password/resend", methods=["POST"])
def resend_password_reset_otp():
    """Issue a replacement reset OTP without exposing account existence."""
    email = request.form.get("email", "").strip().lower()
    if not email:
        flash("Thiếu email để gửi lại mã OTP.", "error")
        return redirect(url_for("forgot_password"))
    if not rate_limit_or_abort("forgot_password", email, 3, 30 * 60):
        return redirect(url_for("reset_password", email=email))
    session = SessionLocal()
    user = session.query(User).filter_by(email=email, is_email_verified=1).first()
    if user:
        try:
            _issue_password_reset_otp(session, user)
        except EmailDeliveryError:
            flash("Không thể gửi email lúc này. Hãy thử lại sau.", "error")
            return redirect(url_for("reset_password", email=email))
    flash("Nếu email tồn tại, mã OTP mới đã được gửi.", "success")
    return redirect(url_for("reset_password", email=email))


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    logout_user()
    return redirect(url_for("login"))


def _team_role(session, team_id: int) -> str | None:
    membership = session.query(TeamMember).filter_by(team_id=team_id, user_id=current_user.id).first()
    return membership.role if membership else None


def write_audit_log(session, action: str, *, team_id: int | None = None,
                    project_id: int | None = None, details: str | None = None) -> None:
    """Queue an audit entry in the caller's transaction; never log secrets."""
    session.add(AuditLog(team_id=team_id, project_id=project_id,
                         actor_user_id=current_user.id if current_user.is_authenticated else None,
                         action=action, details=details))


@app.route("/team/<int:team_id>")
@login_required
def team_detail(team_id):
    session = SessionLocal()
    team = session.get(Team, team_id)
    role = _team_role(session, team_id)
    if not team or role is None:
        abort(404)
    project = session.query(Project).filter_by(team_id=team_id).first()
    if not project:
        flash("Team này chưa có project. Hãy tạo project đầu tiên trước.", "error")
        return redirect(url_for("create_project"))
    audit_logs = (session.query(AuditLog).filter_by(team_id=team_id)
                  .order_by(AuditLog.created_at.desc()).limit(12).all())
    # /team/<id> has team_id rather than project_id, so pass the resolved
    # role to the shared sidebar explicitly.
    return render_template("team.html", team=team, project=project, members=team.members,
                           audit_logs=audit_logs, is_owner=(role == "owner"), current_role=role)


@app.route("/team/<int:team_id>/members", methods=["POST"])
@login_required
def add_team_member(team_id):
    session = SessionLocal()
    if _team_role(session, team_id) != "owner":
        abort(403)
    email = request.form.get("email", "").strip().lower()
    role = request.form.get("role", "viewer")
    user = session.query(User).filter_by(email=email).first()
    if role not in {"member", "viewer"}:
        abort(400)
    if not user:
        flash("Người này chưa có tài khoản. Hãy yêu cầu họ đăng ký và xác nhận OTP trước.", "error")
    elif session.query(TeamMember).filter_by(team_id=team_id, user_id=user.id).first():
        flash("Người dùng đã là thành viên của team.", "error")
    else:
        session.add(TeamMember(team_id=team_id, user_id=user.id, role=role))
        write_audit_log(session, "team.member_added", team_id=team_id,
                        details=f"Added user_id={user.id} as {role}")
        session.commit()
        flash("Đã thêm thành viên vào team.", "success")
    return redirect(url_for("team_detail", team_id=team_id))


@app.route("/team/<int:team_id>/members/<int:member_id>/role", methods=["POST"])
@login_required
def update_team_member_role(team_id, member_id):
    session = SessionLocal()
    if _team_role(session, team_id) != "owner":
        abort(403)
    member = session.get(TeamMember, member_id)
    role = request.form.get("role")
    if not member or member.team_id != team_id or role not in {"member", "viewer"}:
        abort(400)
    if member.user_id == current_user.id:
        flash("Owner không thể tự hạ quyền tại đây.", "error")
    else:
        member.role = role
        write_audit_log(session, "team.member_role_changed", team_id=team_id,
                        details=f"Changed user_id={member.user_id} to {role}")
        session.commit()
        flash("Đã cập nhật quyền thành viên.", "success")
    return redirect(url_for("team_detail", team_id=team_id))


@app.route("/team/<int:team_id>/transfer-owner", methods=["POST"])
@login_required
def transfer_team_owner(team_id):
    """Atomically hand owner role to an existing team member."""
    session = SessionLocal()
    current_membership = session.query(TeamMember).filter_by(team_id=team_id, user_id=current_user.id).first()
    target_id = request.form.get("member_id", type=int)
    target = session.get(TeamMember, target_id) if target_id else None
    if not current_membership or current_membership.role != "owner":
        abort(403)
    if not target or target.team_id != team_id or target.user_id == current_user.id:
        abort(400)
    current_membership.role = "member"
    target.role = "owner"
    write_audit_log(session, "team.ownership_transferred", team_id=team_id,
                    details=f"Ownership transferred from user_id={current_user.id} to user_id={target.user_id}")
    session.commit()
    flash("ÄÃ£ chuyá»ƒn quyá»n Owner. Báº¡n hiá»‡n lÃ  Member.", "success")
    return redirect(url_for("team_detail", team_id=team_id))


@app.route("/team/<int:team_id>/members/<int:member_id>/remove", methods=["POST"])
@login_required
def remove_team_member(team_id, member_id):
    session = SessionLocal()
    if _team_role(session, team_id) != "owner":
        abort(403)
    member = session.get(TeamMember, member_id)
    if not member or member.team_id != team_id:
        abort(404)
    if member.user_id == current_user.id:
        flash("Owner không thể tự xóa mình. Hãy chuyển quyền Owner trước.", "error")
        return redirect(url_for("team_detail", team_id=team_id))
    write_audit_log(session, "team.member_removed", team_id=team_id,
                    details=f"Removed user_id={member.user_id}")
    session.delete(member)
    session.commit()
    flash("Đã xóa thành viên khỏi team và toàn bộ project của team.", "success")
    return redirect(url_for("team_detail", team_id=team_id))


@app.route("/project/new", methods=["GET", "POST"])
@login_required
def create_project():
    session = SessionLocal()
    owned_teams = (session.query(Team).join(TeamMember)
                   .filter(TeamMember.user_id == current_user.id, TeamMember.role == "owner").all())
    if not owned_teams:
        # Backfill accounts created before onboarding was added.
        personal_team = Team(name=f"Không gian của {current_user.name}")
        session.add(personal_team)
        session.flush()
        session.add(TeamMember(team_id=personal_team.id, user_id=current_user.id, role="owner"))
        session.commit()
        owned_teams = [personal_team]
    if request.method == "POST":
        name, repo_url = request.form.get("name", "").strip(), request.form.get("repo_url", "").strip()
        team_name = request.form.get("team_name", "").strip()
        team = next((item for item in owned_teams if item.name.casefold() == team_name.casefold()), None)
        if not name or not repo_url.startswith(("https://", "git@")) or not team_name:
            flash("Hãy nhập tên project, Git repository URL hợp lệ và tên team.", "error")
        else:
            if not team:
                team = Team(name=team_name)
                session.add(team)
                session.flush()
                session.add(TeamMember(team_id=team.id, user_id=current_user.id, role="owner"))
            project = Project(team_id=team.id, name=name, repo_url=repo_url, webhook_secret=secrets.token_hex(20))
            session.add(project)
            session.flush()
            write_audit_log(session, "project.created", team_id=team.id, project_id=project.id,
                            details="Project created")
            session.commit()
            flash("Đã tạo project. Tiếp theo hãy cấu hình DAST hoặc bấm Quét ngay.", "success")
            return redirect(url_for("overview", project_id=project.id))
    layout_project = session.query(Project).filter(Project.team_id.in_([t.id for t in owned_teams])).first()
    if not layout_project:
        return render_template("onboarding.html", teams=owned_teams)
    # /project/new has no project_id in its URL, so the normal context
    # processor cannot infer the role. This page is already owner-only.
    return render_template("project_form.html", project=layout_project, teams=owned_teams,
                           is_new=True, current_role="owner")


@app.route("/project/<int:project_id>/settings", methods=["GET", "POST"])
@login_required
@project_access_required
@owner_required
def project_settings(project_id):
    session = SessionLocal(); project = session.get(Project, project_id)
    if request.method == "POST":
        name, repo_url = request.form.get("name", "").strip(), request.form.get("repo_url", "").strip()
        try:
            critical_hours = int(request.form.get("sla_critical_hours", project.sla_critical_hours))
            high_hours = int(request.form.get("sla_high_hours", project.sla_high_hours))
            medium_hours = int(request.form.get("sla_medium_hours", project.sla_medium_hours))
        except (TypeError, ValueError):
            critical_hours = high_hours = medium_hours = 0
        block_severity = request.form.get("block_release_severity", "critical")
        github_token = request.form.get("github_token", "").strip()
        webhook_public_base_url = request.form.get("webhook_public_base_url", "")
        code_scan_include_paths = request.form.get("code_scan_include_paths", "").strip()
        code_scan_exclude_paths = request.form.get("code_scan_exclude_paths", "").strip()
        if not name or not repo_url.startswith(("https://", "git@")):
            flash("Tên project và Git repository URL là bắt buộc.", "error")
        elif min(critical_hours, high_hours, medium_hours) < 1 or block_severity not in {"critical", "high", "medium", "off"}:
            flash("SLA phải là số giờ dương và mức chặn release phải hợp lệ.", "error")
        elif len(code_scan_include_paths) > 1000 or len(code_scan_exclude_paths) > 1000:
            flash("Phạm vi Code Scan tối đa 1000 ký tự cho mỗi ô.", "error")
        elif any(part.strip().startswith(("/", "\\", "..")) for part in (code_scan_include_paths + "," + code_scan_exclude_paths).replace("\n", ",").split(",") if part.strip()):
            flash("Phạm vi Code Scan chỉ nhận đường dẫn tương đối bên trong repository.", "error")
        else:
            try:
                webhook_public_base_url = normalize_webhook_public_base_url(webhook_public_base_url)
            except ValueError as error:
                flash(str(error), "error")
                return render_template("project_form.html", project=project, teams=[], is_new=False,
                                       webhook_callback_url=webhook_callback_url(project))
            repository_changed = canonical_github_repo_url(repo_url) != canonical_github_repo_url(project.repo_url)
            project.name, project.repo_url = name, repo_url
            if repository_changed:
                # Preserve historical scans for audit, but never use routes or
                # discoveries belonging to the old repository as DAST seeds.
                project.repository_generation = max(1, int(project.repository_generation or 1)) + 1
                session.query(DastEndpointInventory).filter_by(project_id=project.id).delete(
                    synchronize_session=False)
            project.sla_critical_hours = critical_hours
            project.sla_high_hours = high_hours
            project.sla_medium_hours = medium_hours
            project.block_release_severity = block_severity
            project.code_scan_include_paths = code_scan_include_paths
            project.code_scan_exclude_paths = code_scan_exclude_paths
            project.webhook_public_base_url = webhook_public_base_url or None
            if github_token:
                project.github_token_enc = encrypt_secret(github_token)
            project.webhook_enabled = 1 if request.form.get("webhook_enabled") == "1" else 0
            write_audit_log(session, "project.settings_changed", team_id=project.team_id,
                            project_id=project.id,
                            details=("Repository URL updated; endpoint inventory reset" if repository_changed
                                     else "Project name or settings updated"))
            session.commit(); flash("Đã lưu cấu hình project.", "success")
            return redirect(url_for("overview", project_id=project.id))
    return render_template("project_form.html", project=project, teams=[], is_new=False,
                           webhook_callback_url=webhook_callback_url(project))


@app.route("/project/<int:project_id>")
@login_required
@project_access_required
def overview(project_id):
    session = SessionLocal()
    project = session.get(Project, project_id)
    if not project:
        abort(404)

    # Show the saved account identifier only to the Owner configuration UI.
    # Passwords are never rendered; a blank password means keep the encrypted
    # value already stored for this project.
    try:
        dast_auth_username_hint = decrypt_secret(project.dast_auth_username_enc) or ""
    except RuntimeError:
        dast_auth_username_hint = ""

    # Keep authentication setup project-agnostic.  A completed Code Scan may
    # have a static route catalogue (including Next.js file-system routes),
    # which can suggest stable /login and post-login URLs without inspecting a
    # browser's volatile network requests such as Next.js ?_rsc= values.
    dast_auth_suggestions = suggest_auth_urls(project.dast_target_url, {})
    dast_architecture = None
    runtime_readiness = None
    # This does not start a container or probe a target. It only prevents a
    # confusing failed DAST record when Docker Desktop is visibly unavailable.
    dast_runtime = docker_runtime_status()
    # Upgrade historic, compatible DAST/code evidence into the inventory when
    # it is first viewed. This is local DB bookkeeping only: it sends no HTTP
    # request, starts no container and never imports a different target.
    if project.dast_target_url:
        try:
            _bootstrap_dast_endpoint_inventory(
                session, project_id, validate_dast_target(project.dast_target_url),
                validate_dast_extra_origin(project.dast_extra_origin), project.repository_generation,
            )
            session.commit()
        except ScannerError:
            session.rollback()
    dast_inventory = endpoint_inventory_summary(session, project_id, project.repository_generation)
    auth_route_run = (session.query(ScanRun)
                      .filter(ScanRun.project_id == project_id,
                              ScanRun.repository_generation == project.repository_generation,
                              ScanRun.scan_scope == "code",
                              ScanRun.status.in_(["completed", "partial", "stopped"]))
                      .order_by(ScanRun.created_at.desc()).first())
    if auth_route_run and auth_route_run.code_coverage_json:
        try:
            auth_coverage = json.loads(auth_route_run.code_coverage_json)
            dast_auth_suggestions = suggest_auth_urls(
                project.dast_target_url, auth_coverage.get("routes", {}))
            architecture = auth_coverage.get("architecture")
            if isinstance(architecture, dict) and architecture.get("classification"):
                dast_architecture = architecture
            readiness = auth_coverage.get("runtime_readiness")
            if isinstance(readiness, dict) and readiness.get("version"):
                runtime_readiness = readiness
        except (TypeError, ValueError, AttributeError):
            pass

    _restore_auto_closed_findings(session, project_id)
    assign_project_scan_numbers(session, project_id)

    latest_run = get_latest_run(session, project_id)
    if not latest_run:
        return render_template("overview.html", project=project, latest_run=None,
                                results_run=None, dast_results_run=None, severity_counts={},
                                dast_severity_counts={}, dast_profile_cards=[], runs=[], fixed_count=0,
                                code_diff={"new": [], "unchanged": [], "fixed": []},
                                combined_diff={"new": [], "unchanged": [], "fixed": []},
                                code_new_count=0, dast_new_count=0,
                                open_finding_count=0, confirmed_fixed_count=0,
                                overdue_count=0, release_blocked=False,
                                dast_auth_username_hint=dast_auth_username_hint,
                                dast_auth_suggestions=dast_auth_suggestions,
                                dast_architecture=dast_architecture,
                                runtime_readiness=runtime_readiness,
                                dast_runtime=dast_runtime,
                                dast_inventory=dast_inventory)

    # tự động chạy diff mỗi lần vào trang tổng quan để cập nhật status "fixed"
    from diff_logic import diff_latest_two_runs, apply_diff_to_status
    apply_diff_to_status(
        session, project_id, scan_scope=latest_run.scan_scope,
        scan_profile=latest_run.scan_profile,
    )

    # Code and DAST have independent result baselines. A ZAP run must never
    # overwrite the SAST/SCA dashboard or make code findings appear fixed.
    results_run = (session.query(ScanRun)
                   .filter(ScanRun.project_id == project_id,
                           ScanRun.repository_generation == project.repository_generation,
                           ScanRun.scan_scope == "code",
                           ScanRun.status.in_(["completed", "partial", "stopped"]))
                   .order_by(ScanRun.created_at.desc()).first())
    dast_runs = (session.query(ScanRun)
                 .filter(ScanRun.project_id == project_id,
                         ScanRun.repository_generation == project.repository_generation,
                         ScanRun.scan_scope == "dast",
                         ScanRun.status.in_(["completed", "partial", "stopped"]))
                 .order_by(ScanRun.created_at.desc()).all())
    # Keep one latest immutable snapshot for each DAST profile. An Active run
    # must never hide the last Baseline run (or the other way around).
    latest_dast_by_profile = {}
    for run in dast_runs:
        latest_dast_by_profile.setdefault(run.scan_profile or "legacy", run)
    profile_order = ("baseline", "active", "legacy")
    dast_profile_cards = []
    for profile in profile_order:
        run = latest_dast_by_profile.get(profile)
        if not run:
            continue
        display_findings = evidence_backed_findings(run.findings)
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0, "unknown": 0}
        for finding in display_findings:
            if finding.severity in counts:
                counts[finding.severity] += 1
        dast_profile_cards.append({"profile": profile, "run": run, "counts": counts,
                                   "findings": display_findings,
                                   "unverified_count": len(run.findings) - len(display_findings)})
    # Kept for backward-compatible callers; dashboard uses all profile cards.
    dast_results_run = dast_runs[0] if dast_runs else None
    all_code_findings = list(results_run.findings) if results_run else []
    findings = evidence_backed_findings(all_code_findings)
    code_unverified_count = len(all_code_findings) - len(findings)
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}
    for f in findings:
        if f.severity in severity_counts:
            severity_counts[f.severity] += 1
    dast_severity_counts = (dast_profile_cards[0]["counts"] if dast_profile_cards
                            else {"critical": 0, "high": 0, "medium": 0, "low": 0})
    dast_findings = [finding for card in dast_profile_cards for finding in card["findings"]]
    current_security_findings = list(findings) + list(dast_findings)
    _ensure_sla_deadlines(session, project, current_security_findings)

    fixed_count = sum(1 for finding in findings if finding.status == "fixed")
    code_diff = ({key: evidence_backed_findings(value) for key, value in
                 diff_latest_two_runs(session, project_id, "code", "code").items()
                 if key in {"new", "unchanged", "fixed"}}
                 if results_run else {"new": [], "unchanged": [], "fixed": []})
    dast_diffs = [{key: evidence_backed_findings(value) for key, value in
                   diff_latest_two_runs(session, project_id, "dast", card["profile"]).items()
                   if key in {"new", "unchanged", "fixed"}}
                  for card in dast_profile_cards]
    combined_diff = {
        key: code_diff[key] + [finding for diff in dast_diffs for finding in diff[key]]
        for key in ("new", "unchanged", "fixed")
    }
    code_new_count = len(code_diff["new"])
    dast_new_count = sum(len(diff["new"]) for diff in dast_diffs)
    open_finding_count = sum(
        1 for finding in current_security_findings
        if finding.severity != "informational" and finding.status not in {"fixed", "ignored"}
    )
    confirmed_fixed_count = sum(
        1 for finding in current_security_findings if finding.status == "fixed"
    )
    overdue_count = sum(1 for finding in current_security_findings if _is_sla_overdue(finding))
    release_threshold = {"critical": 0, "high": 1, "medium": 2}.get(project.block_release_severity)
    release_blocked = release_threshold is not None and any(
        SEVERITY_ORDER.get(finding.severity, 99) <= release_threshold and finding.status not in {"fixed", "ignored"}
        for finding in current_security_findings
    )

    runs = (
        session.query(ScanRun)
        .filter_by(project_id=project_id)
        .order_by(ScanRun.created_at.desc())
        .limit(10)
        .all()
    )
    # ZAP's JSON report contains alert instances, not a complete crawl tree.
    # Expose the number of in-scope URLs that actually produced an alert, and
    # deliberately do not mislabel it as every URL that the spider visited.
    from dast_coverage import compare_dast_findings, summarize_dast_findings
    for run in runs:
        run.repository_current = run.repository_generation == project.repository_generation
        run.evidence_findings = evidence_backed_findings(run.findings)
        run.unverified_finding_count = len(run.findings) - len(run.evidence_findings)
        run.code_coverage = None
        run.route_comparison = None
        if run.scan_scope == "code" and run.code_coverage_json:
            try:
                run.code_coverage = json.loads(run.code_coverage_json)
            except (ValueError, TypeError):
                pass
        if run.scan_scope == "dast":
            run.dast_finding_counts = summarize_dast_findings(run.evidence_findings)
            run.dast_finding_comparison = None
            run.dast_finding_url_count = len({
                finding.file_path for finding in run.evidence_findings if finding.file_path
            })
            run.dast_alert_type_count = len({(finding.tool, finding.rule_id or finding.title)
                                             for finding in run.evidence_findings})
            run.dast_discovery = None
            run.dast_preflight = None
            if run.dast_preflight_json:
                try:
                    run.dast_preflight = json.loads(run.dast_preflight_json)
                except (ValueError, TypeError):
                    pass
            if run.dast_discovery_json:
                try:
                    run.dast_discovery = json.loads(run.dast_discovery_json)
                except (ValueError, TypeError):
                    pass

    # Compare only stored, complete method/path summaries for the same target
    # and profile. Other settings may still differ; this is not a fix claim.
    from dast_coverage import compare_discovered_requests
    from route_inventory import compare_routes, rank_route_guidance
    route_source = next((candidate for candidate in runs
                         if candidate.repository_generation == project.repository_generation
                         and candidate.scan_scope == "code"
                         and candidate.code_coverage and candidate.code_coverage.get("routes")), None)
    for index, run in enumerate(runs):
        run.dast_coverage_comparison = None
        if run.scan_scope == "dast" and run.status == "completed" and run.dast_target_snapshot:
            previous_findings_run = next((candidate for candidate in runs[index + 1:]
                if candidate.scan_scope == "dast" and candidate.status == "completed"
                and candidate.repository_generation == run.repository_generation
                and candidate.scan_profile == run.scan_profile
                and candidate.dast_scan_preset == run.dast_scan_preset
                and candidate.dast_target_type == run.dast_target_type
                and candidate.dast_web_discovery == run.dast_web_discovery
                and candidate.dast_target_snapshot == run.dast_target_snapshot), None)
            if previous_findings_run:
                finding_comparison = compare_dast_findings(run.evidence_findings,
                                                            evidence_backed_findings(previous_findings_run.findings))
                finding_comparison["previous_run_id"] = previous_findings_run.id
                run.dast_finding_comparison = finding_comparison
        if run.scan_scope != "dast" or not run.dast_discovery:
            continue
        if route_source and run.repository_generation == project.repository_generation:
            run.route_comparison = compare_routes(route_source.code_coverage["routes"], run.dast_discovery)
            run.route_source_id = route_source.id
            run.route_catalog_truncated = bool(route_source.code_coverage["routes"].get("truncated"))
            if run.route_comparison is not None:
                finding_files = {f.file_path.replace("\\", "/") for f in evidence_backed_findings(route_source.findings)
                                 if f.file_path and f.tool in {"bandit", "semgrep"}}
                run.route_comparison = rank_route_guidance(run.route_comparison, finding_files)
        previous = next((candidate for candidate in runs[index + 1:]
                         if candidate.scan_scope == "dast" and candidate.status == "completed"
                         and candidate.repository_generation == run.repository_generation
                         and candidate.scan_profile == run.scan_profile
                         and candidate.dast_target_snapshot == run.dast_target_snapshot
                         and candidate.dast_discovery), None)
        if previous:
            comparison = compare_discovered_requests(run.dast_discovery, previous.dast_discovery)
            if comparison is not None:
                comparison["previous_run_id"] = previous.id
                run.dast_coverage_comparison = comparison

    detail_id = request.args.get("scan_detail", type=int)
    if detail_id is not None:
        detail_run = next((run for run in runs if run.id == detail_id), None)
        if detail_run is None:
            abort(404)
        return render_template("scan_run_detail.html", project=project, run=detail_run)

    return render_template(
        "overview.html", project=project, latest_run=latest_run,
        results_run=results_run, dast_results_run=dast_results_run, severity_counts=severity_counts,
        dast_severity_counts=dast_severity_counts, dast_profile_cards=dast_profile_cards,
        runs=runs, fixed_count=fixed_count,
        code_finding_count=len(findings), code_unverified_count=code_unverified_count,
        code_diff=code_diff, combined_diff=combined_diff,
        code_new_count=code_new_count, dast_new_count=dast_new_count,
        open_finding_count=open_finding_count, confirmed_fixed_count=confirmed_fixed_count,
        overdue_count=overdue_count, release_blocked=release_blocked,
        dast_auth_username_hint=dast_auth_username_hint,
        dast_auth_suggestions=dast_auth_suggestions,
        dast_architecture=dast_architecture,
        runtime_readiness=runtime_readiness,
        dast_runtime=dast_runtime,
        dast_inventory=dast_inventory,
    )


@app.route("/project/<int:project_id>/dast-inventory")
@login_required
@project_access_required
def dast_inventory(project_id):
    """Show the non-sensitive endpoint catalogue used to guide later DAST.

    This is intentionally a project- and repository-generation-local view.
    It must never make an endpoint from another repository, another project,
    or a saved ZAP session look reusable.
    """
    session = SessionLocal()
    project = session.get(Project, project_id)
    if not project:
        abort(404)

    generation = max(1, int(project.repository_generation or 1))
    # The same local-only bootstrap used on the overview page makes the screen
    # useful immediately after upgrading an existing project. It does not call
    # the target, start Docker, or inspect stored credentials.
    if project.dast_target_url:
        try:
            _bootstrap_dast_endpoint_inventory(
                session, project_id, validate_dast_target(project.dast_target_url),
                validate_dast_extra_origin(project.dast_extra_origin), generation,
            )
            session.commit()
        except ScannerError:
            session.rollback()

    records = (session.query(DastEndpointInventory)
               .filter(DastEndpointInventory.project_id == project_id,
                       DastEndpointInventory.repository_generation == generation)
               .all())
    run_numbers = assign_project_scan_numbers(session, project_id)
    scope_order = {"target": 0, "extra": 1, "auto": 2}
    scope_labels = {
        "target": "Target website",
        "extra": "Backend bổ sung",
        "auto": "Route từ Code Scan",
    }
    endpoint_rows = []
    for record in sorted(records, key=lambda item: (
            scope_order.get(item.origin_scope, 9), item.path, item.method, item.id)):
        sources = []
        if record.source_code:
            sources.append("Code Scan")
        if record.source_dast:
            sources.append("ZAP request")
        if record.source_site_tree:
            sources.append("ZAP site tree")
        if record.source_openapi:
            sources.append("OpenAPI")
        if record.seed_eligible and record.method == "GET":
            seed_label, seed_class = "GET an toàn để dẫn đường", "ready"
        elif record.dynamic_path:
            seed_label, seed_class = "Route động: cần giá trị mẫu", "manual"
        else:
            seed_label, seed_class = "Chỉ lưu để theo dõi", "neutral"
        coverage = coverage_state(record)
        endpoint_rows.append({
            "record": record,
            "sources": sources or ["Chưa xác định nguồn"],
            "source_text": " ".join(sources).lower(),
            "scope_label": scope_labels.get(record.origin_scope, "Khác"),
            "seed_label": seed_label,
            "seed_class": seed_class,
            "coverage": coverage,
            "coverage_text": f"{coverage['label']} {coverage['reason']}".lower(),
            "last_seen_number": run_numbers.get(record.last_seen_run_id),
        })

    return render_template(
        "dast_inventory.html", project=project,
        inventory=endpoint_inventory_summary(session, project_id, generation),
        endpoint_rows=endpoint_rows, generation=generation,
    )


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


@app.route("/project/<int:project_id>/reports")
@login_required
@project_access_required
def project_reports(project_id):
    """Visual report: access is read-only, so Viewer can use it during a demo."""
    session = SessionLocal()
    project = session.get(Project, project_id)
    if not project:
        abort(404)
    return render_template("reports.html", project=project,
                           report=build_project_report_data(session, project_id, "all"))


@app.route("/project/<int:project_id>/reports/markdown")
@login_required
@project_access_required
def export_project_report_markdown(project_id):
    session = SessionLocal()
    project = session.get(Project, project_id)
    if not project:
        abort(404)
    # Keep the HTTP header ASCII-only: Vietnamese project names are valid in the
    # UI but can break Content-Disposition on some Windows/WSGI combinations.
    filename = f"sentriai-report-project-{project.id}.md"
    return Response(
        project_report_markdown(project, build_project_report_data(session, project_id, "all")),
        content_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.route("/project/<int:project_id>/reports/pdf")
@login_required
@project_access_required
def export_project_report_pdf(project_id):
    session = SessionLocal()
    project = session.get(Project, project_id)
    if not project:
        abort(404)
    try:
        pdf_content = project_report_pdf(project, build_project_report_data(session, project_id, "all"))
    except RuntimeError as error:
        flash(str(error), "error")
        return redirect(url_for("project_reports", project_id=project_id))
    return Response(
        pdf_content,
        content_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="sentriai-report-project-{project.id}.pdf"'},
    )


@app.route("/project/<int:project_id>/scan-runs/<int:run_id>/stop", methods=["POST"])
@login_required
@project_access_required
@editor_required
def stop_scan_run(project_id, run_id):
    """Request a cooperative stop without deleting findings or history."""
    session = SessionLocal()
    run = session.query(ScanRun).filter_by(id=run_id, project_id=project_id).first()
    if not run:
        abort(404)
    queued = (session.query(ScanRun).filter_by(id=run_id, project_id=project_id, status="queued")
              .update({ScanRun.status: "stopped", ScanRun.finished_at: datetime.now(timezone.utc),
                       ScanRun.error_message: "Đã dừng khi đang chờ; các công cụ chưa chạy."}, synchronize_session=False))
    running = 0 if queued else (session.query(ScanRun).filter_by(id=run_id, project_id=project_id, status="running")
               .update({ScanRun.status: "stopping"}, synchronize_session=False))
    session.commit()
    if queued:
        flash("Đã dừng lượt quét đang chờ; chưa có kết quả từ công cụ.", "success")
    elif running:
        flash("Đã gửi yêu cầu dừng. Hệ thống đang cố lưu kết quả hiện có; vui lòng chờ.", "success")
    else:
        flash("Lượt quét đã dừng hoặc không còn đang chạy.", "error")
    return redirect(url_for("overview", project_id=project_id))


@app.route("/project/<int:project_id>/scan-runs/<int:run_id>/cancel", methods=["POST"])
@login_required
@project_access_required
@editor_required
def cancel_scan_run(project_id, run_id):
    """Cancel active work and discard its results while retaining its history entry."""
    session = SessionLocal()
    if not session.query(ScanRun.id).filter_by(id=run_id, project_id=project_id).first():
        abort(404)
    queued = (session.query(ScanRun).filter_by(id=run_id, project_id=project_id, status="queued")
              .update({ScanRun.status: "cancelled", ScanRun.finished_at: datetime.now(timezone.utc),
                       ScanRun.error_message: "Đã hủy khi đang chờ; không có kết quả được lưu."}, synchronize_session=False))
    running = 0 if queued else (session.query(ScanRun).filter_by(id=run_id, project_id=project_id, status="running")
               .update({ScanRun.status: "cancelling"}, synchronize_session=False))
    session.commit()
    if queued:
        flash("Đã hủy lượt quét đang chờ; lịch sử vẫn được giữ.", "success")
    elif running:
        flash("Đã gửi yêu cầu hủy. Đợi công cụ dừng; finding của lượt này sẽ không được lưu.", "success")
    else:
        flash("Lượt quét không còn đang chờ hoặc đang chạy.", "error")
    return redirect(url_for("overview", project_id=project_id))


@app.route("/project/<int:project_id>/scan-runs/<int:run_id>/delete", methods=["POST"])
@login_required
@project_access_required
@owner_required
def delete_scan_run(project_id, run_id):
    """Remove one scan run and its dependent findings/tool results."""
    session = SessionLocal()
    run = session.query(ScanRun).filter_by(id=run_id, project_id=project_id).first()
    if not run:
        abort(404)
    if run.status in {"queued", "running", "stopping", "cancelling"}:
        flash("Không thể xóa lần quét đang chạy. Hãy chờ job hoàn tất hoặc thất bại.", "error")
        return redirect(url_for("overview", project_id=project_id))
    session.delete(run)
    session.commit()
    flash("Đã xóa lần quét và các finding thuộc lần quét này.", "success")
    return redirect(url_for("overview", project_id=project_id))


@app.route("/project/<int:project_id>/scan-history/delete", methods=["POST"])
@login_required
@project_access_required
@owner_required
def delete_scan_history(project_id):
    """Clear all scan history for this project, without deleting the project itself."""
    session = SessionLocal()
    runs = session.query(ScanRun).filter_by(project_id=project_id).all()
    if any(run.status in {"queued", "running", "stopping", "cancelling"} for run in runs):
        flash("Không thể xóa toàn bộ lịch sử khi vẫn còn job đang chạy.", "error")
        return redirect(url_for("overview", project_id=project_id))
    for run in runs:
        session.delete(run)
    session.commit()
    flash(f"Đã xóa toàn bộ {len(runs)} lần quét của project.", "success")
    return redirect(url_for("overview", project_id=project_id))


@app.route("/project/<int:project_id>/findings")
@login_required
@project_access_required
def findings_list(project_id):
    session = SessionLocal()
    project = session.get(Project, project_id)
    if not project:
        abort(404)
    _restore_auto_closed_findings(session, project_id)
    assign_project_scan_numbers(session, project_id)

    scope = request.args.get("scope", "code")
    if scope not in {"code", "dast", "all"}:
        abort(400)
    query = session.query(ScanRun).filter(ScanRun.project_id == project_id,
                                          ScanRun.status.in_(["completed", "partial", "stopped"]))
    selected_run_id = request.args.get("run_id", type=int)
    comparison_runs = []
    if selected_run_id:
        # Scan history is evidence: a user can inspect the exact Baseline or
        # Active result that produced a finding, not only the newest DAST run.
        latest_run = query.filter(ScanRun.id == selected_run_id).first()
        if not latest_run:
            abort(404)
        scope = latest_run.scan_scope
        findings = list(latest_run.findings)
        comparison_runs = [latest_run]
    elif scope == "all":
        latest_code = query.filter(ScanRun.scan_scope == "code").order_by(ScanRun.created_at.desc()).first()
        dast_by_profile = {}
        for run in (query.filter(ScanRun.scan_scope == "dast")
                    .order_by(ScanRun.created_at.desc()).all()):
            dast_by_profile.setdefault(run.scan_profile or "legacy", run)
        latest_dast_runs = list(dast_by_profile.values())
        latest_run = max((run for run in [latest_code, *latest_dast_runs] if run),
                         key=lambda run: run.created_at, default=None)
        comparison_runs = [run for run in [latest_code, *latest_dast_runs] if run]
        findings = [finding for run in comparison_runs for finding in run.findings]
    else:
        latest_run = query.filter(ScanRun.scan_scope == scope).order_by(ScanRun.created_at.desc()).first()
        findings = list(latest_run.findings) if latest_run else []
        comparison_runs = [latest_run] if latest_run else []

    unverified_finding_count = len(findings) - len(evidence_backed_findings(findings))
    findings = evidence_backed_findings(findings)

    severity_filter = request.args.get("severity")
    if severity_filter:
        findings = [f for f in findings if f.severity == severity_filter]

    change_filter = request.args.get("change")
    if change_filter not in {None, "new"}:
        abort(400)
    if change_filter == "new":
        # Use the same per-stream comparison as the dashboard card, rather
        # than the generic occurrence field, so this list exactly explains
        # the SAST/SCA and DAST numbers shown there.
        new_ids = set()
        if selected_run_id and latest_run:
            if latest_run.scan_scope == "dast" and latest_run.scan_profile == "legacy":
                new_ids = {finding.id for finding in findings if finding.occurrence_state == "new"}
            else:
                new_ids = {finding.id for finding in diff_latest_two_runs(
                    session, project_id, latest_run.scan_scope, latest_run.scan_profile,
                )["new"]}
        else:
            for run in comparison_runs:
                new_ids.update(finding.id for finding in diff_latest_two_runs(
                    session, project_id, run.scan_scope, run.scan_profile,
                )["new"])
        findings = [finding for finding in findings if finding.id in new_ids]

    findings = sorted(findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 9))

    # Keep findings from Baseline and Active scans as separate evidence. When
    # their stable fingerprints match, make the relationship visible instead
    # of suppressing either finding or treating one as fixed.
    duplicate_profile_notes = {}
    dast_findings = [finding for finding in findings if finding.scan_run.scan_scope == "dast"]
    fingerprints = {finding.fingerprint for finding in dast_findings if finding.fingerprint}
    if fingerprints:
        matches = (session.query(Finding.fingerprint, Finding.tool, Finding.rule_id,
                                 Finding.title, ScanRun.scan_profile)
                   .join(ScanRun)
                   .filter(ScanRun.project_id == project_id, ScanRun.scan_scope == "dast")
                   .all())
        profiles_by_fingerprint = {}
        profiles_by_alert = {}
        for fingerprint, tool, rule_id, title, profile in matches:
            profiles_by_fingerprint.setdefault(fingerprint, set()).add(profile or "legacy")
            profiles_by_alert.setdefault((tool, rule_id or "", title or ""), set()).add(profile or "legacy")
        profile_label = {"baseline": "Baseline", "active": "Active", "legacy": "DAST cũ"}
        for finding in dast_findings:
            other_profiles = profiles_by_fingerprint.get(finding.fingerprint, set()) - {
                finding.scan_run.scan_profile or "legacy"
            }
            if other_profiles:
                labels = ", ".join(profile_label.get(profile, profile.capitalize())
                                   for profile in sorted(other_profiles))
                duplicate_profile_notes[finding.id] = f"Trùng fingerprint · {labels}"
            else:
                # ZAP can report one alert rule on a different URI after an
                # Active crawl. It is not the same location, but showing this
                # relationship prevents it from looking unrelated to Baseline.
                related_profiles = profiles_by_alert.get(
                    (finding.tool, finding.rule_id or "", finding.title or ""), set()
                ) - {finding.scan_run.scan_profile or "legacy"}
                if related_profiles:
                    labels = ", ".join(profile_label.get(profile, profile.capitalize())
                                       for profile in sorted(related_profiles))
                    duplicate_profile_notes[finding.id] = f"Cùng cảnh báo · {labels} (khác URL)"

    return render_template(
        "findings.html", project=project, findings=findings,
        severity_filter=severity_filter, scope=scope, latest_run=latest_run,
        duplicate_profile_notes=duplicate_profile_notes, selected_run_id=selected_run_id,
        change_filter=change_filter, unverified_finding_count=unverified_finding_count,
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


@app.route("/project/<int:project_id>/findings/<int:finding_id>")
@login_required
@project_access_required
def finding_detail(project_id, finding_id):
    session = SessionLocal()
    finding = session.get(Finding, finding_id)
    if not finding:
        abort(404)
    project = session.get(Project, project_id)
    # Xác nhận finding NÀY thực sự thuộc project_id trên URL - không chỉ
    # kiểm tra user có quyền với project_id, vì finding_id có thể bị đổi
    # thành ID của project khác (IDOR) nếu không kiểm tra chéo ở đây
    if finding.scan_run.project_id != project_id:
        abort(404)
    logs = (
        session.query(FindingStatusLog)
        .filter_by(finding_id=finding_id)
        .order_by(FindingStatusLog.changed_at.desc())
        .all()
    )
    comments = (session.query(FindingComment).filter_by(finding_id=finding.id)
                .order_by(FindingComment.created_at.asc()).all())
    feedback = (session.query(AIFeedback)
                .filter_by(finding_id=finding.id, user_id=current_user.id).first())
    ai_versions = (session.query(AIExplanationVersion)
                   .filter_by(finding_id=finding.id).order_by(AIExplanationVersion.created_at.desc()).limit(8).all())
    ai_evidence = finding_evidence_pack(finding)
    if ai_versions and ai_versions[0].evidence_snapshot:
        try:
            ai_evidence = json.loads(ai_versions[0].evidence_snapshot)
        except (TypeError, ValueError):
            pass
    citation_check = validate_evidence_citations(finding.ai_explanation or "", ai_evidence)
    related_dast_profiles = []
    if finding.scan_run.scan_scope == "dast" and finding.fingerprint:
        related_dast_profiles = [profile for (profile,) in (
            session.query(ScanRun.scan_profile).join(Finding)
            .filter(ScanRun.project_id == project_id, ScanRun.scan_scope == "dast",
                    Finding.fingerprint == finding.fingerprint,
                    ScanRun.scan_profile != finding.scan_run.scan_profile)
            .distinct().all()
        )]
    return render_template(
        "finding_detail.html", project=project, finding=finding, logs=logs,
        comments=comments, assignable_members=_project_assignable_members(session, project),
        my_ai_feedback=feedback, is_sla_overdue=_is_sla_overdue(finding),
        related_dast_profiles=related_dast_profiles, scanner_guidance=scanner_guidance(finding),
        ai_versions=ai_versions, ai_evidence=ai_evidence, citation_check=citation_check,
        ai_quality_stats=_ai_quality_stats(session, project_id),
    )


@app.route("/project/<int:project_id>/findings/<int:finding_id>/assign", methods=["POST"])
@login_required
@project_access_required
@owner_required
def assign_finding(project_id, finding_id):
    session = SessionLocal()
    finding = session.get(Finding, finding_id)
    project = session.get(Project, project_id)
    if not finding or not project or finding.scan_run.project_id != project_id:
        abort(404)
    assignee_id = request.form.get("assignee_user_id", type=int)
    valid_ids = {member.user_id for member in _project_assignable_members(session, project)}
    if assignee_id not in valid_ids:
        flash("Chỉ có thể giao finding cho Owner hoặc Member thuộc team.", "error")
    else:
        previous_assignee_id = finding.assignee_user_id
        old_status = finding.status
        finding.assignee_user_id = assignee_id
        if finding.status == "new":
            finding.status = "in_progress"
        session.add(FindingStatusLog(finding_id=finding.id, old_status=old_status, new_status=finding.status,
                                     changed_by=current_user.id, note=f"Đã giao xử lý cho user_id={assignee_id}"))
        write_audit_log(session, "finding.assigned", team_id=project.team_id, project_id=project.id,
                        details=f"finding_id={finding.id}; assignee_user_id={assignee_id}")
        if assignee_id != current_user.id and assignee_id != previous_assignee_id:
            session.add(Notification(
                user_id=assignee_id, project_id=project.id, finding_id=finding.id,
                kind="finding_assigned",
                message=f"Bạn được giao xử lý finding: {finding.title[:240]}",
            ))
        session.commit()
        flash("Đã giao finding cho thành viên.", "success")
    return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))


@app.route("/project/<int:project_id>/notifications")
@login_required
@project_access_required
def project_notifications(project_id):
    session = SessionLocal()
    project = session.get(Project, project_id)
    notifications = (session.query(Notification)
                     .filter(Notification.project_id == project_id, Notification.user_id == current_user.id)
                     .order_by(Notification.is_read.asc(), Notification.created_at.desc()).limit(80).all())
    return render_template("notifications.html", project=project, notifications=notifications)


@app.route("/project/<int:project_id>/notifications/read-all", methods=["POST"])
@login_required
@project_access_required
def read_all_notifications(project_id):
    session = SessionLocal()
    notifications = session.query(Notification).filter(
        Notification.project_id == project_id,
        Notification.user_id == current_user.id,
        Notification.is_read == 0,
    ).all()
    for notification in notifications:
        notification.is_read = 1
        notification.read_at = datetime.now(timezone.utc)
    session.commit()
    return redirect(url_for("project_notifications", project_id=project_id))


@app.route("/project/<int:project_id>/notifications/<int:notification_id>/read", methods=["POST"])
@login_required
@project_access_required
def read_notification(project_id, notification_id):
    session = SessionLocal()
    notification = session.query(Notification).filter_by(
        id=notification_id, project_id=project_id, user_id=current_user.id,
    ).first()
    if not notification:
        abort(404)
    notification.is_read = 1
    notification.read_at = datetime.now(timezone.utc)
    session.commit()
    if notification.finding_id:
        return redirect(url_for("finding_detail", project_id=project_id, finding_id=notification.finding_id))
    return redirect(url_for("project_notifications", project_id=project_id))


@app.route("/project/<int:project_id>/findings/<int:finding_id>/comment", methods=["POST"])
@login_required
@project_access_required
@editor_required
def add_finding_comment(project_id, finding_id):
    session = SessionLocal()
    finding = session.get(Finding, finding_id)
    if not finding or finding.scan_run.project_id != project_id:
        abort(404)
    content = request.form.get("content", "").strip()
    if not content or len(content) > 2000:
        flash("Ghi chú phải có từ 1 đến 2000 ký tự.", "error")
    else:
        session.add(FindingComment(finding_id=finding.id, author_user_id=current_user.id, content=content))
        session.commit()
        flash("Đã lưu ghi chú xử lý.", "success")
    return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))


@app.route("/project/<int:project_id>/findings/<int:finding_id>/ai-feedback", methods=["POST"])
@login_required
@project_access_required
@editor_required
def rate_ai_explanation(project_id, finding_id):
    session = SessionLocal()
    finding = session.get(Finding, finding_id)
    if not finding or finding.scan_run.project_id != project_id:
        abort(404)
    rating = request.form.get("rating")
    if rating not in {"helpful", "not_helpful"}:
        abort(400)
    feedback = session.query(AIFeedback).filter_by(finding_id=finding.id, user_id=current_user.id).first()
    if not feedback:
        feedback = AIFeedback(finding_id=finding.id, user_id=current_user.id, rating=rating)
        session.add(feedback)
    else:
        feedback.rating = rating
        feedback.note = None
    session.commit()
    flash("Cảm ơn phản hồi của bạn về câu trả lời AI.", "success")
    return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))


def build_project_report_data(session, project_id, scan_scope: str = "code"):
    """Return presentation-safe metrics for the project report and Markdown export."""
    if scan_scope not in {"code", "dast", "all"}:
        raise ValueError("Invalid report scope")
    assign_project_scan_numbers(session, project_id)
    runs_query = session.query(ScanRun).filter(
        ScanRun.project_id == project_id,
        ScanRun.status.in_(["completed", "partial", "stopped"]),
    )
    if scan_scope != "all":
        runs_query = runs_query.filter(ScanRun.scan_scope == scan_scope)
    usable_runs = runs_query.order_by(ScanRun.created_at.desc()).all()
    latest_code_run = next((run for run in usable_runs if run.scan_scope == "code"), None)
    latest_dast_by_profile = {}
    for run in usable_runs:
        if run.scan_scope == "dast":
            latest_dast_by_profile.setdefault(run.scan_profile or "legacy", run)
    latest_dast_runs = [latest_dast_by_profile[profile] for profile in ("baseline", "active", "legacy")
                        if profile in latest_dast_by_profile]
    latest_dast_run = latest_dast_runs[0] if latest_dast_runs else None
    if scan_scope == "all":
        latest_results_run = max((run for run in [latest_code_run, *latest_dast_runs] if run),
                                 key=lambda run: run.created_at, default=None)
        all_latest_findings = list(latest_code_run.findings if latest_code_run else []) + [
            finding for run in latest_dast_runs for finding in run.findings
        ]
    else:
        latest_results_run = usable_runs[0] if usable_runs else None
        all_latest_findings = list(latest_results_run.findings) if latest_results_run else []
    latest_findings = evidence_backed_findings(all_latest_findings)
    unverified_finding_count = len(all_latest_findings) - len(latest_findings)

    severity_counts = {key: 0 for key in ("critical", "high", "medium", "low", "unknown", "informational")}
    status_counts = {key: 0 for key in ("new", "in_progress", "fixed", "ignored")}
    tool_counts = {}
    for finding in latest_findings:
        if finding.severity in severity_counts:
            severity_counts[finding.severity] += 1
        if finding.status in status_counts:
            status_counts[finding.status] += 1
        tool_counts[finding.tool] = tool_counts.get(finding.tool, 0) + 1

    # Each point contains the newest result of every independent evidence
    # stream available at that point: Code, DAST Baseline, and DAST Active.
    # One profile must not overwrite another in the historical chart.
    trend = []
    active_baselines = {}
    for run in reversed(usable_runs):
        stream = run.scan_scope if run.scan_scope == "code" else f"dast:{run.scan_profile or 'legacy'}"
        active_baselines[stream] = run
        counts = {key: 0 for key in severity_counts}
        for baseline in active_baselines.values():
            if baseline:
                for finding in evidence_backed_findings(baseline.findings):
                    if finding.severity in counts:
                        counts[finding.severity] += 1
        trend.append({"run": run, "counts": counts, "total": sum(counts.values())})
    trend = trend[-8:]

    all_runs = (session.query(ScanRun).filter_by(project_id=project_id)
                .order_by(ScanRun.created_at.desc()).all())
    finding_count_by_run = {run.id: len(evidence_backed_findings(run.findings))
                            for run in [item for item in [latest_code_run, *latest_dast_runs] if item]}
    return {
        "latest_run": latest_results_run,
        "latest_code_run": latest_code_run,
        "latest_dast_run": latest_dast_run,
        "latest_dast_runs": latest_dast_runs,
        "finding_count_by_run": finding_count_by_run,
        "latest_findings": sorted(latest_findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 9)),
        "severity_counts": severity_counts,
        "status_counts": status_counts,
        "tool_counts": dict(sorted(tool_counts.items(), key=lambda item: (-item[1], item[0]))),
        "trend": trend,
        "all_runs": all_runs,
        "total_findings": len(latest_findings),
        "unverified_finding_count": unverified_finding_count,
        "open_high_count": severity_counts["critical"] + severity_counts["high"],
    }


def _report_source_descriptions(data: dict) -> list[str]:
    """Describe every independent scan stream contributing to a report."""
    sources = []
    code_run = data.get("latest_code_run")
    if code_run:
        sources.append(f"Code Scan · Lượt #{code_run.display_number} · {format_vietnam_time(code_run.created_at)}")
    for run in data.get("latest_dast_runs", []):
        profile = "DAST cũ" if run.scan_profile == "legacy" else f"DAST {run.scan_profile.capitalize()}"
        sources.append(f"{profile} · Lượt #{run.display_number} · {format_vietnam_time(run.created_at)}")
    return sources


def project_report_markdown(project, data):
    """A portable report that can be edited in VS Code or printed as PDF."""
    generated_at = format_vietnam_time(datetime.now(timezone.utc), "%d/%m/%Y %H:%M")
    severity = data["severity_counts"]
    status = data["status_counts"]
    lines = [
        f"# Báo cáo an toàn bảo mật — {project.name}",
        "",
        f"- Thời điểm xuất: {generated_at} (GMT+7)",
        f"- Repository: {project.repo_url}",
        "- Nguồn số liệu: baseline mới nhất của từng luồng quét độc lập.",
        "",
        "## 0. Nguồn số liệu",
        "",
    ]
    sources = _report_source_descriptions(data)
    lines.extend(f"- {source}" for source in sources)
    if not sources:
        lines.append("- Chưa có lần quét hoàn tất.")
    if data.get("unverified_finding_count"):
        lines.append(f"- Đã loại {data['unverified_finding_count']} bản ghi thiếu raw output scanner hoặc có mức lưu không khớp dữ liệu gốc; không tính vào báo cáo.")
    lines.extend([
        "",
        "## 1. Tóm tắt rủi ro",
        "",
        f"- Tổng finding của các nguồn dữ liệu ở trên: **{data['total_findings']}**",
        f"- Critical: **{severity['critical']}** | High: **{severity['high']}** | Medium: **{severity['medium']}** | Low: **{severity['low']}**",
        f"- Thông tin (Informational, không phải Low): **{severity.get('informational', 0)}**",
        f"- Chưa xác định mức độ: **{severity.get('unknown', 0)}**",
        f"- Finding cần ưu tiên (Critical + High): **{data['open_high_count']}**",
        f"- Trạng thái: New {status['new']}, In progress {status['in_progress']}, Fixed {status['fixed']}, Ignored {status['ignored']}",
        "",
        "## 2. Kết quả theo công cụ",
        "",
        "| Công cụ | Số finding |",
        "|---|---:|",
    ])
    lines.extend(f"| {tool} | {count} |" for tool, count in data["tool_counts"].items())
    if not data["tool_counts"]:
        lines.append("| Chưa có dữ liệu | 0 |")
    code_run = data.get("latest_code_run")
    try:
        coverage = json.loads(code_run.code_coverage_json) if code_run and code_run.code_coverage_json else None
    except (TypeError, ValueError):
        coverage = None
    if isinstance(coverage, dict):
        lines.extend(["", "### Kiểm kê file", "", f"- Số file được kiểm kê: {coverage.get('total', 0)}. "
                      "Danh sách có thể bị giới hạn; kiểm kê không đồng nghĩa file đã được quét."])
        for tool, groups in coverage.get("counts", {}).items():
            lines.append(f"- {tool}: " + "; ".join(f"{label}: {count}" for label, count in groups.items()))
        lines.append("- OSV chỉ ghi nhận nguồn có finding; chưa xác định không đồng nghĩa an toàn.")
    lines.extend(["", "## 3. Danh sách finding của các nguồn dữ liệu", "",
                  "| Mức độ | Công cụ | Finding | Vị trí | Trạng thái | Mức gốc / confidence | CWE nguồn | Căn cứ |",
                  "|---|---|---|---|---|---|---|---|"])
    for finding in data["latest_findings"]:
        location = finding.file_path or "-"
        if finding.line_number:
            location += f":{finding.line_number}"
        safe_title = finding.title.replace("|", "\\|").replace("\n", " ")
        evidence = severity_evidence(finding)
        reason = evidence['reason'].replace('|', '\\|').replace('\n', ' ')
        if evidence['vectors']:
            reason += ' Vector tham khảo từ nguồn (chưa xác định vector của điểm tối đa): ' + '; '.join(evidence['vectors']).replace('|', '\\|').replace('\n', ' ')
        original = str(evidence['original']).replace('|', '\\|').replace('\n', ' ')
        confidence = str(evidence['confidence'] or '-').replace('|', '\\|').replace('\n', ' ')
        cwe = str(evidence['cwe'] or '-').replace('|', '\\|').replace('\n', ' ')
        lines.append(f"| {finding.severity} | {finding.tool} | {safe_title} | {location} | {finding.status} | {original} / {confidence} | {cwe} | {reason} |")
    if not data["latest_findings"]:
        lines.append("| - | - | Chưa có lần quét hoàn tất | - | - | - | - | - |")
    lines.extend([
        "",
        "## 4. Khuyến nghị xử lý",
        "",
        "1. Ưu tiên triage và khắc phục các finding Critical/High; xác minh evidence trước khi kết luận exploitable.",
        "2. Sau khi sửa, chạy lại scanner tương ứng để xác nhận finding không còn xuất hiện.",
        "3. Dùng Gemini trong SentriAI để tham khảo nguyên nhân/cách sửa; developer vẫn phải review code và test lại.",
        "4. Với DAST Active Scan, chỉ chạy trên target được sở hữu hoặc được ủy quyền rõ ràng.",
        "",
        "## 5. Giới hạn báo cáo",
        "",
        "Chỉ finding có raw output scanner hợp lệ và mức độ tái tính khớp với dữ liệu đó mới được tổng hợp. Việc đối chiếu này kiểm soát tính nhất quán dữ liệu trong SentriAI, không phải chữ ký mật mã xác nhận binary scanner hay bằng chứng khai thác.",
        "",
        "Báo cáo tổng hợp output của công cụ quét tại thời điểm chạy, không thay thế penetration test hay đánh giá bảo mật thủ công.",
    ])
    return "\n".join(lines) + "\n"


def project_report_pdf(project, data):
    """Create a Vietnamese Unicode PDF without requiring a browser print dialog."""
    try:
        from io import BytesIO
        from xml.sax.saxutils import escape
        from reportlab.lib import colors
        from reportlab.lib.enums import TA_CENTER
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.ttfonts import TTFont
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    except ImportError as error:
        raise RuntimeError("Thiếu thư viện reportlab. Hãy chạy: python -m pip install -r requirements.txt") from error

    font_candidates = [
        os.environ.get("SECPIPE_PDF_FONT_PATH"),
        r"C:\\Windows\\Fonts\\arial.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/dejavu/DejaVuSans.ttf",
    ]
    font_path = next((path for path in font_candidates if path and os.path.isfile(path)), None)
    if not font_path:
        raise RuntimeError(
            "Không tìm được font Unicode để tạo PDF tiếng Việt. Trên Windows hãy đặt "
            "SECPIPE_PDF_FONT_PATH=C:\\Windows\\Fonts\\arial.ttf rồi khởi động lại app."
        )

    font_name = "SecPipeUnicode"
    try:
        pdfmetrics.registerFont(TTFont(font_name, font_path))
    except Exception as error:
        raise RuntimeError(f"Không thể nạp font PDF Unicode: {error}") from error

    output = BytesIO()
    document = SimpleDocTemplate(output, pagesize=A4, leftMargin=16 * mm, rightMargin=16 * mm,
                                 topMargin=15 * mm, bottomMargin=15 * mm, title=f"SentriAI - {project.name}")
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("SecPipeTitle", parent=styles["Title"], fontName=font_name,
                                 fontSize=19, leading=24, textColor=colors.HexColor("#12233f"), spaceAfter=7)
    subtitle_style = ParagraphStyle("SecPipeSubtitle", parent=styles["Normal"], fontName=font_name,
                                    fontSize=9, leading=13, textColor=colors.HexColor("#53657d"), spaceAfter=12)
    heading_style = ParagraphStyle("SecPipeHeading", parent=styles["Heading2"], fontName=font_name,
                                   fontSize=13, leading=17, textColor=colors.HexColor("#12233f"), spaceBefore=10, spaceAfter=6)
    normal_style = ParagraphStyle("SecPipeNormal", parent=styles["Normal"], fontName=font_name,
                                  fontSize=9, leading=13)
    small_style = ParagraphStyle("SecPipeSmall", parent=normal_style, fontSize=7.7, leading=10)
    header_style = ParagraphStyle("SecPipeHeader", parent=small_style, alignment=TA_CENTER,
                                  textColor=colors.white)

    severity = data["severity_counts"]
    status = data["status_counts"]
    generated_at = format_vietnam_time(datetime.now(timezone.utc), "%d/%m/%Y %H:%M")
    story = [
        Paragraph(f"Báo cáo an toàn bảo mật — {escape(project.name)}", title_style),
        Paragraph(
            f"Xuất lúc: {generated_at} (GMT+7)<br/>Repository: {escape(project.repo_url)}<br/>"
            "Nguồn số liệu: baseline mới nhất của từng luồng quét độc lập.",
            subtitle_style,
        ),
        Paragraph("0. Nguồn số liệu", heading_style),
    ]
    source_rows = [[Paragraph(escape(source), normal_style)] for source in _report_source_descriptions(data)]
    if data.get("unverified_finding_count"):
        source_rows.append([Paragraph(
            f"Đã loại {data['unverified_finding_count']} bản ghi thiếu raw output scanner hoặc có mức lưu không khớp dữ liệu gốc; không tính vào báo cáo.", normal_style)])
    if not source_rows:
        source_rows = [[Paragraph("Chưa có lần quét hoàn tất.", normal_style)]]
    source_table = Table(source_rows, colWidths=[170 * mm], hAlign="LEFT")
    source_table.setStyle(TableStyle([
        ("FONTNAME", (0, 0), (-1, -1), font_name), ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f5f8fc")),
        ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#bfd0e3")),
        ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.extend([source_table, Paragraph("1. Tóm tắt rủi ro", heading_style)])
    summary = [
        [Paragraph("Tổng finding", header_style), Paragraph("Critical", header_style), Paragraph("High", header_style),
         Paragraph("Medium", header_style), Paragraph("Low", header_style)],
        [str(data["total_findings"]), str(severity["critical"]), str(severity["high"]),
         str(severity["medium"]), str(severity["low"])],
    ]
    summary_table = Table(summary, colWidths=[35 * mm] * 5, hAlign="LEFT")
    summary_table.setStyle(TableStyle([
        ("FONTNAME", (0, 0), (-1, -1), font_name), ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#18325b")),
        ("TEXTCOLOR", (0, 1), (-1, -1), colors.HexColor("#12233f")),
        ("BACKGROUND", (0, 1), (-1, 1), colors.HexColor("#edf3fb")),
        ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#bfd0e3")), ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
    ]))
    story.extend([summary_table, Spacer(1, 8), Paragraph(
        f"Thông tin (Informational, không phải Low): {severity.get('informational', 0)}; chưa xác định mức độ: {severity.get('unknown', 0)}", normal_style),
        Spacer(1, 8), Paragraph(
        f"Finding cần ưu tiên triage (Critical + High): <b>{data['open_high_count']}</b><br/>"
        f"Trạng thái: New {status['new']} · Đang xử lý {status['in_progress']} · Đã fix {status['fixed']} · Bỏ qua {status['ignored']}",
        normal_style), Paragraph("2. Kết quả theo công cụ", heading_style)])

    tools = [[Paragraph("Công cụ", header_style), Paragraph("Số finding", header_style)]]
    tools.extend([[Paragraph(escape(tool), normal_style), str(count)] for tool, count in data["tool_counts"].items()])
    if len(tools) == 1:
        tools.append([Paragraph("Chưa có dữ liệu", normal_style), "0"])
    tools_table = Table(tools, colWidths=[95 * mm, 40 * mm], hAlign="LEFT")
    tools_table.setStyle(TableStyle([
        ("FONTNAME", (0, 0), (-1, -1), font_name), ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#18325b")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("ALIGN", (1, 0), (1, -1), "CENTER"), ("GRID", (0, 0), (-1, -1), .35, colors.HexColor("#bfd0e3")),
        ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.extend([tools_table, Paragraph("3. Finding của các nguồn dữ liệu", heading_style)])

    findings = [[Paragraph("Mức độ", header_style), Paragraph("Công cụ", header_style), Paragraph("Finding", header_style),
                 Paragraph("Vị trí", header_style), Paragraph("Trạng thái", header_style)]]
    for finding in data["latest_findings"]:
        evidence = severity_evidence(finding)
        location = escape(finding.file_path or "-")
        if finding.line_number:
            location += f":{finding.line_number}"
        findings.append([
            Paragraph(escape(finding.severity.title()), small_style), Paragraph(escape(finding.tool), small_style),
            Paragraph(escape(finding.title) + "<br/><br/>Mức gốc: " + escape(str(evidence["original"])) + "<br/>CWE nguồn: " + escape(str(evidence["cwe"] or "-")) + "<br/>Căn cứ: " + escape(evidence["reason"]) + ("<br/>Vector tham khảo, chưa đối chiếu điểm tối đa: " + escape('; '.join(evidence["vectors"])) if evidence["vectors"] else ""), small_style), Paragraph(location, small_style),
            Paragraph(escape(finding.status), small_style),
        ])
    if len(findings) == 1:
        findings.append([Paragraph("-", small_style), Paragraph("-", small_style), Paragraph("Chưa có lần quét hoàn tất", small_style), Paragraph("-", small_style), Paragraph("-", small_style)])
    # Keep the table within A4 printable width (178 mm after document margins).
    finding_table = Table(findings, colWidths=[20 * mm, 23 * mm, 73 * mm, 35 * mm, 25 * mm], repeatRows=1)
    finding_table.setStyle(TableStyle([
        ("FONTNAME", (0, 0), (-1, -1), font_name), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#18325b")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("GRID", (0, 0), (-1, -1), .3, colors.HexColor("#bfd0e3")), ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.extend([finding_table, Paragraph("4. Khuyến nghị", heading_style),
                  Paragraph("1. Ưu tiên Critical/High và xác minh evidence trước khi kết luận. "
                            "2. Chạy lại scanner sau khi sửa. "
                            "3. Gemini chỉ là gợi ý; developer phải review và test lại. "
                            "4. Active DAST chỉ dùng cho target được ủy quyền.", normal_style),
                  Spacer(1, 8), Paragraph("Chỉ finding có raw output scanner hợp lệ và mức độ tái tính khớp với dữ liệu đó mới được tổng hợp. Đối chiếu này kiểm soát tính nhất quán dữ liệu trong SentriAI, không phải bằng chứng khai thác.", subtitle_style),
                  Paragraph("Lưu ý: Báo cáo tổng hợp output scanner tại thời điểm chạy, không thay thế penetration test hoặc đánh giá thủ công.", subtitle_style)])
    document.build(story)
    return output.getvalue()


@app.route("/project/<int:project_id>/findings/<int:finding_id>/ai-explanation", methods=["POST"])
@login_required
@project_access_required
@editor_required
def generate_finding_explanation(project_id, finding_id):
    session = SessionLocal()
    finding = session.get(Finding, finding_id)
    if not finding or finding.scan_run.project_id != project_id:
        abort(404)
    if not scanner_evidence_state(finding)["severity_consistent"]:
        flash("Finding này thiếu raw output scanner hoặc mức độ không khớp dữ liệu gốc; không dùng làm dữ liệu cho AI. Hãy quét lại để tạo evidence xác thực.", "error")
        return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))
    try:
        answer, evidence_pack, citation_check = generate_grounded_finding_analysis(finding)
        finding.ai_explanation = answer
        session.add(AIExplanationVersion(
            finding_id=finding.id, requested_by_user_id=current_user.id,
            model_name=os.environ.get("GEMINI_MODEL", "gemini-2.5-flash"),
            prompt_version="grounded-v1", response=answer,
            evidence_snapshot=json.dumps(evidence_pack, ensure_ascii=False),
            citation_checked=1, citation_verified=1 if citation_check["verified"] else 0,
            citation_ids=",".join(citation_check["cited_ids"]),
        ))
        session.commit()
        flash("Đã tạo phân tích Gemini cho finding này.", "success")
    except AIServiceError as error:
        flash(str(error), "error")
    return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))


@app.route("/project/<int:project_id>/findings/<int:finding_id>/ask-ai", methods=["POST"])
@login_required
@project_access_required
@editor_required
def ask_ai_about_finding(project_id, finding_id):
    session = SessionLocal()
    finding = session.get(Finding, finding_id)
    question = request.form.get("question", "").strip()
    if not finding or finding.scan_run.project_id != project_id:
        abort(404)
    if not scanner_evidence_state(finding)["severity_consistent"]:
        flash("Finding này thiếu raw output scanner hoặc mức độ không khớp dữ liệu gốc; không dùng làm dữ liệu cho AI. Hãy quét lại để tạo evidence xác thực.", "error")
        return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))
    if not question or len(question) > 1800:
        flash("Câu hỏi cần có từ 1 đến 1800 ký tự.", "error")
        return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))
    project = session.get(Project, project_id)
    # A follow-up from the finding page is an AI request too. Keep its rate
    # limit consistent with the project assistant to avoid unexpected cost.
    cutoff = datetime.now(timezone.utc) - timedelta(hours=1)
    request_count = (session.query(AIChatMessage)
                     .filter(AIChatMessage.project_id == project_id,
                             AIChatMessage.user_id == current_user.id,
                             AIChatMessage.role == "user",
                             AIChatMessage.created_at >= cutoff).count())
    if request_count >= 12:
        flash("Đã đạt giới hạn 12 câu hỏi AI mỗi giờ cho project này.", "error")
        return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))
    summary = f"- [{finding.severity}] {finding.tool}: {finding.title} ({finding.file_path or '-'}:{finding.line_number or '-'}, rule={finding.rule_id or '-'})"
    session.add(AIChatMessage(project_id=project_id, user_id=current_user.id, role="user", content=f"[Finding #{finding.id}] {question}"))
    try:
        answer = generate_gemini_text(chat_prompt(project, summary, [], question))
    except AIServiceError as error:
        session.rollback(); flash(str(error), "error")
        return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))
    session.add(AIChatMessage(project_id=project_id, user_id=current_user.id, role="assistant", content=answer))
    session.commit()
    flash("Gemini đã trả lời trong lịch sử chat của project.", "success")
    return redirect(url_for("assistant_chat", project_id=project_id))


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

    dast_run = (session.query(ScanRun)
                .filter(ScanRun.project_id == project.id,
                        ScanRun.repository_generation == project.repository_generation,
                        ScanRun.scan_scope == "dast",
                        ScanRun.status.in_(["completed", "partial", "stopped", "failed"]))
                .order_by(ScanRun.created_at.desc()).first())
    if not dast_run:
        lines.append("Chưa có lượt DAST hoàn tất/thất bại để tham chiếu.")
        return "\n".join(lines)
    lines.append(f"Lượt DAST gần nhất: trạng thái={dast_run.status}; profile={dast_run.scan_profile or 'không rõ'}.")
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


def _ai_finding_summaries(session, project_id: int) -> str:
    """Use only the current SAST/SCA and DAST baselines, never stale history."""
    baseline_runs = []
    for scope in ("code", "dast"):
        run = (session.query(ScanRun).filter(ScanRun.project_id == project_id,
                                              ScanRun.scan_scope == scope,
                                              ScanRun.status.in_(["completed", "partial", "stopped"]))
               .order_by(ScanRun.created_at.desc()).first())
        if run:
            baseline_runs.append(run)
    recent_findings = sorted((finding for run in baseline_runs for finding in evidence_backed_findings(run.findings)),
                             key=lambda item: (SEVERITY_ORDER.get(item.severity, 9), item.created_at), reverse=False)[:12]
    return "\n".join(
        f"- [{item.severity}] {item.tool}: {item.title} "
        f"({item.file_path or 'không rõ vị trí'}:{item.line_number or '-'}, rule={item.rule_id or '-'})"
        for item in recent_findings
    )


@app.route("/project/<int:project_id>/assistant")
@login_required
@project_access_required
@editor_required
def assistant_chat(project_id):
    session = SessionLocal()
    project = session.get(Project, project_id)
    suggested_question = request.args.get("question", "").strip()[:1800]
    messages = (session.query(AIChatMessage)
                .filter_by(project_id=project_id, user_id=current_user.id)
                .order_by(AIChatMessage.created_at.desc()).limit(20).all())
    messages.reverse()
    return render_template("assistant_chat.html", project=project, messages=messages,
                           suggested_question=suggested_question)


@app.route("/project/<int:project_id>/assistant/history")
@login_required
@project_access_required
@editor_required
def assistant_chat_history(project_id):
    """Return the current user's short, project-scoped chat history."""
    session = SessionLocal()
    messages = (session.query(AIChatMessage)
                .filter_by(project_id=project_id, user_id=current_user.id)
                .order_by(AIChatMessage.created_at.desc()).limit(20).all())
    messages.reverse()
    return jsonify({"messages": [
        {"role": message.role, "content": message.content} for message in messages
    ]})


@app.route("/project/<int:project_id>/assistant/chat", methods=["POST"])
@login_required
@project_access_required
@editor_required
def assistant_chat_message(project_id):
    payload = request.get_json(silent=True) or {}
    question = str(payload.get("message", "")).strip()
    if not question or len(question) > 1800:
        return jsonify({"error": "Câu hỏi phải có từ 1 đến 1800 ký tự."}), 400

    session = SessionLocal()
    project = session.get(Project, project_id)
    cutoff = datetime.now(timezone.utc) - timedelta(hours=1)
    request_count = (session.query(AIChatMessage)
                     .filter(AIChatMessage.project_id == project_id,
                             AIChatMessage.user_id == current_user.id,
                             AIChatMessage.role == "user",
                             AIChatMessage.created_at >= cutoff).count())
    if request_count >= 12:
        return jsonify({"error": "Đã đạt giới hạn 12 câu hỏi AI mỗi giờ cho project này."}), 429

    prior_messages = (session.query(AIChatMessage)
                      .filter_by(project_id=project_id, user_id=current_user.id)
                      .order_by(AIChatMessage.created_at.desc()).limit(10).all())
    prior_messages.reverse()
    history = [(message.role, message.content) for message in prior_messages]
    session.add(AIChatMessage(project_id=project_id, user_id=current_user.id,
                              role="user", content=question))
    try:
        answer = generate_gemini_text(project_assistant_prompt(
            project, _ai_finding_summaries(session, project_id), history, question,
            _ai_dast_context(session, project),
            _ai_repository_setup_context(project, question),
        ))
    except AIServiceError as error:
        session.rollback()
        return jsonify({"error": str(error)}), 503

    session.add(AIChatMessage(project_id=project_id, user_id=current_user.id,
                              role="assistant", content=answer))
    session.commit()
    return jsonify({"answer": answer})


@app.route("/project/<int:project_id>/findings/<int:finding_id>/status", methods=["POST"])
@login_required
@project_access_required
@editor_required
def update_status(project_id, finding_id):
    session = SessionLocal()
    finding = session.get(Finding, finding_id)
    if not finding:
        abort(404)
    if finding.scan_run.project_id != project_id:
        abort(404)

    new_status = request.form.get("status")
    if new_status not in ("new", "in_progress", "fixed", "ignored"):
        abort(400)

    role = get_user_role(session, current_user.id, project_id)
    allowed_statuses = {
        "owner": {"new", "in_progress", "fixed", "ignored"},
        # A Member can take responsibility for a finding but cannot close or
        # suppress it; those actions need owner review or a later scan.
        "member": {"in_progress"},
    }
    if new_status not in allowed_statuses.get(role, set()):
        abort(403)
    if role == "member" and finding.assignee_user_id not in {None, current_user.id}:
        abort(403)

    old_status = finding.status
    if role == "member" and finding.assignee_user_id is None:
        finding.assignee_user_id = current_user.id
    finding.status = new_status
    session.add(FindingStatusLog(
        finding_id=finding.id, old_status=old_status, new_status=new_status,
        changed_by=current_user.id,
        note="Người dùng cập nhật thủ công qua dashboard",
    ))
    session.commit()

    return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))


# ---------------------------------------------------------------------------
# Webhook - GitHub tự động gọi vào khi có push, không cần bấm tay
# ---------------------------------------------------------------------------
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


def _queue_scan(session, project_id: int, commit_hash: str | None, trigger: str,
                scan_scope: str = "code", scan_profile: str | None = None,
                dast_scan_preset: str | None = None, dast_target_type: str | None = None,
                dast_api_definition_url: str | None = None,
                dast_web_discovery: str | None = None) -> ScanRun:
    """Persist a visible queued job before starting the worker thread."""
    project = session.get(Project, project_id)
    scan_run = ScanRun(
        project_id=project_id, commit_hash=commit_hash, trigger=trigger,
        created_at=datetime.now(timezone.utc), status="queued", scan_scope=scan_scope,
        repository_generation=(project.repository_generation if project else 1),
        scan_profile=scan_profile or ("code" if scan_scope == "code" else "legacy"),
        dast_scan_preset=dast_scan_preset if scan_scope == "dast" else None,
        dast_target_snapshot=(project.dast_target_url if project and scan_scope == "dast" else None),
        dast_target_type=dast_target_type if scan_scope == "dast" else None,
        dast_api_definition_url=dast_api_definition_url if scan_scope == "dast" else None,
        dast_web_discovery=dast_web_discovery if scan_scope == "dast" else None,
        code_scan_include_paths=(project.code_scan_include_paths if project and scan_scope == "code" else None),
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
    if not project or not scan_run:
        return
    try:
        run_full_scan(
            session, project, commit_hash=scan_run.commit_hash,
            trigger=scan_run.trigger, scan_run=scan_run, scan_scope=scan_run.scan_scope,
        )
    except Exception as e:
        session.expire(scan_run)
        if scan_run.status in {"queued", "running", "stopping", "cancelling"}:
            scan_run.status = "failed"
            scan_run.finished_at = datetime.now(timezone.utc)
            scan_run.error_message = str(e)
            session.commit()
    finally:
        SessionLocal.remove()


def dispatch_scan_job(project_id: int, scan_run_id: int) -> str:
    """Use Celery/Redis in production, retaining threads as the local-demo default."""
    if os.environ.get("SCAN_WORKER_MODE", "thread").lower() == "celery":
        from scan_tasks import run_scan_task
        run_scan_task.delay(project_id, scan_run_id)
        return "celery"
    thread = threading.Thread(target=_run_scan_in_background, args=(project_id, scan_run_id), daemon=True)
    thread.start()
    return "thread"


@app.route("/webhook/<int:project_id>", methods=["POST"])
def github_webhook(project_id):
    session = SessionLocal()
    project = session.get(Project, project_id)
    if not project or not project.webhook_secret or not project.webhook_enabled:
        abort(404)

    signature = request.headers.get("X-Hub-Signature-256", "")
    if not verify_github_signature(request.get_data(), signature, project.webhook_secret):
        abort(403)  # chữ ký sai -> không phải GitHub thật, từ chối

    event = request.headers.get("X-GitHub-Event", "")
    if event == "ping":
        # GitHub gửi 1 request "ping" khi mới cấu hình webhook, để test kết nối
        return jsonify({"message": "pong"}), 200

    if event != "push":
        return jsonify({"message": f"Bỏ qua sự kiện {event}, chỉ xử lý push"}), 200

    payload = request.get_json(silent=True) or {}
    repository = payload.get("repository") or {}
    payload_repo = (repository.get("clone_url") or repository.get("html_url")
                    or repository.get("ssh_url") or "")
    if canonical_github_repo_url(payload_repo) != canonical_github_repo_url(project.repo_url):
        return jsonify({"message": "Repository của webhook không khớp dự án"}), 400

    # Code Scan uses a shallow clone of the default branch. Ignore feature/tag
    # pushes so the recorded commit and scanned source never silently diverge.
    default_branch = repository.get("default_branch", "")
    expected_ref = f"refs/heads/{default_branch}" if default_branch else ""
    ref = payload.get("ref", "")
    if not expected_ref or ref != expected_ref:
        return jsonify({"message": "Bỏ qua push ngoài nhánh mặc định", "ref": ref}), 202

    commit_hash = payload.get("after", "")[:40] or None
    if not commit_hash or set(commit_hash) == {"0"}:
        return jsonify({"message": "Bỏ qua sự kiện xóa nhánh"}), 202
    delivery_id = request.headers.get("X-GitHub-Delivery", "").strip()
    if delivery_id and session.query(ScanRun).filter_by(project_id=project_id,
                                                         github_delivery_id=delivery_id).first():
        return jsonify({"message": "Đã nhận delivery này trước đó"}), 202

    scan_run = _queue_scan(session, project_id, commit_hash, "push")
    scan_run.github_delivery_id = delivery_id or None
    session.commit()
    # Chạy scan ở thread riêng, trả lời GitHub NGAY LẬP TỨC (không đợi scan xong)
    try:
        dispatch_scan_job(project_id, scan_run.id)
    except Exception as error:
        scan_run.status = "failed"
        scan_run.finished_at = datetime.now(timezone.utc)
        scan_run.error_message = f"Không thể đưa scan vào worker: {error}"
        session.commit()
        return jsonify({"message": "Không thể đưa scan vào worker"}), 503

    return jsonify({"message": "Đã nhận, đang quét trong nền"}), 202


@app.route("/project/<int:project_id>/scan-now", methods=["POST"])
@login_required
@project_access_required
@editor_required
def scan_now(project_id):
    """Queue a manual scan and immediately return the dashboard to the user."""
    session = SessionLocal()
    project = session.get(Project, project_id)
    if not project:
        abort(404)

    existing = (session.query(ScanRun)
                .filter(ScanRun.project_id == project_id, ScanRun.scan_scope == "code",
                        ScanRun.status.in_(["queued", "running", "stopping", "cancelling"]))
                .order_by(ScanRun.created_at.desc()).first())
    if existing:
        flash("Project đang có một lần quét chạy nền. Hãy chờ lần đó hoàn tất.", "error")
        return redirect(url_for("overview", project_id=project_id))

    scan_run = _queue_scan(session, project_id, None, "manual")
    try:
        worker_mode = dispatch_scan_job(project_id, scan_run.id)
    except Exception as error:
        scan_run.status = "failed"
        scan_run.finished_at = datetime.now(timezone.utc)
        scan_run.error_message = f"Không thể đưa scan vào worker: {error}"
        session.commit()
        flash("Không thể đưa scan vào worker. Hãy kiểm tra Redis/Celery hoặc cấu hình thread local.", "error")
        return redirect(url_for("overview", project_id=project_id))
    flash("Đã đưa lần quét vào nền. Dashboard sẽ tự cập nhật tiến độ.", "success")

    return redirect(url_for("overview", project_id=project_id))


@app.route("/project/<int:project_id>/scan-dast", methods=["POST"])
@login_required
@project_access_required
@owner_required
def scan_dast_now(project_id):
    """Queue ZAP separately so DAST never changes SAST/SCA counts or diffs."""
    session = SessionLocal()
    project = session.get(Project, project_id)
    if not project or not project.dast_enabled or not project.dast_target_url:
        flash("Hãy bật DAST và lưu target URL trước khi quét DAST.", "error")
        return redirect(url_for("overview", project_id=project_id))
    if not project.dast_authorized:
        flash("Hãy xác nhận quyền kiểm thử và lưu lại cấu hình DAST trước khi quét.", "error")
        return redirect(url_for("overview", project_id=project_id))
    # Do this before creating ScanRun so an offline Docker Desktop does not
    # pollute history with an immediate failed DAST run.
    runtime = docker_runtime_status(force=True)
    if runtime["state"] != "ready":
        flash(f"DAST chưa được đưa vào hàng đợi: {runtime['message']}", "error")
        return redirect(url_for("overview", project_id=project_id))
    existing = (session.query(ScanRun)
                .filter(ScanRun.project_id == project_id, ScanRun.scan_scope == "dast",
                        ScanRun.status.in_(["queued", "running", "stopping", "cancelling"])).first())
    if existing:
        flash("Đang có một DAST scan chạy nền cho project này.", "error")
        return redirect(url_for("overview", project_id=project_id))
    scan_run = _queue_scan(session, project_id, None, "manual", "dast", project.dast_profile,
                           project.dast_scan_preset or "balanced",
                           project.dast_target_type or "web", project.dast_api_definition_url,
                           project.dast_web_discovery or "traditional")
    try:
        dispatch_scan_job(project_id, scan_run.id)
    except Exception as error:
        scan_run.status = "failed"
        scan_run.finished_at = datetime.now(timezone.utc)
        scan_run.error_message = f"Không thể đưa DAST vào worker: {error}"
        session.commit()
        flash("Không thể đưa DAST vào worker.", "error")
        return redirect(url_for("overview", project_id=project_id))
    flash("Đã đưa DAST scan vào nền. Kết quả sẽ nằm ở luồng DAST riêng.", "success")
    return redirect(url_for("overview", project_id=project_id))


@app.route("/project/<int:project_id>/dast", methods=["POST"])
@login_required
@project_access_required
@owner_required
def configure_dast(project_id):
    """Owner-only DAST configuration with explicit active-scan consent."""
    session = SessionLocal()
    project = session.get(Project, project_id)
    running = (session.query(ScanRun).filter(ScanRun.project_id == project_id,
               ScanRun.scan_scope == "dast", ScanRun.status.in_(["queued", "running", "stopping", "cancelling"])).first())
    if running:
        flash("DAST đang chạy; hãy đợi hoàn tất trước khi thay đổi cấu hình.", "error")
        return redirect(url_for("overview", project_id=project_id))
    target_url = request.form.get("dast_target_url", "").strip()
    extra_origin = request.form.get("dast_extra_origin", "").strip()
    extra_consent = request.form.get("dast_extra_origin_consent") == "1"
    enabled = request.form.get("dast_enabled") == "1"
    consent = request.form.get("scan_consent") == "1"
    profile = request.form.get("dast_profile", "baseline")
    scan_preset = request.form.get("dast_scan_preset", "balanced")
    requested_target_type = request.form.get("dast_target_type", "auto")
    # New configurations use one automatic discovery flow.  Older target-type
    # values are still kept readable in historical ScanRun snapshots, but the
    # UI no longer asks users to classify an app as web, SPA, or OpenAPI.
    # OpenAPI is instead an optional endpoint-discovery source for an
    # otherwise normal web scan.
    target_type = "web" if requested_target_type == "client" else requested_target_type
    api_definition_url = request.form.get("dast_api_definition_url", "").strip()
    web_discovery = ("client" if requested_target_type == "client"
                     else request.form.get("dast_web_discovery", "traditional"))
    active_consent = request.form.get("active_scan_consent") == "1"
    auth_enabled = request.form.get("dast_auth_enabled") == "1"
    auth_mode = request.form.get("dast_auth_mode", "form")
    auth_login_url = request.form.get("dast_auth_login_url", "").strip()
    auth_verify_url = request.form.get("dast_auth_verify_url", "").strip()
    auth_username = request.form.get("dast_auth_username", "").strip()
    auth_password = request.form.get("dast_auth_password", "")
    auth_username_field = request.form.get("dast_auth_username_field", "email").strip()
    auth_password_field = request.form.get("dast_auth_password_field", "password").strip()
    auth_csrf_field = request.form.get("dast_auth_csrf_field", "").strip()
    auth_token_path = request.form.get("dast_auth_token_path", "token").strip()
    auth_header_name = request.form.get("dast_auth_header_name", "Authorization").strip()
    auth_header_prefix = request.form.get("dast_auth_header_prefix", "Bearer ")
    try:
        saved_auth_username = decrypt_secret(project.dast_auth_username_enc) or ""
    except RuntimeError:
        saved_auth_username = ""
    account_changed = bool(auth_username and auth_username != saved_auth_username)
    if enabled and not consent:
        # Unticking revokes the saved consent; never leave an older approval
        # silently active after the owner has withdrawn it.
        project.dast_authorized = 0
        session.commit()
        flash("Cần xác nhận bạn sở hữu hoặc được phép quét target này.", "error")
    elif enabled and profile not in {"baseline", "active"}:
        flash("DAST profile không hợp lệ.", "error")
    elif enabled and extra_origin and not extra_consent:
        # Revocation must take effect even when the submitted form is invalid.
        project.dast_extra_origin = None
        session.commit()
        flash("Hãy xác nhận quyền kiểm thử origin bổ sung hoặc xóa origin đó.", "error")
    elif enabled and extra_origin and auth_enabled and auth_mode != "browser":
        flash("Origin bổ sung hiện hỗ trợ không đăng nhập hoặc đăng nhập trình duyệt; chưa hỗ trợ Form POST/API JWT.", "error")
    elif enabled and scan_preset not in {"demo", "fast", "balanced", "deep"}:
        flash("Chế độ thời gian DAST không hợp lệ.", "error")
    elif enabled and target_type != "auto":
        flash("Cấu hình DAST mới chỉ dùng luồng tự động; hãy tải lại trang rồi lưu cấu hình.", "error")
    elif enabled and web_discovery not in {"traditional", "client"}:
        flash("Chế độ khám phá web DAST không hợp lệ.", "error")
    elif enabled and target_type == "openapi" and not api_definition_url:
        flash("API Scan cần URL OpenAPI/Swagger.", "error")
    elif enabled and target_type == "openapi" and profile != "active":
        flash("API Scan dùng Active Scan; hãy chọn Active · Authorized.", "error")
    elif enabled and profile == "active" and not active_consent:
        flash("Active Scan yêu cầu xác nhận riêng vì có gửi payload kiểm thử.", "error")
    elif enabled and auth_enabled and auth_mode not in {"form", "api_jwt", "oauth2_password", "browser"}:
        flash("Chế độ DAST authentication không hợp lệ.", "error")
    elif enabled and auth_enabled and (not auth_login_url or not auth_username_field or not auth_password_field):
        flash("DAST có đăng nhập cần Login URL/API và tên hai trường credentials.", "error")
    elif enabled and target_type == "auto" and auth_enabled and not auth_verify_url:
        flash("Quét có đăng nhập cần URL GET kiểm tra đăng nhập để tránh quét nhầm như khách.", "error")
    elif enabled and auth_enabled and (not auth_username and not project.dast_auth_username_enc):
        flash("Hãy nhập username/email của test account.", "error")
    elif enabled and auth_enabled and (not auth_password and not project.dast_auth_password_enc):
        flash("Hãy nhập mật khẩu của test account.", "error")
    elif enabled and auth_enabled and account_changed and not auth_password:
        flash("Bạn đã đổi email/username test account; hãy nhập mật khẩu tương ứng.", "error")
    elif enabled and auth_enabled and auth_mode in {"api_jwt", "oauth2_password"} and (not auth_token_path or not auth_header_name):
        flash("Xác thực token API cần Token JSON path và tên HTTP header.", "error")
    elif enabled and target_type == "openapi" and auth_enabled and auth_mode not in {"api_jwt", "oauth2_password"}:
        flash("API Scan hỗ trợ API JSON/JWT hoặc OAuth2 Password Flow; Form POST dùng cho Web Scan.", "error")
    elif enabled and target_type == "web" and web_discovery == "client" and profile != "active":
        flash("Client Spider cần Active Scan để chạy Automation Plan.", "error")
    elif enabled and target_type == "web" and web_discovery == "client" and auth_enabled and auth_mode == "form":
        flash("Client Spider hiện dùng không đăng nhập hoặc token API; Form POST dùng chế độ Traditional.", "error")
    elif enabled and auth_enabled and auth_mode == "browser" and target_type != "auto" and not (target_type == "web" and web_discovery == "client"):
        flash("Đăng nhập trình duyệt chỉ dùng cho Web SPA · Client Spider.", "error")
    elif enabled:
        try:
            if auth_enabled:
                _reject_transient_dast_auth_url(auth_login_url, "Login URL")
                _reject_transient_dast_auth_url(auth_verify_url, "URL kiểm tra đăng nhập")
            validate_dast_target(target_url)
            from pipeline import validate_dast_extra_origin, _in_any_dast_scope
            normalized_extra = validate_dast_extra_origin(extra_origin)
            parsed_target = urlparse(target_url)
            if target_type == "openapi" and (parsed_target.path not in {"", "/"} or parsed_target.query):
                raise ScannerError("API Scan cần target là URL gốc gồm scheme, host và port; nhập URL OpenAPI ở ô tài liệu.")
            if auth_enabled and auth_verify_url:
                from pipeline import _is_dast_url_in_scope
                if not _in_any_dast_scope(validate_dast_target(auth_verify_url), (validate_dast_target(target_url), normalized_extra)):
                    raise ScannerError("URL kiểm tra đăng nhập phải nằm trong target hoặc origin bổ sung đã được ủy quyền.")
            if auth_enabled and auth_mode == "browser":
                from pipeline import _prepare_form_auth_for_zap
                _prepare_form_auth_for_zap(validate_dast_target(target_url), {"login_url": auth_login_url})
            if api_definition_url:
                validate_dast_target(api_definition_url)
                from pipeline import _is_dast_url_in_scope
                if not _is_dast_url_in_scope(validate_dast_target(api_definition_url), validate_dast_target(target_url)):
                    raise ScannerError("URL OpenAPI phải nằm trong phạm vi target DAST; backend khác cổng cần cấu hình quét riêng.")
            project.dast_target_url = target_url
            project.dast_extra_origin = extra_origin or None
            project.dast_enabled = 1
            project.dast_authorized = 1
            project.dast_profile = profile
            project.dast_scan_preset = scan_preset
            project.dast_target_type = target_type
            project.dast_api_definition_url = api_definition_url or None
            project.dast_web_discovery = web_discovery
            project.dast_auth_enabled = 1 if auth_enabled else 0
            project.dast_auth_mode = auth_mode
            project.dast_auth_login_url = auth_login_url or None
            project.dast_auth_verify_url = auth_verify_url or None
            # Keep a blank password field as "do not change" so it is never
            # sent back to the browser. Secrets are encrypted before SQLite.
            if auth_username:
                project.dast_auth_username_enc = encrypt_secret(auth_username)
            if auth_password:
                project.dast_auth_password_enc = encrypt_secret(auth_password)
            project.dast_auth_username_env = None
            project.dast_auth_password_env = None
            project.dast_auth_username_field = auth_username_field or "email"
            project.dast_auth_password_field = auth_password_field or "password"
            project.dast_auth_csrf_field = auth_csrf_field or None
            project.dast_auth_token_path = auth_token_path or "token"
            project.dast_auth_header_name = auth_header_name or "Authorization"
            project.dast_auth_header_prefix = auth_header_prefix or "Bearer "
            write_audit_log(session, "project.dast_configured", team_id=project.team_id,
                            project_id=project.id,
                            details=f"DAST enabled, type={target_type}, discovery={web_discovery}, profile={profile}, preset={scan_preset}; target not logged")
            session.commit()
            profile_name = "ZAP Active" if profile == "active" else "ZAP Baseline"
            flash(f"Đã bật {profile_name} DAST cho project.", "success")
        except ScannerError as error:
            flash(str(error), "error")
    else:
        project.dast_enabled = 0
        project.dast_authorized = 0
        write_audit_log(session, "project.dast_disabled", team_id=project.team_id,
                        project_id=project.id, details="DAST disabled")
        session.commit()
        flash("Đã tắt DAST.", "success")
    return redirect(url_for("overview", project_id=project_id))


if __name__ == "__main__":
    app.run(host=os.environ.get("FLASK_HOST", "127.0.0.1"),
            debug=os.environ.get("FLASK_DEBUG", "0") == "1", use_reloader=False)
