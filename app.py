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
import os
import secrets
import threading
from datetime import datetime, timezone, timedelta
from zoneinfo import ZoneInfo

from dotenv import load_dotenv

from flask import Flask, render_template, redirect, url_for, request, abort, jsonify, flash, Response, session as flask_session
from flask_login import login_user, logout_user, login_required, current_user
from sqlalchemy import create_engine, func
from sqlalchemy.orm import sessionmaker, scoped_session
from werkzeug.security import check_password_hash

from models import (
    Base, User, Team, TeamMember, Project, ScanRun, Finding, FindingStatusLog, EmailVerificationOTP,
    AIChatMessage, AuditLog,
)
from db_migrations import migrate_schema
from diff_logic import diff_latest_two_runs
from pipeline import run_full_scan, normalize_dast_target, ScannerError
from auth import init_login, hash_password, verify_password, get_user_role, \
    require_project_access, require_role
from email_service import send_verification_otp, send_password_reset_otp, EmailDeliveryError
from ai_service import AIServiceError, finding_prompt, chat_prompt, generate_gemini_text
from security import rate_limiter, client_address

load_dotenv()

app = Flask(__name__)
# A stable value keeps sessions valid across restarts.  Local development may
# fall back to a random value, but deployment must set FLASK_SECRET_KEY.
app.secret_key = os.environ.get("FLASK_SECRET_KEY", secrets.token_hex(32))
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


@app.template_filter("vn_time")
def format_vietnam_time(value, format_string="%d/%m/%Y %H:%M"):
    """SQLite drops timezone metadata, so stored timestamps are treated as UTC."""
    if value is None:
        return "-"
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(VIETNAM_TZ).strftime(format_string)

engine = create_engine(os.environ.get("SECPIPE_DATABASE_URL", "sqlite:///app.db"))
Base.metadata.create_all(engine)
migrate_schema(engine)
SessionLocal = scoped_session(sessionmaker(bind=engine))


def mark_interrupted_scan_jobs():
    """In-process workers end with Flask, so recover stale jobs on restart."""
    session = SessionLocal()
    stale_runs = session.query(ScanRun).filter(ScanRun.status.in_(["queued", "running"])).all()
    for run in stale_runs:
        run.status = "failed"
        run.finished_at = datetime.now(timezone.utc)
        run.error_message = "Scan bị dừng vì ứng dụng SecPipe đã được khởi động lại."
    if stale_runs:
        session.commit()
    SessionLocal.remove()


mark_interrupted_scan_jobs()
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
        role = get_user_role(session, current_user.id, request.view_args["project_id"]) \
            if request.view_args and "project_id" in request.view_args else None
        return {"current_role": role, "available_projects": projects, "csrf_token": csrf_token}
    return {"current_role": None, "available_projects": [], "csrf_token": csrf_token}


@app.teardown_appcontext
def remove_session(exception=None):
    SessionLocal.remove()


# ---------------------------------------------------------------------------
# Seed dữ liệu demo nếu DB đang trống - để bạn xem giao diện có dữ liệu ngay
# ---------------------------------------------------------------------------
def seed_demo_data(session):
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
    print("TÀI KHOẢN DEMO (đăng nhập tại /login):")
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
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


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
        return "Chưa có project nào trong DB.", 200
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
            session.commit()
            login_user(user)
            flash("Xác nhận email thành công. Chào mừng bạn đến với SecPipe!", "success")
            return redirect(url_for("index"))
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


@app.route("/logout")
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
        abort(403)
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
        if not name or not repo_url.startswith(("https://", "git@")):
            flash("Tên project và Git repository URL là bắt buộc.", "error")
        else:
            project.name, project.repo_url = name, repo_url
            write_audit_log(session, "project.settings_changed", team_id=project.team_id,
                            project_id=project.id, details="Project name or repository URL updated")
            session.commit(); flash("Đã lưu cấu hình project.", "success")
            return redirect(url_for("overview", project_id=project.id))
    return render_template("project_form.html", project=project, teams=[], is_new=False)


@app.route("/project/<int:project_id>")
@login_required
@project_access_required
def overview(project_id):
    session = SessionLocal()
    project = session.get(Project, project_id)
    if not project:
        abort(404)

    latest_run = get_latest_run(session, project_id)
    if not latest_run:
        return render_template("overview.html", project=project, latest_run=None,
                                results_run=None, dast_results_run=None, severity_counts={},
                                dast_severity_counts={}, runs=[], fixed_count=0)

    # tự động chạy diff mỗi lần vào trang tổng quan để cập nhật status "fixed"
    from diff_logic import diff_latest_two_runs, apply_diff_to_status
    from telegram_notify import notify_diff_result

    # chỉ gửi Telegram 1 LẦN cho mỗi lần quét mới - tránh spam khi người dùng
    # load lại trang tổng quan nhiều lần với cùng 1 dữ liệu
    if latest_run.status == "completed" and latest_run.notified == 0:
        diff_before_apply = diff_latest_two_runs(session, project_id, latest_run.scan_scope)
        sent_ok = notify_diff_result(project.name, diff_before_apply)
        # chỉ đánh dấu đã gửi nếu THỰC SỰ gửi thành công - nếu gửi lỗi (mất
        # mạng, sai token...), lần load trang sau sẽ tự thử gửi lại
        if sent_ok:
            latest_run.notified = 1
            session.commit()

    apply_diff_to_status(session, project_id, scan_scope=latest_run.scan_scope)

    # Code and DAST have independent result baselines. A ZAP run must never
    # overwrite the SAST/SCA dashboard or make code findings appear fixed.
    results_run = (session.query(ScanRun)
                   .filter(ScanRun.project_id == project_id, ScanRun.scan_scope == "code",
                           ScanRun.status.in_(["completed", "partial"]))
                   .order_by(ScanRun.created_at.desc()).first())
    dast_results_run = (session.query(ScanRun)
                        .filter(ScanRun.project_id == project_id, ScanRun.scan_scope == "dast",
                                ScanRun.status.in_(["completed", "partial"]))
                        .order_by(ScanRun.created_at.desc()).first())
    findings = results_run.findings if results_run else []
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        if f.severity in severity_counts:
            severity_counts[f.severity] += 1
    dast_severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in (dast_results_run.findings if dast_results_run else []):
        if f.severity in dast_severity_counts:
            dast_severity_counts[f.severity] += 1

    fixed_count = (
        session.query(Finding)
        .join(ScanRun)
        .filter(ScanRun.project_id == project_id, ScanRun.scan_scope == "code", Finding.status == "fixed")
        .count()
    )

    runs = (
        session.query(ScanRun)
        .filter_by(project_id=project_id)
        .order_by(ScanRun.created_at.desc())
        .limit(10)
        .all()
    )

    return render_template(
        "overview.html", project=project, latest_run=latest_run,
        results_run=results_run, dast_results_run=dast_results_run, severity_counts=severity_counts,
        dast_severity_counts=dast_severity_counts, runs=runs, fixed_count=fixed_count,
    )


@app.route("/project/<int:project_id>/reports")
@login_required
@project_access_required
def project_reports(project_id):
    """Visual report: access is read-only, so Viewer can use it during a demo."""
    session = SessionLocal()
    project = session.get(Project, project_id)
    if not project:
        abort(404)
    scope = request.args.get("scope", "code")
    if scope not in {"code", "dast"}:
        abort(400)
    return render_template("reports.html", project=project, scope=scope,
                           report=build_project_report_data(session, project_id, scope))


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
    filename = f"secpipe-report-project-{project.id}.md"
    scope = request.args.get("scope", "code")
    if scope not in {"code", "dast"}:
        abort(400)
    return Response(
        project_report_markdown(project, build_project_report_data(session, project_id, scope)),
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
        scope = request.args.get("scope", "code")
        if scope not in {"code", "dast"}:
            abort(400)
        pdf_content = project_report_pdf(project, build_project_report_data(session, project_id, scope))
    except RuntimeError as error:
        flash(str(error), "error")
        return redirect(url_for("project_reports", project_id=project_id))
    return Response(
        pdf_content,
        content_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="secpipe-report-project-{project.id}.pdf"'},
    )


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
    if run.status in {"queued", "running"}:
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
    if any(run.status in {"queued", "running"} for run in runs):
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

    scope = request.args.get("scope", "code")
    if scope not in {"code", "dast", "all"}:
        abort(400)
    query = session.query(ScanRun).filter(ScanRun.project_id == project_id,
                                          ScanRun.status.in_(["completed", "partial"]))
    if scope != "all":
        query = query.filter(ScanRun.scan_scope == scope)
    latest_run = query.order_by(ScanRun.created_at.desc()).first()
    findings = latest_run.findings if latest_run else []

    severity_filter = request.args.get("severity")
    if severity_filter:
        findings = [f for f in findings if f.severity == severity_filter]

    findings = sorted(findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 9))

    return render_template(
        "findings.html", project=project, findings=findings,
        severity_filter=severity_filter, scope=scope, latest_run=latest_run,
    )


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
    return render_template(
        "finding_detail.html", project=project, finding=finding, logs=logs,
    )


def build_project_report_data(session, project_id, scan_scope: str = "code"):
    """Return presentation-safe metrics for the project report and Markdown export."""
    usable_runs = (session.query(ScanRun)
                   .filter(ScanRun.project_id == project_id,
                           ScanRun.scan_scope == scan_scope,
                           ScanRun.status.in_(["completed", "partial"]))
                   .order_by(ScanRun.created_at.desc()).all())
    latest_results_run = usable_runs[0] if usable_runs else None
    latest_findings = latest_results_run.findings if latest_results_run else []

    severity_counts = {key: 0 for key in ("critical", "high", "medium", "low")}
    status_counts = {key: 0 for key in ("new", "in_progress", "fixed", "ignored")}
    tool_counts = {}
    for finding in latest_findings:
        if finding.severity in severity_counts:
            severity_counts[finding.severity] += 1
        if finding.status in status_counts:
            status_counts[finding.status] += 1
        tool_counts[finding.tool] = tool_counts.get(finding.tool, 0) + 1

    # Use chronological order for a readable trend, keeping the report compact.
    trend = []
    for run in reversed(usable_runs[:8]):
        counts = {key: 0 for key in severity_counts}
        for finding in run.findings:
            if finding.severity in counts:
                counts[finding.severity] += 1
        trend.append({"run": run, "counts": counts, "total": sum(counts.values())})

    all_runs = (session.query(ScanRun).filter_by(project_id=project_id)
                .order_by(ScanRun.created_at.desc()).all())
    return {
        "latest_run": latest_results_run,
        "latest_findings": sorted(latest_findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 9)),
        "severity_counts": severity_counts,
        "status_counts": status_counts,
        "tool_counts": dict(sorted(tool_counts.items(), key=lambda item: (-item[1], item[0]))),
        "trend": trend,
        "all_runs": all_runs,
        "total_findings": len(latest_findings),
        "open_high_count": severity_counts["critical"] + severity_counts["high"],
    }


def project_report_markdown(project, data):
    """A portable report that can be edited in VS Code or printed as PDF."""
    generated_at = format_vietnam_time(datetime.now(timezone.utc), "%d/%m/%Y %H:%M")
    latest_run = data["latest_run"]
    severity = data["severity_counts"]
    status = data["status_counts"]
    lines = [
        f"# Báo cáo an toàn bảo mật — {project.name}",
        "",
        f"- Thời điểm xuất: {generated_at} (GMT+7)",
        f"- Repository: {project.repo_url}",
        f"- Lần quét dùng làm số liệu: #{latest_run.id if latest_run else 'chưa có'}"
        + (f" — {format_vietnam_time(latest_run.created_at)}" if latest_run else ""),
        "",
        "## 1. Tóm tắt rủi ro",
        "",
        f"- Tổng finding của lần quét gần nhất: **{data['total_findings']}**",
        f"- Critical: **{severity['critical']}** | High: **{severity['high']}** | Medium: **{severity['medium']}** | Low: **{severity['low']}**",
        f"- Finding cần ưu tiên (Critical + High): **{data['open_high_count']}**",
        f"- Trạng thái: New {status['new']}, In progress {status['in_progress']}, Fixed {status['fixed']}, Ignored {status['ignored']}",
        "",
        "## 2. Kết quả theo công cụ",
        "",
        "| Công cụ | Số finding |",
        "|---|---:|",
    ]
    lines.extend(f"| {tool} | {count} |" for tool, count in data["tool_counts"].items())
    if not data["tool_counts"]:
        lines.append("| Chưa có dữ liệu | 0 |")
    lines.extend(["", "## 3. Danh sách finding của lần quét gần nhất", "",
                  "| Mức độ | Công cụ | Finding | Vị trí | Trạng thái |",
                  "|---|---|---|---|---|"])
    for finding in data["latest_findings"]:
        location = finding.file_path or "-"
        if finding.line_number:
            location += f":{finding.line_number}"
        safe_title = finding.title.replace("|", "\\|").replace("\n", " ")
        lines.append(f"| {finding.severity} | {finding.tool} | {safe_title} | {location} | {finding.status} |")
    if not data["latest_findings"]:
        lines.append("| - | - | Chưa có lần quét hoàn tất | - | - |")
    lines.extend([
        "",
        "## 4. Khuyến nghị xử lý",
        "",
        "1. Ưu tiên triage và khắc phục các finding Critical/High; xác minh evidence trước khi kết luận exploitable.",
        "2. Sau khi sửa, chạy lại scanner tương ứng để xác nhận finding không còn xuất hiện.",
        "3. Dùng Gemini trong SecPipe để tham khảo nguyên nhân/cách sửa; developer vẫn phải review code và test lại.",
        "4. Với DAST Active Scan, chỉ chạy trên target được sở hữu hoặc được ủy quyền rõ ràng.",
        "",
        "## 5. Giới hạn báo cáo",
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
                                 topMargin=15 * mm, bottomMargin=15 * mm, title=f"SecPipe - {project.name}")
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
    latest_run = data["latest_run"]
    generated_at = format_vietnam_time(datetime.now(timezone.utc), "%d/%m/%Y %H:%M")
    story = [
        Paragraph(f"Báo cáo an toàn bảo mật — {escape(project.name)}", title_style),
        Paragraph(
            f"Xuất lúc: {generated_at} (GMT+7)<br/>Repository: {escape(project.repo_url)}<br/>"
            f"Lần quét dùng làm số liệu: #{latest_run.id if latest_run else 'chưa có'}"
            + (f" — {format_vietnam_time(latest_run.created_at)}" if latest_run else ""),
            subtitle_style,
        ),
        Paragraph("1. Tóm tắt rủi ro", heading_style),
    ]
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
    story.extend([tools_table, Paragraph("3. Finding của lần quét gần nhất", heading_style)])

    findings = [[Paragraph("Mức độ", header_style), Paragraph("Công cụ", header_style), Paragraph("Finding", header_style),
                 Paragraph("Vị trí", header_style), Paragraph("Trạng thái", header_style)]]
    for finding in data["latest_findings"]:
        location = escape(finding.file_path or "-")
        if finding.line_number:
            location += f":{finding.line_number}"
        findings.append([
            Paragraph(escape(finding.severity.title()), small_style), Paragraph(escape(finding.tool), small_style),
            Paragraph(escape(finding.title), small_style), Paragraph(location, small_style),
            Paragraph(escape(finding.status), small_style),
        ])
    if len(findings) == 1:
        findings.append([Paragraph("-", small_style), Paragraph("-", small_style), Paragraph("Chưa có lần quét hoàn tất", small_style), Paragraph("-", small_style), Paragraph("-", small_style)])
    finding_table = Table(findings, colWidths=[22 * mm, 25 * mm, 75 * mm, 35 * mm, 25 * mm], repeatRows=1)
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
                  Spacer(1, 8), Paragraph("Lưu ý: Báo cáo tổng hợp output scanner tại thời điểm chạy, không thay thế penetration test hoặc đánh giá thủ công.", subtitle_style)])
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
    try:
        finding.ai_explanation = generate_gemini_text(finding_prompt(finding))
        session.commit()
        flash("Đã tạo phân tích Gemini cho finding này.", "success")
    except AIServiceError as error:
        flash(str(error), "error")
    return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))


def _ai_finding_summaries(session, project_id: int) -> str:
    """Keep chat context short and avoid sending raw scanner output or full repos."""
    recent_findings = (session.query(Finding)
                       .join(ScanRun)
                       .filter(ScanRun.project_id == project_id,
                               ScanRun.status.in_(["completed", "partial"]))
                       .order_by(Finding.created_at.desc())
                       .limit(12).all())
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
    messages = (session.query(AIChatMessage)
                .filter_by(project_id=project_id, user_id=current_user.id)
                .order_by(AIChatMessage.created_at.desc()).limit(20).all())
    messages.reverse()
    return render_template("assistant_chat.html", project=project, messages=messages)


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
    cutoff = datetime.utcnow() - timedelta(hours=1)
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
        answer = generate_gemini_text(chat_prompt(
            project, _ai_finding_summaries(session, project_id), history, question,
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

    old_status = finding.status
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


def _queue_scan(session, project_id: int, commit_hash: str | None, trigger: str, scan_scope: str = "code") -> ScanRun:
    """Persist a visible queued job before starting the worker thread."""
    scan_run = ScanRun(
        project_id=project_id, commit_hash=commit_hash, trigger=trigger,
        created_at=datetime.now(timezone.utc), status="queued", scan_scope=scan_scope,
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
        if scan_run.status in {"queued", "running"}:
            scan_run.status = "failed"
            scan_run.finished_at = datetime.now(timezone.utc)
            scan_run.error_message = str(e)
            session.commit()
        from telegram_notify import notify_scan_failure
        notify_scan_failure(project.name, str(e))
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
    if not project or not project.webhook_secret:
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
    commit_hash = payload.get("after", "")[:40] or None

    scan_run = _queue_scan(session, project_id, commit_hash, "push")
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
                .filter(ScanRun.project_id == project_id, ScanRun.status.in_(["queued", "running"]))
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
    existing = (session.query(ScanRun)
                .filter(ScanRun.project_id == project_id, ScanRun.scan_scope == "dast",
                        ScanRun.status.in_(["queued", "running"])).first())
    if existing:
        flash("Đang có một DAST scan chạy nền cho project này.", "error")
        return redirect(url_for("overview", project_id=project_id))
    scan_run = _queue_scan(session, project_id, None, "manual", "dast")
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
    target_url = request.form.get("dast_target_url", "").strip()
    enabled = request.form.get("dast_enabled") == "1"
    consent = request.form.get("scan_consent") == "1"
    profile = request.form.get("dast_profile", "baseline")
    active_consent = request.form.get("active_scan_consent") == "1"
    if enabled and not consent:
        flash("Cần xác nhận bạn sở hữu hoặc được phép quét target này.", "error")
    elif enabled and profile not in {"baseline", "active"}:
        flash("DAST profile không hợp lệ.", "error")
    elif enabled and profile == "active" and not active_consent:
        flash("Active Scan yêu cầu xác nhận riêng vì có gửi payload kiểm thử.", "error")
    elif enabled:
        try:
            normalize_dast_target(target_url)
            project.dast_target_url = target_url
            project.dast_enabled = 1
            project.dast_profile = profile
            write_audit_log(session, "project.dast_configured", team_id=project.team_id,
                            project_id=project.id, details=f"DAST enabled, profile={profile}; target not logged")
            session.commit()
            profile_name = "ZAP Active" if profile == "active" else "ZAP Baseline"
            flash(f"Đã bật {profile_name} DAST cho project.", "success")
        except ScannerError as error:
            flash(str(error), "error")
    else:
        project.dast_enabled = 0
        write_audit_log(session, "project.dast_disabled", team_id=project.team_id,
                        project_id=project.id, details="DAST disabled")
        session.commit()
        flash("Đã tắt DAST.", "success")
    return redirect(url_for("overview", project_id=project_id))


if __name__ == "__main__":
    app.run(host=os.environ.get("FLASK_HOST", "127.0.0.1"), debug=True, use_reloader=False)
