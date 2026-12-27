"""Account and session routes."""

import hashlib
import secrets
from datetime import datetime, timedelta, timezone

from flask import abort, flash, redirect, render_template, request, session as flask_session, url_for
from flask_login import current_user, login_required, login_user, logout_user
from werkzeug.security import check_password_hash

from core.auth import PASSWORD_MAX_LENGTH, hash_password, password_policy_error, verify_password
from services.email_service import EmailDeliveryError, send_password_reset_otp, send_verification_otp
from models import EmailVerificationOTP, Project, Team, TeamMember, User


MAX_EMAIL_LENGTH = 254


def _otp_now():
    """Return UTC in the naive format stored in the OTP columns."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def register_auth_routes(app, session_factory, rate_limit_or_abort, clear_rate_limit, seed_demo_data):
    """Register account endpoints without changing their public names."""

    def issue_verification_otp(db_session, user: User, nonce: str, password_hash: str, name: str) -> None:
        """Replace active verification codes and send one new code."""
        now = _otp_now()
        nonce_hash = hashlib.sha256(nonce.encode()).hexdigest()
        db_session.query(EmailVerificationOTP).filter_by(user_id=user.id, purpose="verify_email", registration_nonce_hash=nonce_hash, used_at=None).update(
            {EmailVerificationOTP.used_at: now}
        )
        code = f"{secrets.randbelow(1_000_000):06d}"
        db_session.add(EmailVerificationOTP(
            user_id=user.id,
            code_hash=hash_password(code),
            expires_at=now + timedelta(minutes=10),
            registration_nonce_hash=nonce_hash,
            pending_password_hash=password_hash,
            pending_name=name,
        ))
        db_session.commit()
        send_verification_otp(user.email, code)

    def issue_password_reset_otp(db_session, user: User) -> None:
        now = _otp_now()
        db_session.query(EmailVerificationOTP).filter_by(
            user_id=user.id, purpose="password_reset", used_at=None
        ).update({EmailVerificationOTP.used_at: now})
        code = f"{secrets.randbelow(1_000_000):06d}"
        db_session.add(EmailVerificationOTP(
            user_id=user.id,
            code_hash=hash_password(code),
            purpose="password_reset",
            expires_at=now + timedelta(minutes=10),
        ))
        db_session.commit()
        send_password_reset_otp(user.email, code)

    @app.route("/")
    def index():
        db_session = session_factory()
        seed_demo_data(db_session)
        if not current_user.is_authenticated:
            return redirect(url_for("login"))
        project = (db_session.query(Project).join(TeamMember, TeamMember.team_id == Project.team_id)
                   .filter(TeamMember.user_id == current_user.id)
                   .order_by(Project.created_at.desc()).first())
        if not project:
            return redirect(url_for("empty_workspace"))
        return redirect(url_for("overview", project_id=project.id))

    @app.route("/workspace")
    @login_required
    def empty_workspace():
        """Show a neutral dashboard until the user voluntarily adds a project."""
        db_session = session_factory()
        project = (db_session.query(Project).join(TeamMember, TeamMember.team_id == Project.team_id)
                   .filter(TeamMember.user_id == current_user.id)
                   .order_by(Project.created_at.desc()).first())
        if project:
            return redirect(url_for("overview", project_id=project.id))
        return render_template("empty_workspace.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        db_session = session_factory()
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            if len(email) > MAX_EMAIL_LENGTH or len(password) > PASSWORD_MAX_LENGTH:
                flash("Sai email hoặc mật khẩu.", "error")
                return render_template("login.html"), 400
            if not rate_limit_or_abort("login", email, 8, 15 * 60, consume=False):
                return render_template("login.html"), 429
            user = db_session.query(User).filter_by(email=email).first()
            if user and verify_password(user, password) and user.is_email_verified:
                clear_rate_limit("login", email)
                flask_session.clear()
                login_user(user)
                flask_session["_csrf_token"] = secrets.token_urlsafe(32)
                return redirect(url_for("index"))
            if user and verify_password(user, password):
                clear_rate_limit("login", email)
                flash("Hãy đăng ký lại để nhận mã xác nhận mới.", "error")
                return redirect(url_for("register"))
            rate_limit_or_abort("login", email, 8, 15 * 60)
            flash("Sai email hoặc mật khẩu.", "error")
        return render_template("login.html")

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
            if len(name) < 2 or len(name) > 100 or len(email) > MAX_EMAIL_LENGTH or "@" not in email:
                flash("Hãy nhập họ tên và email hợp lệ.", "error")
            elif password_error := password_policy_error(password):
                flash(password_error, "error")
            elif password != confirm_password:
                flash("Xác nhận mật khẩu chưa khớp.", "error")
            else:
                db_session = session_factory()
                user = db_session.query(User).filter_by(email=email).first()
                if user and user.is_email_verified:
                    flash("Email này đã được đăng ký. Hãy đăng nhập.", "error")
                else:
                    if not user:
                        user = User(name=name, email=email, password_hash=hash_password(secrets.token_urlsafe(32)))
                        db_session.add(user)
                        db_session.commit()
                    try:
                        nonce = secrets.token_urlsafe(32)
                        issue_verification_otp(db_session, user, nonce, hash_password(password), name)
                        flask_session["registration_nonce"] = nonce
                        flask_session["registration_email"] = email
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
            db_session = session_factory()
            user = db_session.query(User).filter_by(email=email).first()
            nonce = flask_session.get("registration_nonce", "") if flask_session.get("registration_email") == email else ""
            nonce_hash = hashlib.sha256(nonce.encode()).hexdigest() if nonce else None
            otp = (db_session.query(EmailVerificationOTP)
                   .filter_by(user_id=user.id if user else None, purpose="verify_email", registration_nonce_hash=nonce_hash, used_at=None)
                   .order_by(EmailVerificationOTP.created_at.desc()).first())
            now = _otp_now()
            if not nonce or not user or user.is_email_verified or not otp or not otp.pending_password_hash or otp.expires_at < now or otp.attempts >= 5:
                flash("Mã OTP không hợp lệ hoặc đã hết hạn. Hãy gửi lại mã mới.", "error")
            elif not check_password_hash(otp.code_hash, code):
                otp.attempts += 1
                db_session.commit()
                flash("Mã OTP không đúng.", "error")
            else:
                otp.used_at = now
                user.password_hash = otp.pending_password_hash
                user.name = otp.pending_name or user.name
                user.is_email_verified = 1
                otp.pending_password_hash = None
                db_session.query(EmailVerificationOTP).filter_by(user_id=user.id, purpose="verify_email", used_at=None).update(
                    {EmailVerificationOTP.used_at: now, EmailVerificationOTP.pending_password_hash: None})
                if not db_session.query(TeamMember).filter_by(user_id=user.id).first():
                    personal_team = Team(name=f"Không gian của {user.name}")
                    db_session.add(personal_team)
                    db_session.flush()
                    db_session.add(TeamMember(team_id=personal_team.id, user_id=user.id, role="owner"))
                db_session.commit()
                flask_session.pop("registration_nonce", None)
                flask_session.pop("registration_email", None)
                flash("Xác nhận email thành công. Bạn có thể đăng nhập để tạo dự án đầu tiên.", "success")
                return redirect(url_for("login"))
        return render_template("verify_email.html", email=email)

    @app.route("/verify-email/resend", methods=["POST"])
    def resend_verification_email():
        email = request.form.get("email", "").strip().lower()
        if not rate_limit_or_abort("resend_otp", email, 3, 15 * 60):
            return redirect(url_for("verify_email", email=email))
        db_session = session_factory()
        user = db_session.query(User).filter_by(email=email).first()
        nonce = flask_session.get("registration_nonce", "") if flask_session.get("registration_email") == email else ""
        nonce_hash = hashlib.sha256(nonce.encode()).hexdigest() if nonce else None
        previous = (db_session.query(EmailVerificationOTP)
                    .filter_by(user_id=user.id if user else None, purpose="verify_email", registration_nonce_hash=nonce_hash, used_at=None)
                    .order_by(EmailVerificationOTP.created_at.desc()).first())
        if not user or user.is_email_verified or not nonce or not previous or not previous.pending_password_hash:
            flash("Hãy đăng ký lại để nhận mã xác nhận mới.", "error")
            return redirect(url_for("register"))
        try:
            issue_verification_otp(db_session, user, nonce, previous.pending_password_hash, previous.pending_name or user.name)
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
            db_session = session_factory()
            user = db_session.query(User).filter_by(email=email, is_email_verified=1).first()
            if user:
                try:
                    issue_password_reset_otp(db_session, user)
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
            password = request.form.get("password", "")
            confirm = request.form.get("confirm_password", "")
            code = request.form.get("code", "").strip()
            if not rate_limit_or_abort("reset_otp", email, 8, 15 * 60):
                return render_template("reset_password.html", email=email), 429
            db_session = session_factory()
            user = db_session.query(User).filter_by(email=email).first()
            otp = (db_session.query(EmailVerificationOTP)
                   .filter_by(user_id=user.id if user else None, purpose="password_reset", used_at=None)
                   .order_by(EmailVerificationOTP.created_at.desc()).first())
            now = _otp_now()
            if password_error := password_policy_error(password):
                flash(password_error, "error")
            elif password != confirm:
                flash("Xác nhận mật khẩu chưa khớp.", "error")
            elif not otp or otp.expires_at < now or otp.attempts >= 5 or not check_password_hash(otp.code_hash, code):
                if otp:
                    otp.attempts += 1
                    db_session.commit()
                flash("Mã OTP không hợp lệ hoặc đã hết hạn.", "error")
            else:
                otp.used_at = now
                user.password_hash = hash_password(password)
                db_session.commit()
                flash("Đặt lại mật khẩu thành công. Hãy đăng nhập.", "success")
                return redirect(url_for("login"))
        return render_template("reset_password.html", email=email)

    @app.route("/forgot-password/resend", methods=["POST"])
    def resend_password_reset_otp():
        email = request.form.get("email", "").strip().lower()
        if not email:
            flash("Thiếu email để gửi lại mã OTP.", "error")
            return redirect(url_for("forgot_password"))
        if not rate_limit_or_abort("forgot_password", email, 3, 30 * 60):
            return redirect(url_for("reset_password", email=email))
        db_session = session_factory()
        user = db_session.query(User).filter_by(email=email, is_email_verified=1).first()
        if user:
            try:
                issue_password_reset_otp(db_session, user)
            except EmailDeliveryError:
                flash("Không thể gửi email lúc này. Hãy thử lại sau.", "error")
                return redirect(url_for("reset_password", email=email))
        flash("Nếu email tồn tại, mã OTP mới đã được gửi.", "success")
        return redirect(url_for("reset_password", email=email))

    @app.route("/logout", methods=["POST"])
    @login_required
    def logout():
        logout_user()
        flask_session.clear()
        return redirect(url_for("login"))
