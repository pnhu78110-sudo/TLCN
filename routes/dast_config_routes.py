"""Owner-only DAST configuration route."""

import json
import re
import time
from urllib.parse import unquote, urlsplit, urlunsplit

from flask import flash, redirect, request, session as flask_session, url_for
from flask_login import login_required

from dast.dast_config import (
    DEFAULT_DAST_SCAN_PRESET, NEW_DAST_SCAN_PRESETS, RESELECT_DAST_PRESET_MESSAGE, dast_preset_needs_reselection,
)
from dast.dast_form_probe import FormProbeError
from dast.dast_execution_policy import auth_issue, baseline_request_error
from models import Project, ScanRun
from scanning.pipeline import (ScannerError, _bootstrap_dast_endpoint_inventory, _in_any_dast_scope, _is_dast_url_in_scope,
                      _prepare_form_auth_for_zap, _validate_dast_scan_inputs, parse_dast_form_extra_fields,
                      validate_dast_extra_origin, validate_dast_target)
from core.secrets_store import decrypt_secret, encrypt_secret
from repository.route_inventory import suggest_auth_urls
from dast.dast_auth_discovery import discover_auth_urls


def _latest_dast_architecture(db_session, project):
    """Read current Code Scan architecture evidence for auth detection."""
    code_run = (db_session.query(ScanRun)
                .filter(ScanRun.project_id == project.id,
                        ScanRun.repository_generation == project.repository_generation,
                        ScanRun.scan_scope == "code",
                        ScanRun.status.in_(["completed", "partial", "stopped"]))
                .order_by(ScanRun.created_at.desc()).first())
    if not code_run or not code_run.code_coverage_json:
        return None
    try:
        coverage = json.loads(code_run.code_coverage_json)
        architecture = coverage.get("architecture") if isinstance(coverage, dict) else None
        return architecture if isinstance(architecture, dict) else None
    except (TypeError, ValueError):
        return None


def _latest_auth_route_catalog(db_session, project):
    code_run = (db_session.query(ScanRun)
                .filter(ScanRun.project_id == project.id,
                        ScanRun.repository_generation == project.repository_generation,
                        ScanRun.scan_scope == "code",
                        ScanRun.scan_mode == "full",
                        ScanRun.status.in_(["completed", "partial", "stopped"]))
                .order_by(ScanRun.created_at.desc()).first())
    if not code_run or not code_run.code_coverage_json:
        return {}
    try:
        coverage = json.loads(code_run.code_coverage_json)
    except (TypeError, ValueError):
        return {}
    return coverage.get("routes", {}) if isinstance(coverage, dict) else {}


def _suggest_auth_urls_from_code_scan(db_session, project, target_url):
    """Return only persisted, source-derived auth URL candidates for this project."""
    return suggest_auth_urls(target_url, _latest_auth_route_catalog(db_session, project))


def _display_address(value):
    """Never echo a URL carrying userinfo, a credential parameter or a JWT."""
    if not value:
        return ""
    try:
        decoded = unquote(unquote(value))
        if (urlsplit(decoded).username is not None or "#" in decoded or
                re.search(r"(?i)[?&;][^?&;=]*(?:token|secret|passwd|password|cookie|authorization|api[_-]?key|session|signature|code)=", decoded)
                or re.search(r"eyJ[\w-]+\.[\w-]+\.[\w-]+", decoded)):
            return ""
    except ValueError:
        return ""
    return value


def register_dast_config_routes(
    app,
    session_factory,
    project_access_required,
    owner_required,
    write_audit_log,
    reject_transient_auth_url,
    dast_readiness_session_key,
    detect_auth_configuration,
    dast_readiness_signature,
):
    """Register DAST configuration without weakening authorization checks."""

    app.jinja_env.globals["config_address"] = _display_address

    @app.route("/project/<int:project_id>/dast", methods=["POST"])
    @login_required
    @project_access_required
    @owner_required
    def configure_dast(project_id):
        db_session = session_factory()
        project = db_session.get(Project, project_id)
        running = (db_session.query(ScanRun).filter(
            ScanRun.project_id == project_id, ScanRun.scan_scope == "dast",
            ScanRun.status.in_(["queued", "running", "stopping", "cancelling"]),
        ).first())
        if running:
            flash("DAST đang chạy; hãy đợi hoàn tất trước khi thay đổi cấu hình.", "error")
            return redirect(url_for("overview", project_id=project_id))
        confirmation_key = f"{dast_readiness_session_key(project_id)}:password_entered"
        flask_session.pop(confirmation_key, None)
        flask_session.pop(dast_readiness_session_key(project_id), None)
        issue = baseline_request_error(request.form)
        if issue:
            flash(issue, "error")
            return redirect(url_for("overview", project_id=project_id))
        target_url = request.form.get("dast_target_url", "").strip()
        extra_origin = request.form.get("dast_extra_origin", "").strip()
        extra_consent = request.form.get("dast_extra_origin_consent") == "1"
        enabled = request.form.get("dast_enabled") == "1"
        consent = request.form.get("scan_consent") == "1"
        profile = request.form.get("dast_profile", "baseline")
        default_preset = (project.dast_scan_preset if dast_preset_needs_reselection(project.dast_scan_preset)
                          else DEFAULT_DAST_SCAN_PRESET)
        scan_preset = request.form.get("dast_scan_preset", default_preset)
        # New scans use one automatic flow; old snapshots remain readable in the pipeline.
        requested_target_type = request.form.get("dast_target_type", "auto")
        target_type = "auto"
        api_definition_url = ""
        web_discovery = request.form.get("dast_web_discovery", "traditional")
        active_consent = request.form.get("active_scan_consent") == "1"
        auth_enabled = request.form.get("dast_auth_enabled") == "1"
        auth_mode = "auto"
        auth_url_mode = request.form.get("dast_auth_url_mode", "auto")
        auth_login_url = request.form.get("dast_auth_login_url", "").strip()
        auth_verify_url = request.form.get("dast_auth_verify_url", "").strip()
        auth_username = request.form.get("dast_auth_username", "").strip()
        auth_password = request.form.get("dast_auth_password", "")
        auth_username_field = auth_password_field = auth_csrf_field = auth_extra_fields = ""
        auth_token_path = "token"
        auth_header_name = "Authorization"
        auth_header_prefix = "Bearer "
        auto_auth_urls_used = False
        same_scope = (target_url, extra_origin) == (project.dast_target_url, project.dast_extra_origin or "")
        try:
            saved_auth_username = (decrypt_secret(project.dast_auth_username_enc) or "") if auth_enabled else ""
        except RuntimeError:
            saved_auth_username = ""
        account_changed = bool(auth_username and auth_username != saved_auth_username)
        if enabled and not consent:
            project.dast_authorized = 0
            db_session.commit()
            flash("Cần xác nhận bạn sở hữu hoặc được phép quét target này.", "error")
        elif enabled and profile not in {"baseline", "active"}:
            flash("DAST profile không hợp lệ.", "error")
        elif enabled and extra_origin and not extra_consent:
            project.dast_extra_origin = None
            project.dast_authorized = 0
            db_session.commit()
            flash("Hãy xác nhận quyền kiểm thử origin bổ sung hoặc xóa origin đó.", "error")
        elif enabled and scan_preset not in NEW_DAST_SCAN_PRESETS:
            flash(RESELECT_DAST_PRESET_MESSAGE, "error")
        elif enabled and requested_target_type != "auto":
            flash("Cấu hình DAST mới chỉ dùng luồng tự động; hãy tải lại trang rồi lưu cấu hình.", "error")
        elif enabled and web_discovery not in {"traditional", "client"}:
            flash("Chế độ khám phá web DAST không hợp lệ.", "error")
        elif enabled and profile == "active" and not active_consent:
            flash("Active Scan yêu cầu xác nhận riêng vì có gửi payload kiểm thử.", "error")
        elif enabled and auth_enabled and (not auth_username and (not project.dast_auth_username_enc or not same_scope or not project.dast_auth_login_url)):
            flash("Hãy nhập username/email của test account.", "error")
        elif enabled and auth_enabled and (not auth_password and not project.dast_auth_password_enc):
            flash("Hãy nhập mật khẩu của test account.", "error")
        elif enabled and auth_enabled and account_changed and not auth_password:
            flash("Bạn đã đổi email/username test account; hãy nhập mật khẩu tương ứng.", "error")
        elif enabled:
            try:
                _validate_dast_scan_inputs(profile, target_url, extra_origin, None, None)
                _validate_dast_scan_inputs(None, target_url, extra_origin, None, {
                    "login_url": auth_login_url, "verify_url": auth_verify_url,
                } if auth_enabled else None)
                normalized_target = validate_dast_target(target_url)
                normalized_extra = validate_dast_extra_origin(extra_origin)
                if auth_enabled and any(value and not _display_address(value)
                                        for value in (auth_login_url, auth_verify_url)):
                    raise ScannerError("Không lưu địa chỉ có thông tin xác thực nhạy cảm.")
                if auth_enabled and (not auth_login_url or not auth_verify_url):
                    suggestions = discover_auth_urls(target_url, extra_origin, _latest_auth_route_catalog(db_session, project),
                                                     login_url=auth_login_url, verify_url=auth_verify_url)
                    auth_login_url = auth_login_url or suggestions['login_url'] or ''
                    auth_verify_url = auth_verify_url or suggestions['verify_url'] or ''
                    auto_auth_urls_used = bool(suggestions['login_url'] and suggestions['verify_url'])
                    _validate_dast_scan_inputs(None, target_url, extra_origin, None, {
                        "login_url": auth_login_url, "verify_url": auth_verify_url,
                    })
                if auth_enabled and not auth_login_url:
                    raise ScannerError('Không xác định được duy nhất URL đăng nhập. Hãy nhập URL đăng nhập thủ công.')
                if auth_enabled:
                    if not auth_password and (not same_scope or auth_login_url != project.dast_auth_login_url):
                        raise ScannerError("Địa chỉ đăng nhập thay đổi. Hãy nhập lại mật khẩu kiểm thử.")
                    if not _display_address(auth_login_url) or (auth_verify_url and not _display_address(auth_verify_url)):
                        raise ScannerError("Không lưu địa chỉ có thông tin xác thực nhạy cảm.")
                    reject_transient_auth_url(auth_login_url, "Login URL")
                    if auth_verify_url:
                        reject_transient_auth_url(auth_verify_url, "URL kiểm tra đăng nhập")
                if auth_enabled and auth_verify_url and not _in_any_dast_scope(
                    validate_dast_target(auth_verify_url), (normalized_target, normalized_extra),
                ):
                    raise ScannerError("URL kiểm tra đăng nhập phải nằm trong target hoặc origin bổ sung đã được ủy quyền.")
                auth_detection = None
                if auth_enabled:
                    normalized_login = validate_dast_target(auth_login_url)
                    login_on_backend = bool(normalized_extra and _is_dast_url_in_scope(normalized_login, normalized_extra)
                                            and not _is_dast_url_in_scope(normalized_login, normalized_target))
                    if not login_on_backend and not _is_dast_url_in_scope(normalized_login, normalized_target):
                        raise ScannerError("Login URL phải nằm trong phạm vi Target DAST hoặc origin bổ sung.")
                    detection_options = {'api_backend_hint': True} if login_on_backend else {}
                    detection_login = auth_login_url
                    if login_on_backend:
                        backend_parts, login_parts = urlsplit(extra_origin), urlsplit(auth_login_url)
                        detection_login = urlunsplit((backend_parts.scheme, backend_parts.netloc, login_parts.path,
                                                      login_parts.query, login_parts.fragment))
                    auth_detection = detect_auth_configuration(
                        extra_origin if login_on_backend else target_url, detection_login, username=auth_username or saved_auth_username,
                        architecture=_latest_dast_architecture(db_session, project),
                        api_definition_url=api_definition_url,
                        **detection_options,
                    )
                    auth_mode = auth_detection["mode"]
                    if auth_detection["login_url"] not in (auth_login_url, detection_login):
                        raise ScannerError("Địa chỉ nhận diện khác URL đăng nhập đã chọn.")
                    if (same_scope and project.dast_auth_enabled and auth_login_url == project.dast_auth_login_url
                            and project.dast_auth_mode not in (None, "auto", auth_mode)):
                        raise ScannerError("Phương thức đăng nhập khác cấu hình đã lưu.")
                    auth_login_url = detection_login
                    auth_username_field = auth_detection["username_field"]
                    auth_password_field = auth_detection["password_field"]
                    auth_csrf_field = auth_detection["csrf_field"]
                    auth_extra_fields = auth_detection["extra_fields"]
                    auth_token_path = auth_detection["token_path"]
                    auth_header_name = auth_detection["header_name"]
                    auth_header_prefix = auth_detection["header_prefix"]
                    if not auth_verify_url:
                        flash("Thiếu URL GET kiểm tra phiên. Hãy chọn trang chỉ đọc yêu cầu đăng nhập.", "error")
                        return redirect(url_for("overview", project_id=project_id))
                    if login_on_backend and auth_mode not in {'api_jwt', 'oauth2_password'}:
                        raise ScannerError('Origin bổ sung chỉ hỗ trợ API JSON/JWT hoặc OAuth2 Password Form.')
                    if normalized_extra and auth_mode in {'api_jwt', 'oauth2_password'} and (not login_on_backend or not _is_dast_url_in_scope(
                            validate_dast_target(auth_verify_url), normalized_extra)):
                        raise ScannerError('Login URL và URL kiểm tra API phải cùng origin backend bổ sung.')
                    if normalized_extra and auth_mode not in {"browser", "api_jwt", "oauth2_password"}:
                        raise ScannerError(
                            "Origin bổ sung với test account hiện cần luồng đăng nhập trình duyệt; "
                            "Form POST/API JSON-JWT chỉ hỗ trợ một origin cùng Target."
                        )
                    if web_discovery == "client" and auth_mode == "form":
                        raise ScannerError("Tự nhận diện thấy Form POST; luồng này dùng Traditional Spider, không dùng Client Spider.")
                if auth_enabled:
                    issue = auth_issue(profile, {"mode": auth_mode, "login_url": auth_login_url,
                                                  "verify_url": auth_verify_url}, extra_origin, target_url)
                    if issue:
                        raise ScannerError(issue[1])
                    _validate_dast_scan_inputs(profile, target_url, extra_origin, None,
                                               {"login_url": auth_login_url, "verify_url": auth_verify_url})
                if auth_enabled and auth_mode == "browser":
                    _prepare_form_auth_for_zap(normalized_target, {"login_url": auth_login_url})
                if auth_enabled and auth_mode == "form":
                    parse_dast_form_extra_fields(auth_extra_fields)
                inventory_scope_changed = ((project.dast_target_url, project.dast_extra_origin)
                                           != (target_url, extra_origin or None))
                project.dast_target_url = target_url
                project.dast_extra_origin = extra_origin or None
                project.dast_enabled = 1
                project.dast_authorized = 1
                project.dast_profile = profile
                project.dast_scan_preset = scan_preset
                project.dast_target_type = target_type
                project.dast_web_discovery = web_discovery
                project.dast_auth_enabled = 1 if auth_enabled else 0
                if auth_enabled or not same_scope:
                    project.dast_auth_mode = auth_mode
                if not auth_enabled and not same_scope:
                    auth_login_url = auth_verify_url = auth_username = auth_password = ""
                    # A public save detaches a changed scope. Rebinding requires both inputs.
                    if profile == "active":
                        project.dast_auth_password_enc = project.dast_auth_username_enc = None
                if not auth_enabled and same_scope:
                    auth_login_url, auth_verify_url = project.dast_auth_login_url, project.dast_auth_verify_url

                project.dast_auth_login_url = auth_login_url or None
                project.dast_auth_verify_url = auth_verify_url or None
                if auth_enabled and auth_username:
                    project.dast_auth_username_enc = encrypt_secret(auth_username)
                if auth_enabled and auth_password:
                    project.dast_auth_password_enc = encrypt_secret(auth_password)
                if auth_enabled or not same_scope:
                    project.dast_auth_username_env = None
                    project.dast_auth_password_env = None
                    project.dast_auth_username_field = auth_username_field or "email"
                    project.dast_auth_password_field = auth_password_field or "password"
                    project.dast_auth_csrf_field = auth_csrf_field or None
                    project.dast_auth_extra_fields = auth_extra_fields or None
                    project.dast_auth_token_path = auth_token_path or "token"
                    project.dast_auth_header_name = auth_header_name or "Authorization"
                    project.dast_auth_header_prefix = auth_header_prefix or "Bearer "
                if inventory_scope_changed:
                    _bootstrap_dast_endpoint_inventory(
                        db_session, project_id, normalized_target, normalized_extra,
                        project.repository_generation,
                    )
                write_audit_log(
                    db_session, "project.dast_configured", team_id=project.team_id, project_id=project.id,
                    details=(f"DAST enabled, type={target_type}, discovery={web_discovery}, profile={profile}, "
                             f"preset={scan_preset}; auth={auth_mode if auth_enabled else 'disabled'}; target not logged"),
                )
                db_session.commit()
                flask_session.pop(dast_readiness_session_key(project_id), None)
                if auth_enabled and auth_password:
                    flask_session[confirmation_key] = {
                        "signature": dast_readiness_signature(project), "entered_at": time.time(),
                    }
                profile_name = "ZAP Active" if profile == "active" else "ZAP Baseline"
                if auth_detection:
                    prefix = "Đã tự tìm Login/Verify URL; " if auto_auth_urls_used else ""
                    message = f"{prefix}đã tự nhận diện {auth_detection['label']} cho test account rồi bật {profile_name} DAST."
                else:
                    message = f"Đã bật {profile_name} DAST cho project."
                flash(message, "success")
            except (ScannerError, FormProbeError) as error:
                db_session.rollback()
                flash("Không lưu được cấu hình. Kiểm tra địa chỉ, phạm vi và phương thức xác thực.", "error")
        else:
            project.dast_enabled = 0
            project.dast_authorized = 0
            write_audit_log(db_session, "project.dast_disabled", team_id=project.team_id,
                            project_id=project.id, details="DAST disabled")
            db_session.commit()
            flask_session.pop(dast_readiness_session_key(project_id), None)
            flash("Đã tắt DAST.", "success")
        return redirect(url_for("overview", project_id=project_id))
