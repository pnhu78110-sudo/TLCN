"""Owner-only DAST configuration route."""

import json

from flask import flash, redirect, request, session as flask_session, url_for
from flask_login import login_required

from dast.dast_auth_auto import detect_dast_auth_configuration
from dast.dast_form_probe import FormProbeError
from models import Project, ScanRun
from scanning.pipeline import (ScannerError, _in_any_dast_scope, _is_dast_url_in_scope,
                      _prepare_form_auth_for_zap, parse_dast_form_extra_fields,
                      validate_dast_extra_origin, validate_dast_target)
from core.secrets_store import decrypt_secret, encrypt_secret
from repository.route_inventory import suggest_auth_urls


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


def _suggest_auth_urls_from_code_scan(db_session, project, target_url):
    """Return only persisted, source-derived auth URL candidates for this project."""
    code_run = (db_session.query(ScanRun)
                .filter(ScanRun.project_id == project.id,
                        ScanRun.repository_generation == project.repository_generation,
                        ScanRun.scan_scope == "code",
                        ScanRun.scan_mode == "full",
                        ScanRun.status.in_(["completed", "partial", "stopped"]))
                .order_by(ScanRun.created_at.desc()).first())
    if not code_run or not code_run.code_coverage_json:
        return suggest_auth_urls(target_url, {})
    try:
        coverage = json.loads(code_run.code_coverage_json)
    except (TypeError, ValueError):
        return suggest_auth_urls(target_url, {})
    routes = coverage.get("routes", {}) if isinstance(coverage, dict) else {}
    return suggest_auth_urls(target_url, routes)


def register_dast_config_routes(
    app,
    session_factory,
    project_access_required,
    owner_required,
    write_audit_log,
    reject_transient_auth_url,
    dast_readiness_session_key,
    detect_auth_configuration,
):
    """Register DAST configuration without weakening authorization checks."""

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
        target_url = request.form.get("dast_target_url", "").strip()
        extra_origin = request.form.get("dast_extra_origin", "").strip()
        extra_consent = request.form.get("dast_extra_origin_consent") == "1"
        enabled = request.form.get("dast_enabled") == "1"
        consent = request.form.get("scan_consent") == "1"
        profile = request.form.get("dast_profile", "baseline")
        scan_preset = request.form.get("dast_scan_preset", "balanced")
        # New scans use one automatic flow; old snapshots remain readable in the pipeline.
        requested_target_type = request.form.get("dast_target_type", "auto")
        target_type = "auto"
        api_definition_url = request.form.get("dast_api_definition_url", "").strip()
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
        if auth_enabled and auth_url_mode != "manual":
            suggestions = _suggest_auth_urls_from_code_scan(db_session, project, target_url)
            # Both URLs are required for a trustworthy authenticated scan. Do
            # not mix one inferred URL with one old/manual URL.
            if suggestions["default_login_url"] and suggestions["default_verify_url"]:
                auth_login_url = suggestions["default_login_url"]
                auth_verify_url = suggestions["default_verify_url"]
                auto_auth_urls_used = True
        try:
            saved_auth_username = decrypt_secret(project.dast_auth_username_enc) or ""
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
            db_session.commit()
            flash("Hãy xác nhận quyền kiểm thử origin bổ sung hoặc xóa origin đó.", "error")
        elif enabled and scan_preset not in {"demo", "fast", "balanced", "deep"}:
            flash("Chế độ thời gian DAST không hợp lệ.", "error")
        elif enabled and requested_target_type != "auto":
            flash("Cấu hình DAST mới chỉ dùng luồng tự động; hãy tải lại trang rồi lưu cấu hình.", "error")
        elif enabled and web_discovery not in {"traditional", "client"}:
            flash("Chế độ khám phá web DAST không hợp lệ.", "error")
        elif enabled and profile == "active" and not active_consent:
            flash("Active Scan yêu cầu xác nhận riêng vì có gửi payload kiểm thử.", "error")
        elif enabled and auth_enabled and not auth_login_url:
            flash("DAST có đăng nhập cần Login URL/API để hệ thống tự nhận diện luồng đăng nhập.", "error")
        elif enabled and auth_enabled and not auth_verify_url:
            flash("Quét có đăng nhập cần URL GET kiểm tra đăng nhập để tránh quét nhầm như khách.", "error")
        elif enabled and auth_enabled and (not auth_username and not project.dast_auth_username_enc):
            flash("Hãy nhập username/email của test account.", "error")
        elif enabled and auth_enabled and (not auth_password and not project.dast_auth_password_enc):
            flash("Hãy nhập mật khẩu của test account.", "error")
        elif enabled and auth_enabled and account_changed and not auth_password:
            flash("Bạn đã đổi email/username test account; hãy nhập mật khẩu tương ứng.", "error")
        elif enabled:
            try:
                if auth_enabled:
                    reject_transient_auth_url(auth_login_url, "Login URL")
                    reject_transient_auth_url(auth_verify_url, "URL kiểm tra đăng nhập")
                normalized_target = validate_dast_target(target_url)
                normalized_extra = validate_dast_extra_origin(extra_origin)
                if auth_enabled and auth_verify_url and not _in_any_dast_scope(
                    validate_dast_target(auth_verify_url), (normalized_target, normalized_extra),
                ):
                    raise ScannerError("URL kiểm tra đăng nhập phải nằm trong target hoặc origin bổ sung đã được ủy quyền.")
                auth_detection = None
                if auth_enabled:
                    normalized_login = validate_dast_target(auth_login_url)
                    if not _is_dast_url_in_scope(normalized_login, normalized_target):
                        raise ScannerError("Login URL phải nằm trong phạm vi Target DAST.")
                    auth_detection = detect_auth_configuration(
                        target_url, auth_login_url, username=auth_username,
                        architecture=_latest_dast_architecture(db_session, project),
                        api_definition_url=api_definition_url,
                    )
                    auth_mode = auth_detection["mode"]
                    auth_login_url = auth_detection["login_url"]
                    auth_username_field = auth_detection["username_field"]
                    auth_password_field = auth_detection["password_field"]
                    auth_csrf_field = auth_detection["csrf_field"]
                    auth_extra_fields = auth_detection["extra_fields"]
                    auth_token_path = auth_detection["token_path"]
                    auth_header_name = auth_detection["header_name"]
                    auth_header_prefix = auth_detection["header_prefix"]
                    if normalized_extra and auth_mode != "browser":
                        raise ScannerError(
                            "Origin bổ sung với test account hiện cần luồng đăng nhập trình duyệt; "
                            "Form POST/API JSON-JWT chỉ hỗ trợ một origin cùng Target."
                        )
                    if web_discovery == "client" and auth_mode == "form":
                        raise ScannerError("Tự nhận diện thấy Form POST; luồng này dùng Traditional Spider, không dùng Client Spider.")
                if auth_enabled and auth_mode == "browser":
                    _prepare_form_auth_for_zap(normalized_target, {"login_url": auth_login_url})
                if auth_enabled and auth_mode == "form":
                    parse_dast_form_extra_fields(auth_extra_fields)
                if api_definition_url:
                    validate_dast_target(api_definition_url)
                    if not _is_dast_url_in_scope(
                        validate_dast_target(api_definition_url), validate_dast_target(target_url),
                    ):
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
                if auth_username:
                    project.dast_auth_username_enc = encrypt_secret(auth_username)
                if auth_password:
                    project.dast_auth_password_enc = encrypt_secret(auth_password)
                project.dast_auth_username_env = None
                project.dast_auth_password_env = None
                project.dast_auth_username_field = auth_username_field or "email"
                project.dast_auth_password_field = auth_password_field or "password"
                project.dast_auth_csrf_field = auth_csrf_field or None
                project.dast_auth_extra_fields = auth_extra_fields or None
                project.dast_auth_token_path = auth_token_path or "token"
                project.dast_auth_header_name = auth_header_name or "Authorization"
                project.dast_auth_header_prefix = auth_header_prefix or "Bearer "
                write_audit_log(
                    db_session, "project.dast_configured", team_id=project.team_id, project_id=project.id,
                    details=(f"DAST enabled, type={target_type}, discovery={web_discovery}, profile={profile}, "
                             f"preset={scan_preset}; auth={auth_mode if auth_enabled else 'disabled'}; target not logged"),
                )
                db_session.commit()
                flask_session.pop(dast_readiness_session_key(project_id), None)
                profile_name = "ZAP Active" if profile == "active" else "ZAP Baseline"
                if auth_detection:
                    prefix = "Đã tự chọn Login/Verify URL từ Code Scan; " if auto_auth_urls_used else ""
                    message = f"{prefix}đã tự nhận diện {auth_detection['label']} cho test account rồi bật {profile_name} DAST."
                else:
                    message = f"Đã bật {profile_name} DAST cho project."
                flash(message, "success")
            except (ScannerError, FormProbeError) as error:
                flash(str(error), "error")
        else:
            project.dast_enabled = 0
            project.dast_authorized = 0
            write_audit_log(db_session, "project.dast_disabled", team_id=project.team_id,
                            project_id=project.id, details="DAST disabled")
            db_session.commit()
            flask_session.pop(dast_readiness_session_key(project_id), None)
            flash("Đã tắt DAST.", "success")
        return redirect(url_for("overview", project_id=project_id))
