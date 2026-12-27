"""Project creation and settings routes."""

import secrets

from flask import abort, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from models import (
    AIChatMessage,
    AIUsageEvent,
    AuditLog,
    DastEndpointInventory,
    Notification,
    PendingCodeChange,
    Project,
    ScanRun,
    Team,
    TeamMember,
)
from core.secrets_store import encrypt_secret
from services.ai_policy import MODES
from services.ai_preview_store import ai_policy_lock
from repository.repository_policy import RepositoryUrlError, normalize_repository_url, validate_project_name


def register_project_routes(
    app,
    session_factory,
    project_access_required,
    owner_required,
    write_audit_log,
    normalize_webhook_public_base_url,
    webhook_callback_url,
    canonical_github_repo_url,
):
    """Register project setup endpoints with the existing URL names."""

    @app.route("/project/new", methods=["GET", "POST"])
    @login_required
    def create_project():
        db_session = session_factory()
        owned_teams = (db_session.query(Team).join(TeamMember)
                       .filter(TeamMember.user_id == current_user.id, TeamMember.role == "owner").all())
        if not owned_teams:
            personal_team = Team(name=f"Không gian của {current_user.name}")
            db_session.add(personal_team)
            db_session.flush()
            db_session.add(TeamMember(team_id=personal_team.id, user_id=current_user.id, role="owner"))
            db_session.commit()
            owned_teams = [personal_team]
        if request.method == "POST":
            name = request.form.get("name", "")
            repo_url = request.form.get("repo_url", "")
            team_name = request.form.get("team_name", "").strip()
            team = next((item for item in owned_teams if item.name.casefold() == team_name.casefold()), None)
            validation_error = None
            try:
                name = validate_project_name(name)
                repo_url = normalize_repository_url(repo_url)
            except (ValueError, RepositoryUrlError) as error:
                validation_error = str(error)
            if validation_error:
                flash(validation_error, "error")
            elif not team_name:
                flash("Hãy nhập tên project, Git repository URL hợp lệ và tên team.", "error")
            else:
                if not team:
                    team = Team(name=team_name)
                    db_session.add(team)
                    db_session.flush()
                    db_session.add(TeamMember(team_id=team.id, user_id=current_user.id, role="owner"))
                project = Project(
                    team_id=team.id, name=name, repo_url=repo_url,
                    webhook_secret=secrets.token_hex(20),
                )
                db_session.add(project)
                db_session.flush()
                write_audit_log(
                    db_session, "project.created", team_id=team.id,
                    project_id=project.id, details="Project created",
                )
                db_session.commit()
                flash("Đã tạo project. Tiếp theo hãy cấu hình DAST hoặc bấm Quét ngay.", "success")
                return redirect(url_for("overview", project_id=project.id))
        layout_project = db_session.query(Project).filter(
            Project.team_id.in_([team.id for team in owned_teams])
        ).first()
        if not layout_project:
            return render_template("onboarding.html", teams=owned_teams)
        return render_template(
            "project_form.html", project=layout_project, teams=owned_teams,
            is_new=True, current_role="owner",
        )

    @app.route("/project/<int:project_id>/settings", methods=["GET", "POST"])
    @login_required
    @project_access_required
    @owner_required
    def project_settings(project_id):
        db_session = session_factory()
        project = db_session.get(Project, project_id)
        if request.method == "POST":
            name = request.form.get("name", "")
            repo_url = request.form.get("repo_url", "")
            block_severity = request.form.get("block_release_severity", project.block_release_severity or "critical")
            ai_share_mode = request.form.get("ai_share_mode", project.ai_share_mode or "minimal")
            github_token = request.form.get("github_token", "").strip()
            webhook_public_base_url = request.form.get("webhook_public_base_url", "")
            code_scan_include_paths = request.form.get("code_scan_include_paths", "").strip()
            code_scan_exclude_paths = request.form.get("code_scan_exclude_paths", "").strip()
            validation_error = None
            try:
                name = validate_project_name(name)
                repo_url = normalize_repository_url(repo_url)
            except (ValueError, RepositoryUrlError) as error:
                validation_error = str(error)
            if validation_error:
                flash(validation_error, "error")
            elif not name or not repo_url:
                flash("Tên project và Git repository URL là bắt buộc.", "error")
            elif block_severity not in {"critical", "high", "medium", "off"}:
                flash("Mức cảnh báo dashboard không hợp lệ.", "error")
            elif ai_share_mode not in MODES:
                flash("Chế độ chia sẻ AI không hợp lệ.", "error")
            elif len(code_scan_include_paths) > 1000 or len(code_scan_exclude_paths) > 1000:
                flash("Phạm vi Code Scan tối đa 1000 ký tự cho mỗi ô.", "error")
            elif any(
                part.strip().startswith(("/", "\\", ".."))
                for part in (code_scan_include_paths + "," + code_scan_exclude_paths).replace("\n", ",").split(",")
                if part.strip()
            ):
                flash("Phạm vi Code Scan chỉ nhận đường dẫn tương đối bên trong repository.", "error")
            else:
                try:
                    webhook_public_base_url = normalize_webhook_public_base_url(webhook_public_base_url)
                except ValueError as error:
                    flash(str(error), "error")
                    return render_template(
                        "project_form.html", project=project, teams=[], is_new=False,
                        webhook_callback_url=webhook_callback_url(project),
                    )
                repository_changed = (
                    canonical_github_repo_url(repo_url)
                    != canonical_github_repo_url(project.repo_url)
                )
                project.name = name
                project.repo_url = repo_url
                if repository_changed:
                    project.repository_generation = max(1, int(project.repository_generation or 1)) + 1
                    db_session.query(DastEndpointInventory).filter_by(project_id=project.id).delete(
                        synchronize_session=False
                    )
                    db_session.query(PendingCodeChange).filter(
                        PendingCodeChange.project_id == project.id,
                        PendingCodeChange.status.in_(["pending", "failed"]),
                    ).update(
                        {PendingCodeChange.status: "superseded"}, synchronize_session=False
                    )
                project.block_release_severity = block_severity
                project.code_scan_include_paths = code_scan_include_paths
                project.code_scan_exclude_paths = code_scan_exclude_paths
                if "code_scan_include_tests" in request.form:
                    project.code_scan_include_tests = int("1" in request.form.getlist("code_scan_include_tests"))
                project.webhook_public_base_url = webhook_public_base_url or None
                if github_token:
                    project.github_token_enc = encrypt_secret(github_token)
                project.webhook_enabled = 1 if request.form.get("webhook_enabled") == "1" else 0
                write_audit_log(
                    db_session, "project.settings_changed", team_id=project.team_id,
                    project_id=project.id,
                    details=("Repository URL updated; endpoint inventory reset" if repository_changed
                             else "Project settings updated"),
                )
                with ai_policy_lock:
                    db_session.refresh(project, attribute_names=["ai_share_mode", "ai_policy_revision"])
                    if project.ai_share_mode != ai_share_mode:
                        project.ai_share_mode = ai_share_mode
                        project.ai_policy_revision = int(project.ai_policy_revision or 1) + 1
                    db_session.commit()
                flash("Đã lưu cấu hình project.", "success")
                return redirect(url_for("overview", project_id=project.id))
        return render_template(
            "project_form.html", project=project, teams=[], is_new=False,
            webhook_callback_url=webhook_callback_url(project),
        )

    @app.route("/project/<int:project_id>/delete", methods=["POST"])
    @login_required
    @project_access_required
    @owner_required
    def delete_project(project_id):
        """Delete one inactive project and its project-scoped records."""
        db_session = session_factory()
        project = db_session.get(Project, project_id)
        if not project:
            abort(404)

        active_run = (db_session.query(ScanRun).filter(
            ScanRun.project_id == project.id,
            ScanRun.status.in_(("queued", "running", "stopping", "cancelling")),
        ).first())
        if active_run:
            flash("Không thể xóa dự án khi còn lượt quét đang chạy.", "error")
            return redirect(url_for("project_settings", project_id=project_id))

        team_id = project.team_id
        project_name = project.name
        # These records point to Project directly rather than through its ORM cascades.
        db_session.query(Notification).filter_by(project_id=project.id).delete(synchronize_session=False)
        db_session.query(AIChatMessage).filter_by(project_id=project.id).delete(synchronize_session=False)
        db_session.query(AIUsageEvent).filter_by(project_id=project.id).delete(synchronize_session=False)
        db_session.query(AuditLog).filter_by(project_id=project.id).delete(synchronize_session=False)
        db_session.delete(project)
        db_session.flush()
        write_audit_log(
            db_session,
            "project.deleted",
            team_id=team_id,
            details=f"Project deleted: {project_name}",
        )
        db_session.commit()
        flash("Đã xóa dự án và dữ liệu liên quan.", "success")
        return redirect(url_for("create_project"))
