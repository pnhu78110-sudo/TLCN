"""Project creation and settings routes."""

import secrets
from datetime import datetime, timedelta, timezone

from flask import abort, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from models import (
    AIChatMessage,
    AIUsageEvent,
    AuditLog,
    DastEndpointInventory,
    Finding,
    Notification,
    Project,
    ScanRun,
    Team,
    TeamMember,
)
from core.secrets_store import encrypt_secret


def _refresh_open_finding_sla_deadlines(session, project: Project) -> int:
    """Apply the project's current SLA policy to unresolved findings."""
    hours_by_severity = {
        "critical": project.sla_critical_hours,
        "high": project.sla_high_hours,
        "medium": project.sla_medium_hours,
    }
    updated = 0
    findings = (session.query(Finding).join(ScanRun)
                .filter(
                    ScanRun.project_id == project.id,
                    Finding.status.notin_(("fixed", "ignored")),
                ).all())
    for finding in findings:
        hours = hours_by_severity.get(finding.severity)
        if not hours:
            continue
        detected_at = finding.created_at or datetime.now(timezone.utc)
        if detected_at.tzinfo is None:
            detected_at = detected_at.replace(tzinfo=timezone.utc)
        due_at = detected_at + timedelta(hours=hours)
        previous_due = finding.due_at
        if previous_due and previous_due.tzinfo is None:
            previous_due = previous_due.replace(tzinfo=timezone.utc)
        if previous_due != due_at:
            finding.due_at = due_at
            updated += 1
    return updated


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
            name = request.form.get("name", "").strip()
            repo_url = request.form.get("repo_url", "").strip()
            team_name = request.form.get("team_name", "").strip()
            team = next((item for item in owned_teams if item.name.casefold() == team_name.casefold()), None)
            if not name or not repo_url.startswith(("https://", "git@")) or not team_name:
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
            name = request.form.get("name", "").strip()
            repo_url = request.form.get("repo_url", "").strip()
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
                flash("SLA phải là số giờ dương và mức cảnh báo dashboard phải hợp lệ.", "error")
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
                refreshed_deadlines = _refresh_open_finding_sla_deadlines(db_session, project)
                write_audit_log(
                    db_session, "project.settings_changed", team_id=project.team_id,
                    project_id=project.id,
                    details=("Repository URL updated; endpoint inventory reset" if repository_changed
                             else "Project settings updated")
                    + f"; SLA deadlines refreshed for {refreshed_deadlines} unresolved findings",
                )
                db_session.commit()
                if refreshed_deadlines:
                    flash(
                        f"Đã lưu cấu hình và cập nhật hạn SLA cho {refreshed_deadlines} finding chưa xử lý.",
                        "success",
                    )
                else:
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
