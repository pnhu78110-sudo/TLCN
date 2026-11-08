"""Finding assignment, notes, feedback and notification routes."""

from datetime import datetime, timezone

from flask import abort, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from models import AIFeedback, Finding, FindingComment, FindingStatusLog, Notification, Project


def register_collaboration_routes(
    app,
    session_factory,
    project_access_required,
    editor_required,
    owner_required,
    project_assignable_members,
    write_audit_log,
    get_user_role,
):
    """Register collaboration endpoints without coupling them to app globals."""

    @app.route("/project/<int:project_id>/findings/<int:finding_id>/assign", methods=["POST"])
    @login_required
    @project_access_required
    @owner_required
    def assign_finding(project_id, finding_id):
        db_session = session_factory()
        finding = db_session.get(Finding, finding_id)
        if not finding or not finding.scan_run or finding.scan_run.project_id != project_id:
            abort(404)
        project = finding.scan_run.project
        assignee_id = request.form.get("assignee_user_id", type=int)
        valid_ids = {member.user_id for member in project_assignable_members(db_session, project)}
        if assignee_id not in valid_ids:
            flash("Chỉ có thể giao finding cho Owner hoặc Member thuộc team.", "error")
        else:
            previous_assignee_id = finding.assignee_user_id
            old_status = finding.status
            finding.assignee_user_id = assignee_id
            if finding.status == "new":
                finding.status = "in_progress"
            db_session.add(FindingStatusLog(
                finding_id=finding.id, old_status=old_status, new_status=finding.status,
                changed_by=current_user.id, note=f"Đã giao xử lý cho user_id={assignee_id}",
            ))
            write_audit_log(
                db_session, "finding.assigned", team_id=project.team_id, project_id=project.id,
                details=f"finding_id={finding.id}; assignee_user_id={assignee_id}",
            )
            if assignee_id != current_user.id and assignee_id != previous_assignee_id:
                db_session.add(Notification(
                    user_id=assignee_id, project_id=project.id, finding_id=finding.id,
                    kind="finding_assigned",
                    message=f"Bạn được giao xử lý finding: {finding.title[:240]}",
                ))
            db_session.commit()
            flash("Đã giao finding cho thành viên.", "success")
        return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))

    @app.route("/project/<int:project_id>/notifications")
    @login_required
    @project_access_required
    def project_notifications(project_id):
        db_session = session_factory()
        project = db_session.get(Project, project_id)
        notifications = (db_session.query(Notification)
                         .filter(Notification.project_id == project_id, Notification.user_id == current_user.id)
                         .order_by(Notification.is_read.asc(), Notification.created_at.desc()).limit(80).all())
        return render_template("notifications.html", project=project, notifications=notifications)

    @app.route("/project/<int:project_id>/notifications/read-all", methods=["POST"])
    @login_required
    @project_access_required
    def read_all_notifications(project_id):
        db_session = session_factory()
        notifications = db_session.query(Notification).filter(
            Notification.project_id == project_id,
            Notification.user_id == current_user.id,
            Notification.is_read == 0,
        ).all()
        for notification in notifications:
            notification.is_read = 1
            notification.read_at = datetime.now(timezone.utc)
        db_session.commit()
        return redirect(url_for("project_notifications", project_id=project_id))

    @app.route("/project/<int:project_id>/notifications/<int:notification_id>/read", methods=["POST"])
    @login_required
    @project_access_required
    def read_notification(project_id, notification_id):
        db_session = session_factory()
        notification = db_session.query(Notification).filter_by(
            id=notification_id, project_id=project_id, user_id=current_user.id,
        ).first()
        if not notification:
            abort(404)
        notification.is_read = 1
        notification.read_at = datetime.now(timezone.utc)
        db_session.commit()
        if notification.finding_id:
            return redirect(url_for("finding_detail", project_id=project_id, finding_id=notification.finding_id))
        return redirect(url_for("project_notifications", project_id=project_id))

    @app.route("/project/<int:project_id>/findings/<int:finding_id>/comment", methods=["POST"])
    @login_required
    @project_access_required
    @editor_required
    def add_finding_comment(project_id, finding_id):
        db_session = session_factory()
        finding = db_session.get(Finding, finding_id)
        if not finding or not finding.scan_run or finding.scan_run.project_id != project_id:
            abort(404)
        content = request.form.get("content", "").strip()
        if not content or len(content) > 2000:
            flash("Ghi chú phải có từ 1 đến 2000 ký tự.", "error")
        else:
            db_session.add(FindingComment(finding_id=finding.id, author_user_id=current_user.id, content=content))
            db_session.commit()
            flash("Đã lưu ghi chú xử lý.", "success")
        return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))

    @app.route("/project/<int:project_id>/findings/<int:finding_id>/ai-feedback", methods=["POST"])
    @login_required
    @project_access_required
    @editor_required
    def rate_ai_explanation(project_id, finding_id):
        db_session = session_factory()
        finding = db_session.get(Finding, finding_id)
        if not finding or not finding.scan_run or finding.scan_run.project_id != project_id:
            abort(404)
        rating = request.form.get("rating")
        if rating not in {"helpful", "not_helpful"}:
            abort(400)
        feedback = db_session.query(AIFeedback).filter_by(
            finding_id=finding.id, user_id=current_user.id,
        ).first()
        if not feedback:
            feedback = AIFeedback(finding_id=finding.id, user_id=current_user.id, rating=rating)
            db_session.add(feedback)
        else:
            feedback.rating = rating
            feedback.note = None
        db_session.commit()
        flash("Cảm ơn phản hồi của bạn về câu trả lời AI.", "success")
        return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))

    @app.route("/project/<int:project_id>/findings/<int:finding_id>/status", methods=["POST"])
    @login_required
    @project_access_required
    @editor_required
    def update_status(project_id, finding_id):
        """Apply a role-limited workflow state chosen by the user."""
        db_session = session_factory()
        finding = db_session.get(Finding, finding_id)
        if not finding or not finding.scan_run or finding.scan_run.project_id != project_id:
            abort(404)
        new_status = request.form.get("status")
        if new_status not in {"new", "in_progress", "fixed", "ignored"}:
            abort(400)
        role = get_user_role(db_session, current_user.id, project_id)
        allowed_statuses = {
            "owner": {"new", "in_progress", "fixed", "ignored"},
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
        db_session.add(FindingStatusLog(
            finding_id=finding.id, old_status=old_status, new_status=new_status,
            changed_by=current_user.id,
            note="Người dùng cập nhật thủ công qua dashboard",
        ))
        db_session.commit()
        return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))
