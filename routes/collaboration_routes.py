"""Finding assignment, notes, feedback and notification routes."""

from datetime import datetime, timezone
from zoneinfo import ZoneInfo

from flask import abort, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required
from sqlalchemy.orm import joinedload

from models import AIFeedback, Finding, FindingComment, FindingStatusLog, Notification, Project
from services.finding_verification import CSP_REVIEW_PREFIX, rescan_verification_state


_VN_TZ = ZoneInfo("Asia/Ho_Chi_Minh")


def _assignment_due_from_form(raw_value: str | None, raw_time: str | None = None) -> datetime:
    """Parse a due date; an omitted time means the end of the selected day."""
    value = (raw_value or "").strip()
    try:
        if "T" in value:  # Accept historic datetime-local submissions too.
            local_due = datetime.strptime(value, "%Y-%m-%dT%H:%M")
        else:
            selected_time = (raw_time or "").strip() or "23:59"
            clock = datetime.strptime(selected_time, "%H:%M")
            local_due = datetime.strptime(value, "%Y-%m-%d").replace(
                hour=clock.hour, minute=clock.minute,
            )
    except ValueError as error:
        raise ValueError("Hãy chọn ngày hạn giao việc hợp lệ.") from error
    local_due = local_due.replace(tzinfo=_VN_TZ)
    if local_due <= datetime.now(_VN_TZ):
        raise ValueError("Hạn giao việc phải ở tương lai.")
    return local_due.astimezone(timezone.utc).replace(tzinfo=None)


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

    def notify_owners(db_session, project, finding, *, kind: str, message: str, exclude_ids=()):
        """Notify every current owner without leaking scanner evidence or secrets."""
        excluded = set(exclude_ids)
        for member in project_assignable_members(db_session, project):
            if member.role == "owner" and member.user_id not in excluded:
                db_session.add(Notification(
                    user_id=member.user_id, project_id=project.id, finding_id=finding.id,
                    kind=kind, message=message[:500],
                ))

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
        members = {member.user_id: member for member in project_assignable_members(db_session, project)}
        assignment_note = request.form.get("assignment_note", "").strip()
        if len(assignment_note) > 1000:
            flash("Ghi chú giao việc tối đa 1000 ký tự.", "error")
        elif assignee_id not in members:
            flash("Chỉ có thể giao finding cho Owner hoặc Member thuộc team.", "error")
        else:
            previous_assignee_id = finding.assignee_user_id
            if previous_assignee_id and previous_assignee_id != assignee_id and not assignment_note:
                flash("Khi giao lại finding, hãy nêu lý do ngắn cho người cũ và người mới.", "error")
                return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))
            try:
                assignment_due_at = _assignment_due_from_form(
                    request.form.get("assignment_due_at"), request.form.get("assignment_due_time"),
                )
            except ValueError as error:
                flash(str(error), "error")
                return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))
            old_status = finding.status
            finding.assignee_user_id = assignee_id
            finding.assignment_due_at = assignment_due_at
            if previous_assignee_id != assignee_id or finding.status in {
                "new", "reassignment_requested", "pending_verification", "fixed", "ignored",
            }:
                finding.status = "assigned"
            assignee_name = members[assignee_id].user.name
            local_due = assignment_due_at.replace(tzinfo=timezone.utc).astimezone(_VN_TZ)
            note = f"Đã giao cho {assignee_name}; hạn giao việc {local_due.strftime('%d/%m/%Y %H:%M')}."
            if assignment_note:
                note += f" Ghi chú: {assignment_note}"
            db_session.add(FindingStatusLog(
                finding_id=finding.id, old_status=old_status, new_status=finding.status,
                changed_by=current_user.id, note=note,
            ))
            write_audit_log(
                db_session, "finding.assigned", team_id=project.team_id, project_id=project.id,
                details=f"finding_id={finding.id}; assignee_user_id={assignee_id}",
            )
            if assignee_id != current_user.id and assignee_id != previous_assignee_id:
                db_session.add(Notification(
                    user_id=assignee_id, project_id=project.id, finding_id=finding.id,
                    kind="finding_assigned",
                    message=f"Bạn được giao finding và cần nhận việc: {finding.title[:240]}",
                ))
            if previous_assignee_id and previous_assignee_id != assignee_id:
                db_session.add(Notification(
                    user_id=previous_assignee_id, project_id=project.id, finding_id=finding.id,
                    kind="finding_reassigned",
                    message=f"Finding không còn giao cho bạn: {finding.title[:240]}",
                ))
            db_session.commit()
            flash("Đã giao finding; trạng thái đang chờ người nhận xác nhận.", "success")
        return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))

    @app.route("/project/<int:project_id>/findings/<int:finding_id>/assignment/accept", methods=["POST"])
    @login_required
    @project_access_required
    @editor_required
    def accept_finding_assignment(project_id, finding_id):
        db_session = session_factory()
        finding = db_session.get(Finding, finding_id)
        if not finding or not finding.scan_run or finding.scan_run.project_id != project_id:
            abort(404)
        if finding.assignee_user_id != current_user.id or finding.status != "assigned":
            abort(403)
        old_status = finding.status
        finding.status = "in_progress"
        db_session.add(FindingStatusLog(
            finding_id=finding.id, old_status=old_status, new_status=finding.status,
            changed_by=current_user.id, note="Đã nhận xử lý finding.",
        ))
        write_audit_log(
            db_session, "finding.assignment_accepted", team_id=finding.scan_run.project.team_id,
            project_id=project_id, details=f"finding_id={finding.id}",
        )
        notify_owners(
            db_session, finding.scan_run.project, finding, kind="finding_assignment_accepted",
            message=f"{current_user.name} đã nhận xử lý: {finding.title[:240]}",
            exclude_ids={current_user.id},
        )
        db_session.commit()
        flash("Bạn đã nhận xử lý finding.", "success")
        return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))

    @app.route("/project/<int:project_id>/findings/<int:finding_id>/assignment/decline", methods=["POST"])
    @login_required
    @project_access_required
    @editor_required
    def decline_finding_assignment(project_id, finding_id):
        db_session = session_factory()
        finding = db_session.get(Finding, finding_id)
        if not finding or not finding.scan_run or finding.scan_run.project_id != project_id:
            abort(404)
        reason = request.form.get("reason", "").strip()
        if finding.assignee_user_id != current_user.id or finding.status != "assigned":
            abort(403)
        if not reason or len(reason) > 1000:
            flash("Hãy nêu lý do từ chối, tối đa 1000 ký tự.", "error")
            return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))
        old_status = finding.status
        finding.assignee_user_id = None
        finding.assignment_due_at = None
        finding.status = "new"
        db_session.add(FindingStatusLog(
            finding_id=finding.id, old_status=old_status, new_status=finding.status,
            changed_by=current_user.id, note=f"Từ chối nhận việc: {reason}",
        ))
        write_audit_log(
            db_session, "finding.assignment_declined", team_id=finding.scan_run.project.team_id,
            project_id=project_id, details=f"finding_id={finding.id}",
        )
        notify_owners(
            db_session, finding.scan_run.project, finding, kind="finding_assignment_declined",
            message=f"{current_user.name} từ chối nhận finding: {finding.title[:220]}. Lý do: {reason[:180]}",
            exclude_ids={current_user.id},
        )
        db_session.commit()
        flash("Đã gửi lý do từ chối; finding quay về hàng chờ phân công.", "success")
        return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))

    @app.route("/project/<int:project_id>/findings/<int:finding_id>/assignment/reassign-request", methods=["POST"])
    @login_required
    @project_access_required
    @editor_required
    def request_finding_reassignment(project_id, finding_id):
        db_session = session_factory()
        finding = db_session.get(Finding, finding_id)
        if not finding or not finding.scan_run or finding.scan_run.project_id != project_id:
            abort(404)
        reason = request.form.get("reason", "").strip()
        if finding.assignee_user_id != current_user.id or finding.status != "in_progress":
            abort(403)
        if not reason or len(reason) > 1000:
            flash("Hãy nêu lý do yêu cầu giao lại, tối đa 1000 ký tự.", "error")
            return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))
        old_status = finding.status
        finding.status = "reassignment_requested"
        db_session.add(FindingStatusLog(
            finding_id=finding.id, old_status=old_status, new_status=finding.status,
            changed_by=current_user.id, note=f"Yêu cầu giao lại: {reason}",
        ))
        write_audit_log(
            db_session, "finding.reassignment_requested", team_id=finding.scan_run.project.team_id,
            project_id=project_id, details=f"finding_id={finding.id}",
        )
        notify_owners(
            db_session, finding.scan_run.project, finding, kind="finding_reassignment_requested",
            message=f"{current_user.name} yêu cầu giao lại finding: {finding.title[:220]}. Lý do: {reason[:180]}",
            exclude_ids={current_user.id},
        )
        db_session.commit()
        flash("Đã gửi yêu cầu giao lại; Owner sẽ quyết định bước tiếp theo.", "success")
        return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))

    @app.route("/project/<int:project_id>/findings/<int:finding_id>/submit-verification", methods=["POST"])
    @login_required
    @project_access_required
    @editor_required
    def submit_finding_verification(project_id, finding_id):
        db_session = session_factory()
        finding = db_session.get(Finding, finding_id)
        if not finding or not finding.scan_run or finding.scan_run.project_id != project_id:
            abort(404)
        note = request.form.get("verification_note", "").strip()
        if finding.assignee_user_id != current_user.id or finding.status != "in_progress":
            abort(403)
        if not note or len(note) > 2000:
            flash("Hãy ghi kết quả sửa/test để Owner xác minh, tối đa 2000 ký tự.", "error")
            return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))
        old_status = finding.status
        finding.status = "pending_verification"
        db_session.add(FindingComment(
            finding_id=finding.id, author_user_id=current_user.id,
            content=f"Đề nghị xác minh: {note}",
        ))
        db_session.add(FindingStatusLog(
            finding_id=finding.id, old_status=old_status, new_status=finding.status,
            changed_by=current_user.id, note="Đã gửi kết quả xử lý để Owner xác minh.",
        ))
        write_audit_log(
            db_session, "finding.verification_submitted", team_id=finding.scan_run.project.team_id,
            project_id=project_id, details=f"finding_id={finding.id}",
        )
        notify_owners(
            db_session, finding.scan_run.project, finding, kind="finding_verification_requested",
            message=f"{current_user.name} gửi finding chờ xác minh: {finding.title[:240]}",
            exclude_ids={current_user.id},
        )
        db_session.commit()
        flash("Đã chuyển finding sang chờ Owner xác minh.", "success")
        return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))

    @app.route("/project/<int:project_id>/notifications")
    @login_required
    @project_access_required
    def project_notifications(project_id):
        db_session = session_factory()
        project = db_session.get(Project, project_id)
        notifications = (db_session.query(Notification)
                         .options(joinedload(Notification.finding).joinedload(Finding.scan_run))
                         .filter_by(project_id=project_id, user_id=current_user.id)
                         .order_by(Notification.is_read.asc(), Notification.created_at.desc()).limit(80).all())
        return render_template("notifications.html", project=project, notifications=notifications)

    @app.route("/project/<int:project_id>/notifications/read-all", methods=["POST"])
    @login_required
    @project_access_required
    def read_all_notifications(project_id):
        db_session = session_factory()
        notifications = db_session.query(Notification).filter_by(
            project_id=project_id, user_id=current_user.id, is_read=0,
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
            members = project_assignable_members(db_session, finding.scan_run.project)
            recipient_ids = {member.user_id for member in members if member.role == "owner"}
            recipient_ids.update(member.user_id for member in members if member.user_id == finding.assignee_user_id)
            recipient_ids.discard(current_user.id)
            for user_id in recipient_ids:
                notification = db_session.query(Notification).filter_by(
                    user_id=user_id, project_id=project_id, finding_id=finding.id,
                    kind="finding_comment", is_read=0,
                ).first()
                if not notification:
                    notification = Notification(user_id=user_id, project_id=project_id,
                                                finding_id=finding.id, kind="finding_comment")
                    db_session.add(notification)
                notification.message = f"{current_user.name} vừa trao đổi về finding: {finding.title[:240]}"
                notification.created_at = datetime.now(timezone.utc)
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
        """Apply only owner-controlled workflow decisions with an explanation."""
        db_session = session_factory()
        finding = db_session.get(Finding, finding_id)
        if not finding or not finding.scan_run or finding.scan_run.project_id != project_id:
            abort(404)
        new_status = request.form.get("status")
        if new_status not in {"new", "in_progress", "fixed", "ignored"}:
            abort(400)
        role = get_user_role(db_session, current_user.id, project_id)
        if role != "owner":
            abort(403)
        reason = request.form.get("reason", "").strip()
        if not reason or len(reason) > 2000:
            flash("Hãy nêu lý do/quyết định xác minh, tối đa 2000 ký tự.", "error")
            return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))
        old_status = finding.status
        if new_status == "fixed":
            if old_status != "pending_verification":
                flash("Chỉ xác minh đã sửa sau khi người được giao gửi kết quả xử lý.", "error")
                return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))
            verification = rescan_verification_state(db_session, finding)
            if verification["state"] == "still_present":
                finding.status = "in_progress"
                db_session.add(FindingStatusLog(
                    finding_id=finding.id, old_status=old_status, new_status="in_progress",
                    changed_by=current_user.id,
                    note="Không xác minh đã sửa: lượt quét lại vẫn ghi nhận finding.",
                    verification_run_id=verification["run"].id,
                ))
                write_audit_log(
                    db_session, "finding.rescan_still_present", team_id=finding.scan_run.project.team_id,
                    project_id=project_id, details=f"finding_id={finding.id}; run_id={verification['run'].id}",
                )
                if finding.assignee_user_id and finding.assignee_user_id != current_user.id:
                    db_session.add(Notification(
                        user_id=finding.assignee_user_id, project_id=project_id, finding_id=finding.id,
                        kind="finding_rescan_still_present",
                        message=f"Lượt quét lại vẫn thấy finding, cần xử lý tiếp: {finding.title[:240]}",
                    ))
                db_session.commit()
                flash(verification["message"], "error")
                return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))
            if verification.get("csp_review"):
                if (request.form.get("csp_review_run") != str(verification["run"].id)
                        or request.form.get("csp_review_confirm") != "1"):
                    flash("Hãy xem lại lượt quét, cấu hình chung và header CSP trên phản hồi 2xx.", "error")
                    return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))
            elif not verification["can_verify"]:
                flash(verification["message"], "error")
                return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))
        if new_status == "in_progress" and (
            old_status != "pending_verification" or not finding.assignee_user_id
        ):
            flash("Chỉ có thể yêu cầu xử lý lại finding đang chờ xác minh.", "error")
            return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))
        if new_status == "new" and old_status not in {"fixed", "ignored", "reassignment_requested"}:
            flash("Finding này đang có luồng xử lý; hãy dùng giao lại hoặc yêu cầu giao lại.", "error")
            return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))

        previous_assignee_id = finding.assignee_user_id
        if new_status in {"new", "ignored"}:
            finding.assignee_user_id = None
            finding.assignment_due_at = None
        finding.status = new_status
        decision = {
            "in_progress": f"Owner yêu cầu xử lý lại: {reason}",
            "fixed": f"Owner đã xác minh đã sửa: {reason}",
            "ignored": f"Owner bỏ qua có lý do: {reason}",
            "new": f"Owner mở lại hàng chờ phân công: {reason}",
        }[new_status]
        if new_status == "fixed" and verification.get("csp_review"):
            review = verification["csp_review"]
            decision = (f"{CSP_REVIEW_PREFIX}. Đã kiểm tra header 2xx riêng. "
                        f"Còn {review['unmatched']}/{review['total']} vị trí chưa đối chiếu đủ. {reason}")
        db_session.add(FindingStatusLog(
            finding_id=finding.id, old_status=old_status, new_status=new_status,
            changed_by=current_user.id,
            note=decision, verification_run_id=verification["run"].id if new_status == "fixed" else None,
        ))
        write_audit_log(
            db_session, f"finding.{new_status}", team_id=finding.scan_run.project.team_id,
            project_id=project_id, details=f"finding_id={finding.id}",
        )
        if previous_assignee_id and previous_assignee_id != current_user.id:
            db_session.add(Notification(
                user_id=previous_assignee_id, project_id=project_id, finding_id=finding.id,
                kind=f"finding_{new_status}",
                message={
                    "in_progress": f"Owner yêu cầu bạn xử lý lại finding: {finding.title[:240]}",
                    "fixed": f"Owner đã xác minh finding đã sửa: {finding.title[:240]}",
                    "ignored": f"Owner đã bỏ qua finding có lý do: {finding.title[:240]}",
                    "new": f"Finding được đưa về chờ phân công: {finding.title[:240]}",
                }[new_status],
            ))
        db_session.commit()
        flash("Đã cập nhật workflow finding.", "success")
        return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))
