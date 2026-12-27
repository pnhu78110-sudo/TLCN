"""Scan history control routes."""

from datetime import datetime, timezone

from flask import abort, flash, redirect, url_for
from flask_login import current_user, login_required
from sqlalchemy import select

from models import Finding, FindingStatusLog, Notification, PendingCodeChange, Project, ScanRun


def _detach_scan_references(db_session, project_id, run_id=None):
    runs = select(ScanRun.id).where(ScanRun.project_id == project_id)
    if run_id is not None:
        runs = runs.where(ScanRun.id == run_id)
    findings = select(Finding.id).where(Finding.scan_run_id.in_(runs))
    affected = (db_session.query(Finding).join(ScanRun).join(
        FindingStatusLog, FindingStatusLog.finding_id == Finding.id,
    ).filter(
        ScanRun.project_id == project_id, Finding.status == "fixed",
        ~Finding.scan_run_id.in_(runs), FindingStatusLog.verification_run_id.in_(runs),
        FindingStatusLog.new_status == "fixed",
    ).distinct().all())
    for finding in affected:
        latest_fix = (db_session.query(FindingStatusLog)
                      .filter_by(finding_id=finding.id, new_status="fixed")
                      .order_by(FindingStatusLog.changed_at.desc(), FindingStatusLog.id.desc()).first())
        if latest_fix and latest_fix.verification_run_id == run_id:
            finding.status = "pending_verification"
            db_session.add(FindingStatusLog(
                finding_id=finding.id, old_status="fixed", new_status="pending_verification",
                changed_by=current_user.id, note="Lượt quét dùng để xác minh đã bị xóa.",
            ))
    db_session.query(FindingStatusLog).filter(FindingStatusLog.verification_run_id.in_(runs)).update(
        {FindingStatusLog.verification_run_id: None}, synchronize_session=False,
    )
    db_session.query(Notification).filter(Notification.finding_id.in_(findings)).update(
        {Notification.finding_id: None}, synchronize_session=False,
    )
    db_session.query(PendingCodeChange).filter(
        PendingCodeChange.project_id == project_id, PendingCodeChange.scan_run_id.in_(runs),
    ).update({PendingCodeChange.scan_run_id: None}, synchronize_session=False)


def register_scan_history_routes(
    app,
    session_factory,
    project_access_required,
    editor_required,
    owner_required,
    rebuild_endpoint_inventory,
    write_audit_log,
):
    """Register stop, cancel and deletion endpoints for scan history."""

    def release_unstarted_push(db_session, run):
        if run.scan_scope == "code":
            db_session.query(PendingCodeChange).filter_by(
                project_id=run.project_id, scan_run_id=run.id, status="scanning",
            ).update({PendingCodeChange.status: "failed",
                      PendingCodeChange.reviewed_at: datetime.now(timezone.utc)}, synchronize_session=False)

    @app.route("/project/<int:project_id>/scan-runs/<int:run_id>/stop", methods=["POST"])
    @login_required
    @project_access_required
    @editor_required
    def stop_scan_run(project_id, run_id):
        """Request a cooperative stop without deleting scan evidence."""
        db_session = session_factory()
        run = db_session.query(ScanRun).filter_by(id=run_id, project_id=project_id).first()
        if not run:
            abort(404)
        queued = (db_session.query(ScanRun).filter_by(id=run_id, project_id=project_id, status="queued")
                  .update({ScanRun.status: "stopped", ScanRun.finished_at: datetime.now(timezone.utc),
                           ScanRun.error_message: "Đã dừng khi đang chờ; các công cụ chưa chạy."}, synchronize_session=False))
        running = 0 if queued else (db_session.query(ScanRun).filter_by(id=run_id, project_id=project_id, status="running")
                   .update({ScanRun.status: "stopping"}, synchronize_session=False))
        if queued:
            release_unstarted_push(db_session, run)
        if queued or running:
            write_audit_log(db_session, "scan.stop_requested", team_id=run.project.team_id,
                            project_id=project_id,
                            details=f"Stop requested for scan run {run_id}")
        db_session.commit()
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
        """Cancel work and discard its pending results, retaining history."""
        db_session = session_factory()
        run = db_session.query(ScanRun).filter_by(id=run_id, project_id=project_id).first()
        if not run:
            abort(404)
        queued = (db_session.query(ScanRun).filter_by(id=run_id, project_id=project_id, status="queued")
                  .update({ScanRun.status: "cancelled", ScanRun.finished_at: datetime.now(timezone.utc),
                           ScanRun.error_message: "Đã hủy khi đang chờ; không có kết quả được lưu."}, synchronize_session=False))
        running = 0 if queued else (db_session.query(ScanRun).filter_by(id=run_id, project_id=project_id, status="running")
                   .update({ScanRun.status: "cancelling"}, synchronize_session=False))
        if queued:
            release_unstarted_push(db_session, run)
        if queued or running:
            write_audit_log(db_session, "scan.cancel_requested", team_id=run.project.team_id,
                            project_id=project_id,
                            details=f"Cancel requested for scan run {run_id}")
        db_session.commit()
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
        """Delete one completed scan and its dependent results."""
        db_session = session_factory()
        run = db_session.query(ScanRun).filter_by(id=run_id, project_id=project_id).first()
        if not run:
            abort(404)
        if run.status in {"queued", "running", "stopping", "cancelling"}:
            flash("Không thể xóa lần quét đang chạy. Hãy chờ job hoàn tất hoặc thất bại.", "error")
            return redirect(url_for("overview", project_id=project_id))
        project = run.project
        _detach_scan_references(db_session, project_id, run_id)
        db_session.delete(run)
        # Inventory is derived crawl guidance, not a second copy of history.
        # Flush first so the reconstruction cannot read the run being deleted.
        db_session.flush()
        inventory = rebuild_endpoint_inventory(db_session, project, excluded_run_ids=(run_id,))
        write_audit_log(
            db_session, "scan.deleted", team_id=project.team_id, project_id=project_id,
            details=(f"Deleted scan run {run_id}; dependent findings removed; "
                     f"endpoint inventory rebuilt from remaining scans ({inventory['total']} endpoints)"),
        )
        db_session.commit()
        flash("Đã xóa lần quét và các finding thuộc lần quét này. Endpoint inventory đã được dựng lại từ các lượt còn lại.", "success")
        return redirect(url_for("overview", project_id=project_id))

    @app.route("/project/<int:project_id>/scan-history/delete", methods=["POST"])
    @login_required
    @project_access_required
    @owner_required
    def delete_scan_history(project_id):
        """Delete inactive scan history and remove all derived endpoint guidance."""
        db_session = session_factory()
        project = db_session.get(Project, project_id)
        if not project:
            abort(404)
        runs = db_session.query(ScanRun).filter_by(project_id=project_id).all()
        if any(run.status in {"queued", "running", "stopping", "cancelling"} for run in runs):
            flash("Không thể xóa toàn bộ lịch sử khi vẫn còn job đang chạy.", "error")
            return redirect(url_for("overview", project_id=project_id))
        _detach_scan_references(db_session, project_id)
        for run in runs:
            db_session.delete(run)
        db_session.flush()
        inventory = rebuild_endpoint_inventory(
            db_session, project, excluded_run_ids=tuple(run.id for run in runs),
        )
        write_audit_log(db_session, "scan.history_deleted", team_id=project.team_id,
                        project_id=project_id,
                        details=(f"Deleted {len(runs)} inactive scan runs; endpoint inventory rebuilt "
                                 f"from remaining scans ({inventory['total']} endpoints)"))
        db_session.commit()
        flash(
            f"Đã xóa toàn bộ {len(runs)} lần quét của project và xóa endpoint inventory dẫn đường của lịch sử đó.",
            "success",
        )
        return redirect(url_for("overview", project_id=project_id))
