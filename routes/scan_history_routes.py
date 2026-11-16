"""Scan history control routes."""

from datetime import datetime, timezone

from flask import abort, flash, redirect, url_for
from flask_login import login_required

from models import Project, ScanRun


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
