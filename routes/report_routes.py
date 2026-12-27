"""Report display and export routes."""

from datetime import datetime
import re
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

from flask import Response, abort, flash, redirect, render_template, request, url_for
from flask_login import login_required

from models import Project
from repository.repository_policy import repository_url_for_display


_VIETNAM_TZ = ZoneInfo("Asia/Ho_Chi_Minh")


def _report_filename(project, data, extension):
    display_url = repository_url_for_display(project.repo_url)
    path = display_url.partition(":")[2] if display_url.startswith("git@") else urlsplit(display_url).path
    _, slash, repository = path.rstrip("/").rpartition("/")
    if repository.lower().endswith(".git"):
        repository = repository[:-4]
    if not slash or repository in {".", ".."} or not re.fullmatch(r"[A-Za-z0-9._~-]{1,150}", repository):
        repository = f"project-{project.id}"

    exported_on = datetime.now(_VIETNAM_TZ).strftime("%d-%m-%Y")
    name = f"SentriAI_Report_{repository}_{exported_on}"
    selected = data.get("selected_run")
    if selected:
        if selected.scan_scope == "code":
            profile = "Code-Changed" if data.get("is_incremental") else "Code"
        else:
            profile = {"baseline": "Baseline", "active": "Active"}.get(selected.scan_profile, "Legacy")
        name += f"_{profile}_{selected.display_number}"
    return f"{name}.{extension}"


def register_report_routes(
    app, session_factory, project_access_required,
    build_project_report_data, project_report_markdown, project_report_pdf, project_report_docx,
):
    """Register report endpoints without changing public URLs."""

    def report_data_or_404(db_session, project_id, *, preview=False):
        raw_run_id = request.args.get("run_id")
        if raw_run_id is None or raw_run_id == "":
            run_id = None
        else:
            try:
                run_id = int(raw_run_id)
            except (TypeError, ValueError):
                abort(400)
            if run_id < 1:
                abort(400)
        try:
            return build_project_report_data(db_session, project_id, "all", run_id, preview=preview)
        except ValueError:
            abort(404)

    @app.route("/project/<int:project_id>/reports")
    @login_required
    @project_access_required
    def project_reports(project_id):
        db_session = session_factory()
        project = db_session.get(Project, project_id)
        if not project:
            abort(404)
        return render_template("reports.html", project=project,
                               report=report_data_or_404(db_session, project_id, preview=True))

    @app.route("/project/<int:project_id>/reports/markdown")
    @login_required
    @project_access_required
    def export_project_report_markdown(project_id):
        db_session = session_factory()
        project = db_session.get(Project, project_id)
        if not project:
            abort(404)
        report = report_data_or_404(db_session, project_id)
        return Response(
            project_report_markdown(project, report),
            content_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{_report_filename(project, report, "md")}"'},
        )

    @app.route("/project/<int:project_id>/reports/pdf")
    @login_required
    @project_access_required
    def export_project_report_pdf(project_id):
        db_session = session_factory()
        project = db_session.get(Project, project_id)
        if not project:
            abort(404)
        report = report_data_or_404(db_session, project_id)
        try:
            pdf_content = project_report_pdf(project, report)
        except RuntimeError as error:
            flash(str(error), "error")
            return redirect(url_for("project_reports", project_id=project_id,
                                    run_id=report["selected_run"].id if report["selected_run"] else None))
        return Response(
            pdf_content,
            content_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{_report_filename(project, report, "pdf")}"'},
        )

    @app.route("/project/<int:project_id>/reports/docx")
    @login_required
    @project_access_required
    def export_project_report_docx(project_id):
        db_session = session_factory()
        project = db_session.get(Project, project_id)
        if not project:
            abort(404)
        report = report_data_or_404(db_session, project_id)
        return Response(
            project_report_docx(project, report),
            content_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            headers={"Content-Disposition": f'attachment; filename="{_report_filename(project, report, "docx")}"'},
        )
