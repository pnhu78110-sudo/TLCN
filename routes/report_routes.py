"""Report display and export routes."""

from flask import Response, abort, flash, redirect, render_template, request, url_for
from flask_login import login_required

from models import Project


def register_report_routes(
    app, session_factory, project_access_required,
    build_project_report_data, project_report_markdown, project_report_pdf,
):
    """Register report endpoints without changing public URLs."""

    def report_data_or_404(db_session, project_id):
        run_id = request.args.get("run_id", type=int)
        try:
            return build_project_report_data(db_session, project_id, "all", run_id)
        except ValueError:
            abort(404)

    def report_filename(project, data, extension):
        selected = data.get("selected_run")
        if selected:
            label = "changed" if data.get("is_incremental") else "run"
            return f"sentriai-report-project-{project.id}-{label}-{selected.display_number}.{extension}"
        return f"sentriai-report-project-{project.id}.{extension}"

    @app.route("/project/<int:project_id>/reports")
    @login_required
    @project_access_required
    def project_reports(project_id):
        db_session = session_factory()
        project = db_session.get(Project, project_id)
        if not project:
            abort(404)
        return render_template("reports.html", project=project,
                               report=report_data_or_404(db_session, project_id))

    @app.route("/project/<int:project_id>/reports/markdown")
    @login_required
    @project_access_required
    def export_project_report_markdown(project_id):
        db_session = session_factory()
        project = db_session.get(Project, project_id)
        if not project:
            abort(404)
        report = report_data_or_404(db_session, project_id)
        filename = report_filename(project, report, "md")
        return Response(
            project_report_markdown(project, report),
            content_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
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
            return redirect(url_for("project_reports", project_id=project_id))
        return Response(
            pdf_content,
            content_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{report_filename(project, report, "pdf")}"'},
        )
