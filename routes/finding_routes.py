"""Finding list and finding-detail views."""

from flask import abort, jsonify, render_template, request
from flask_login import current_user, login_required

from scanning.diff_logic import diff_latest_two_runs
from dast.dast_config import matches_current_dast_target
from models import (AIFeedback, AIExplanationVersion, Finding, FindingComment,
                    FindingStatusLog, Project, ScanRun)
from services.ai_service import scanner_guidance
from services.finding_verification import rescan_verification_state
from scanning.severity_evidence import finding_admission_evidence, scanner_evidence_receipt


def register_finding_routes(
    app,
    session_factory,
    project_access_required,
    restore_auto_closed_findings,
    assign_project_scan_numbers,
    is_empty_stopped_result,
    evidence_backed_findings,
    summary_representatives,
    severity_order,
    manual_fixed_reappearance,
    reappearance_assistant_question,
    ai_quality_stats,
    ai_remediation_view,
    dast_origin_aggregation,
    project_assignable_members,
    is_sla_overdue,
):
    """Register evidence-backed finding pages with injected shared helpers."""

    @app.route("/project/<int:project_id>/findings")
    @login_required
    @project_access_required
    def findings_list(project_id):
        db_session = session_factory()
        project = db_session.get(Project, project_id)
        if not project:
            abort(404)
        restore_auto_closed_findings(db_session, project_id)
        assign_project_scan_numbers(db_session, project_id)
        scope = request.args.get("scope", "code")
        if scope not in {"code", "dast", "all"}:
            abort(400)
        history_query = db_session.query(ScanRun).filter(
            ScanRun.project_id == project_id,
            ScanRun.status.in_(["completed", "partial", "stopped"]),
        )
        query = history_query.filter(ScanRun.repository_generation == project.repository_generation)
        selected_run_id = request.args.get("run_id", type=int)
        comparison_runs = []
        if selected_run_id:
            latest_run = history_query.filter(ScanRun.id == selected_run_id).first()
            if not latest_run:
                abort(404)
            scope = latest_run.scan_scope
            findings = list(latest_run.findings)
            comparison_runs = [latest_run]
        elif scope == "all":
            code_candidates = (query.filter(ScanRun.scan_scope == "code", ScanRun.scan_mode == "full")
                               .order_by(ScanRun.created_at.desc()).all())
            latest_code = next((run for run in code_candidates if not is_empty_stopped_result(run)),
                               code_candidates[0] if code_candidates else None)
            dast_by_profile = {}
            for run in (query.filter(ScanRun.scan_scope == "dast")
                        .order_by(ScanRun.created_at.desc()).all()):
                if (matches_current_dast_target(run, project.dast_target_url)
                        and not is_empty_stopped_result(run)):
                    dast_by_profile.setdefault(run.scan_profile or "legacy", run)
            latest_dast_runs = list(dast_by_profile.values())
            latest_run = max((run for run in [latest_code, *latest_dast_runs] if run),
                             key=lambda run: run.created_at, default=None)
            comparison_runs = [run for run in [latest_code, *latest_dast_runs] if run]
            findings = [finding for run in comparison_runs for finding in run.findings]
        else:
            candidates_query = query.filter(ScanRun.scan_scope == scope)
            if scope == "code":
                candidates_query = candidates_query.filter(ScanRun.scan_mode == "full")
            candidates = candidates_query.order_by(ScanRun.created_at.desc()).all()
            if scope == "dast":
                candidates = [
                    run for run in candidates
                    if matches_current_dast_target(run, project.dast_target_url)
                ]
            latest_run = next((run for run in candidates if not is_empty_stopped_result(run)),
                              candidates[0] if candidates else None)
            findings = list(latest_run.findings) if latest_run else []
            comparison_runs = [latest_run] if latest_run else []
        # Audit the records before UI filtering. Only reproducible scanner
        # evidence is allowed into aggregate views, reports, and AI context.
        candidate_findings = list(findings)
        verified_findings = evidence_backed_findings(candidate_findings)
        unverified_finding_count = len(candidate_findings) - len(verified_findings)
        findings = verified_findings
        severity_filter = request.args.get("severity")
        if severity_filter:
            findings = [finding for finding in findings if finding.severity == severity_filter]
        change_filter = request.args.get("change")
        if change_filter not in {None, "new"}:
            abort(400)
        comparison_states, comparison_notes = {}, []
        # In the combined inbox, "new" is tied to the most recent DAST run,
        # not to a separate older Baseline stream.
        latest_dast_for_new = max(
            (run for run in comparison_runs if run and run.scan_scope == "dast"),
            key=lambda run: run.created_at,
            default=None,
        )
        for run in comparison_runs:
            if not run:
                continue
            if (change_filter == "new" and scope == "all" and run.scan_scope == "dast"
                    and latest_dast_for_new and run.id != latest_dast_for_new.id):
                continue
            if run.scan_scope == "code" and run.scan_mode == "changed":
                comparison_notes.append(
                    f"Lượt #{run.display_number} chỉ quét phần thay đổi; không gán nhãn new/fixed cho toàn bộ repository."
                )
                continue
            stream_query = history_query.filter(
                ScanRun.repository_generation == run.repository_generation,
                ScanRun.scan_scope == run.scan_scope,
            )
            if run.scan_scope == "code":
                stream_query = stream_query.filter(ScanRun.scan_mode == "full")
            if run.scan_scope == "dast" and run.scan_profile and run.scan_profile != "legacy":
                stream_query = stream_query.filter(ScanRun.scan_profile == run.scan_profile)
            latest_stream_run = stream_query.order_by(ScanRun.created_at.desc()).first()
            if latest_stream_run is None or latest_stream_run.id != run.id:
                comparison_notes.append(
                    f"Lượt #{run.display_number} là dữ liệu lịch sử; không gắn nhãn thay đổi theo lượt mới hơn."
                )
                continue
            if run.scan_scope == "dast" and (run.scan_profile or "legacy") == "legacy":
                comparison_notes.append(f"DAST lượt #{run.display_number} không có profile cũ đáng tin cậy để đối chiếu.")
                continue
            diff = diff_latest_two_runs(db_session, project_id, run.scan_scope, run.scan_profile)
            state = diff.get("comparison_status")
            if state == "comparable":
                comparison_states.update({finding.id: "added" for finding in diff.get("new", [])})
                comparison_states.update({finding.id: "existing" for finding in diff.get("unchanged", [])})
            elif state == "first_completed_run":
                label = "DAST" if run.scan_scope == "dast" else "Code Scan"
                comparison_notes.append(
                    f"{label} lượt #{run.display_number} là lượt đầu tiên; chưa có lượt hoàn tất trước đó để xác định phát hiện thêm."
                )
            elif state == "incomplete":
                comparison_notes.append(
                    f"Lượt #{run.display_number} chưa hoàn tất; chỉ hiển thị evidence, không kết luận thay đổi so với lượt trước."
                )
            else:
                comparison_notes.append(
                    f"Cấu hình của lượt #{run.display_number} khác lượt trước; không so sánh phát hiện thêm/fixed."
                )
        if change_filter == "new":
            findings = [finding for finding in findings if comparison_states.get(finding.id) == "added"]
        findings = sorted(findings, key=lambda finding: severity_order.get(finding.severity, 9))
        evidence_instance_count = len(findings)
        summary_finding_count = len(summary_representatives(findings))
        return render_template(
            "findings.html", project=project, findings=findings,
            severity_filter=severity_filter, scope=scope, latest_run=latest_run,
            comparison_notes=list(dict.fromkeys(comparison_notes)), selected_run_id=selected_run_id,
            change_filter=change_filter, unverified_finding_count=unverified_finding_count,
            evidence_instance_count=evidence_instance_count, summary_finding_count=summary_finding_count,
        )

    @app.route("/project/<int:project_id>/findings/<int:finding_id>/evidence-receipt")
    @login_required
    @project_access_required
    def finding_evidence_receipt(project_id, finding_id):
        """Expose a redacted, machine-readable receipt for one stored result."""
        db_session = session_factory()
        finding = db_session.get(Finding, finding_id)
        if not finding or not finding.scan_run or finding.scan_run.project_id != project_id:
            abort(404)
        receipt = scanner_evidence_receipt(finding)
        run = finding.scan_run
        tool_run = next((item for item in run.tool_runs if item.tool == finding.tool), None)
        receipt["finding"] = {
            "id": finding.id,
            "title": finding.title,
            "location": {
                "path": finding.file_path,
                "line": finding.line_number,
            },
        }
        receipt["scan_run"] = {
            "display_number": run.display_number,
            "scope": run.scan_scope,
            "profile": run.scan_profile if run.scan_scope == "dast" else None,
            "status": run.status,
            "finished_at": run.finished_at.isoformat() if run.finished_at else None,
        }
        receipt["tool_execution"] = {
            "status": tool_run.status if tool_run else "legacy_not_recorded",
            "started_at": tool_run.started_at.isoformat() if tool_run and tool_run.started_at else None,
            "finished_at": tool_run.finished_at.isoformat() if tool_run and tool_run.finished_at else None,
        }
        return jsonify(receipt)

    @app.route("/project/<int:project_id>/findings/<int:finding_id>")
    @login_required
    @project_access_required
    def finding_detail(project_id, finding_id):
        db_session = session_factory()
        finding = db_session.get(Finding, finding_id)
        if not finding or not finding.scan_run or finding.scan_run.project_id != project_id:
            abort(404)
        project = db_session.get(Project, project_id)
        admission = finding_admission_evidence(
            finding,
            current_repository_generation=project.repository_generation,
            current_dast_target=project.dast_target_url,
        )
        assign_project_scan_numbers(db_session, project_id)
        reappearance = manual_fixed_reappearance(db_session, finding)
        if reappearance:
            reappearance["assistant_question"] = reappearance_assistant_question(finding, reappearance)
        verification_state = (
            rescan_verification_state(db_session, finding)
            if finding.status == "pending_verification" else None
        )
        logs = (db_session.query(FindingStatusLog).filter_by(finding_id=finding_id)
                .order_by(FindingStatusLog.changed_at.desc()).all())
        comments = (db_session.query(FindingComment).filter_by(finding_id=finding.id)
                    .order_by(FindingComment.created_at.asc()).all())
        feedback = db_session.query(AIFeedback).filter_by(
            finding_id=finding.id, user_id=current_user.id,
        ).first()
        ai_versions = (db_session.query(AIExplanationVersion).filter_by(finding_id=finding.id)
                       .order_by(AIExplanationVersion.created_at.desc()).limit(8).all())
        quick_version = next((version for version in ai_versions if version.mode == "quick"), None)
        detail_version = next((version for version in ai_versions if version.mode == "detail"), None)
        if detail_version is None:
            detail_version = next((version for version in ai_versions if version.mode == "analysis"), None)
        ai_remediations = {
            "quick": ai_remediation_view(finding, quick_version),
            "detail": ai_remediation_view(
                finding, detail_version,
                fallback_response=(finding.ai_explanation or "") if detail_version is None else "",
            ),
        }
        related_dast_profiles = []
        if (finding.scan_run.scan_scope == "dast" and finding.fingerprint and
                finding.scan_run.dast_target_snapshot):
            latest_by_profile = {}
            current_generation_runs = (db_session.query(ScanRun)
                                       .filter(ScanRun.project_id == project_id,
                                               ScanRun.repository_generation == finding.scan_run.repository_generation,
                                               ScanRun.scan_scope == "dast",
                                               ScanRun.dast_target_snapshot == finding.scan_run.dast_target_snapshot,
                                               ScanRun.status.in_(["completed", "partial", "stopped"]))
                                       .order_by(ScanRun.created_at.desc()).all())
            for candidate in current_generation_runs:
                if not is_empty_stopped_result(candidate):
                    latest_by_profile.setdefault(candidate.scan_profile or "legacy", candidate)
            current_profile = finding.scan_run.scan_profile or "legacy"
            profile_label = {"baseline": "Baseline", "active": "Active", "legacy": "DAST cũ"}
            related_dast_profiles = [
                f"{profile_label.get(profile, profile.capitalize())} #{candidate.display_number}"
                for profile, candidate in latest_by_profile.items()
                if profile != current_profile and any(
                    item.fingerprint == finding.fingerprint
                    for item in evidence_backed_findings(candidate.findings)
                )
            ]
        return render_template(
            "finding_detail.html", project=project, finding=finding, logs=logs,
            comments=comments, assignable_members=project_assignable_members(db_session, project),
            my_ai_feedback=feedback, is_sla_overdue=is_sla_overdue(finding),
            related_dast_profiles=related_dast_profiles, scanner_guidance=scanner_guidance(finding),
            ai_versions=ai_versions, ai_remediations=ai_remediations,
            ai_quality_stats=ai_quality_stats(db_session, project_id), reappearance=reappearance,
            dast_aggregation=dast_origin_aggregation(finding), verification_state=verification_state,
            admission=admission,
        )
