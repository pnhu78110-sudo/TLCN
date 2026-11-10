"""Finding list and finding-detail views."""

from flask import abort, render_template, request
from flask_login import current_user, login_required

from scanning.diff_logic import diff_latest_two_runs
from dast.dast_coverage import newly_discovered_dast_findings
from dast.dast_config import matches_current_dast_target
from models import (AIFeedback, AIExplanationVersion, Finding, FindingComment,
                    FindingStatusLog, Project, ScanRun)
from services.ai_service import scanner_guidance
from services.finding_verification import rescan_verification_state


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
        unverified_finding_count = len(findings) - len(evidence_backed_findings(findings))
        findings = evidence_backed_findings(findings)
        severity_filter = request.args.get("severity")
        if severity_filter:
            findings = [finding for finding in findings if finding.severity == severity_filter]
        change_filter = request.args.get("change")
        if change_filter not in {None, "new", "discovered"}:
            abort(400)
        comparison_states, comparison_notes = {}, []
        for run in comparison_runs:
            if not run:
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
        elif change_filter == "discovered":
            # Dashboard discovery is broader than a same-profile diff: a risk
            # first observed by Active is relevant even when Baseline cannot be
            # used as its comparable predecessor. This remains read-only.
            latest_dast_by_profile = {}
            target_dast_runs = [
                run for run in query.filter(ScanRun.scan_scope == "dast")
                .order_by(ScanRun.created_at.desc()).all()
                if (matches_current_dast_target(run, project.dast_target_url)
                    and (run.scan_profile or "legacy") in {"baseline", "active"})
            ]
            for run in target_dast_runs:
                if not is_empty_stopped_result(run):
                    latest_dast_by_profile.setdefault(run.scan_profile or "legacy", run)
            discovered_dast_ids = {
                finding.id for finding in newly_discovered_dast_findings(
                    list(latest_dast_by_profile.values()), target_dast_runs,
                    evidence_backed_findings,
                )
            }
            for finding_id in discovered_dast_ids:
                comparison_states[finding_id] = "discovered"
            findings = [
                finding for finding in findings
                if (finding.scan_run.scan_scope == "code" and comparison_states.get(finding.id) == "added")
                or (finding.scan_run.scan_scope == "dast" and finding.id in discovered_dast_ids)
            ]
        findings = sorted(findings, key=lambda finding: severity_order.get(finding.severity, 9))
        evidence_instance_count = len(findings)
        summary_finding_count = len(summary_representatives(findings))
        profile_evidence_notes = {}
        dast_findings = [finding for finding in findings if finding.scan_run.scan_scope == "dast"]
        if dast_findings:
            note_generation = latest_run.repository_generation if latest_run else project.repository_generation
            latest_profile_runs = {}
            for run in (history_query.filter(
                    ScanRun.repository_generation == note_generation,
                    ScanRun.scan_scope == "dast",
            ).order_by(ScanRun.created_at.desc()).all()):
                if (matches_current_dast_target(run, project.dast_target_url)
                        and not is_empty_stopped_result(run)):
                    latest_profile_runs.setdefault(run.scan_profile or "legacy", run)
            by_target_and_fingerprint = {}
            for profile, run in latest_profile_runs.items():
                if not run.dast_target_snapshot:
                    continue
                for candidate in evidence_backed_findings(run.findings):
                    if candidate.fingerprint:
                        by_target_and_fingerprint.setdefault(
                            (run.dast_target_snapshot, candidate.fingerprint), []
                        ).append((profile, run.display_number))
            profile_label = {"baseline": "Baseline", "active": "Active", "legacy": "DAST cũ"}
            for finding in dast_findings:
                scan_run = finding.scan_run
                if not finding.fingerprint or not scan_run.dast_target_snapshot:
                    continue
                current_profile = scan_run.scan_profile or "legacy"
                related = [
                    (profile, display_number)
                    for profile, display_number in by_target_and_fingerprint.get(
                        (scan_run.dast_target_snapshot, finding.fingerprint), []
                    ) if profile != current_profile
                ]
                if related:
                    labels = ", ".join(
                        f"{profile_label.get(profile, profile.capitalize())} #{display_number}"
                        for profile, display_number in sorted(related)
                    )
                    profile_evidence_notes[finding.id] = f"Có evidence cùng fingerprint ở {labels}"
        return render_template(
            "findings.html", project=project, findings=findings,
            severity_filter=severity_filter, scope=scope, latest_run=latest_run,
            profile_evidence_notes=profile_evidence_notes, comparison_states=comparison_states,
            comparison_notes=list(dict.fromkeys(comparison_notes)), selected_run_id=selected_run_id,
            change_filter=change_filter, unverified_finding_count=unverified_finding_count,
            evidence_instance_count=evidence_instance_count, summary_finding_count=summary_finding_count,
        )

    @app.route("/project/<int:project_id>/findings/<int:finding_id>")
    @login_required
    @project_access_required
    def finding_detail(project_id, finding_id):
        db_session = session_factory()
        finding = db_session.get(Finding, finding_id)
        if not finding or not finding.scan_run or finding.scan_run.project_id != project_id:
            abort(404)
        project = db_session.get(Project, project_id)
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
        )
