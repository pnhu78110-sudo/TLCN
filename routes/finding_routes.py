"""Finding list and finding-detail views."""

import re

from flask import abort, jsonify, render_template, request
from flask_login import current_user, login_required
from sqlalchemy.orm import load_only

from core.csrf_redaction import redact_csrf_data
from scanning.diff_logic import diff_latest_two_runs
from services.ai_reviews import review_views, CRITERIA, latest_answer
from models import (AIFeedback, AIExplanationVersion, Finding, FindingComment,
                    FindingStatusLog, Project, ScanRun)
from services.ai_service import scanner_guidance
from services.finding_verification import rescan_verification_state
from services.fixed_statistics import confirmed_fix_findings, covered_dast_fix_groups
from dast.dast_auth_context import auth_context_label, latest_dast_context_runs
from dast.result_comparison import valid_pair, comparison_rows
from dast.dast_config import matches_current_dast_target
from dast.finding_presentation import (
    RISK_SEVERITIES, group_informational_findings, informational_member_page,
    is_dast_informational, zap_rule_type,
)
from dast.saved_evidence_view import current_finding_status, unresolved_active_history
from scanning.severity_evidence import finding_admission_evidence, scanner_evidence_receipt, unverified_target_finding_count


_LEGACY_RESCAN_ORDINAL = re.compile(
    r"^(Không xác minh đã sửa: Lượt quét(?: phần thay đổi)?) #[0-9]+ "
    r"(?=(?:mới hơn vẫn ghi nhận finding|vẫn quan sát finding cùng fingerprint)\.)"
)
_INFORMATION_PAGE_SIZE = 50


def register_finding_routes(
    app,
    session_factory,
    project_access_required,
    restore_auto_closed_findings,
    assign_project_scan_numbers,
    is_empty_stopped_result,
    evidence_backed_findings,
    summary_representatives,
    finding_summary_key,
    finding_summary_groups,
    severity_order,
    manual_fixed_reappearance,
    reappearance_assistant_question,
    ai_quality_stats,
    ai_remediation_view,
    dast_origin_aggregation,
    project_assignable_members,
):
    """Register evidence-backed finding pages with injected shared helpers."""

    def dast_occurrences(session, run, tool):
        return (session.query(Finding).join(ScanRun)
                .filter(ScanRun.project_id == run.project_id,
                        ScanRun.repository_generation == run.repository_generation,
                        ScanRun.scan_scope == "dast",
                        ScanRun.dast_target_snapshot == run.dast_target_snapshot,
                        ScanRun.status.in_(["completed", "partial", "stopped"]),
                        Finding.tool == tool)
                .order_by(ScanRun.created_at.desc(), Finding.id.desc()).all())

    @app.route("/project/<int:project_id>/findings")
    @login_required
    @project_access_required
    def findings_list(project_id):
        db_session = session_factory()
        project = db_session.get(Project, project_id)
        if not project:
            abort(404)
        comparing = any(k in request.args for k in ("compare_current", "compare_to", "compare_group"))
        if not comparing:
            restore_auto_closed_findings(db_session, project_id)
        numbers = assign_project_scan_numbers(db_session, project_id)
        scope = request.args.get("scope", "code")
        if scope not in {"code", "dast", "all"}:
            abort(400)
        history_query = db_session.query(ScanRun).filter(
            ScanRun.project_id == project_id,
            ScanRun.status.in_(["completed", "partial", "stopped"]),
        )
        query = history_query.filter(ScanRun.repository_generation == project.repository_generation)
        selected_run_id = request.args.get("run_id", type=int)
        status_filter = request.args.get("status")
        if status_filter not in {None, "fixed"}:
            abort(400)
        verified_dast_runs = {}
        comparison_runs = []
        pair_params, pair_label = {}, None
        if comparing:
            group = request.args.get("compare_group")
            if (group not in ("only_current", "shared", "only_other") or status_filter
                    or "change" in request.args or "info_group" in request.args or scope != "dast"):
                abort(400)
            current_id = request.args.get("compare_current", type=int)
            other_id = request.args.get("compare_to", type=int)
            if not current_id or not other_id or selected_run_id != (other_id if group == "only_other" else current_id):
                abort(404)
            pair = {r.id: r for r in history_query.options(load_only(
                ScanRun.id, ScanRun.project_id, ScanRun.repository_generation, ScanRun.scan_scope,
                ScanRun.status, ScanRun.dast_target_snapshot, ScanRun.created_at, ScanRun.started_at,
            )).filter(ScanRun.id.in_([current_id, other_id])).all()}
            current, other = pair.get(current_id), pair.get(other_id)
            if not valid_pair(db_session, current, other):
                abort(404)
            pair_params = dict(compare_current=current_id, compare_to=other_id, compare_group=group)
            pair_label = {"only_current": f"Chỉ có ở #{numbers[current_id]}",
                          "shared": "Có ở cả hai lượt", "only_other": f"Chỉ có ở #{numbers[other_id]}"}[group]
            pair_label += f" · Đối chiếu #{numbers[current_id]} và #{numbers[other_id]}"
        if selected_run_id:
            latest_run = history_query.filter(ScanRun.id == selected_run_id).first()
            if not latest_run:
                abort(404)
            scope = latest_run.scan_scope
            findings = list(latest_run.findings)
            comparison_runs = [latest_run]
        else:
            latest_code = None
            historical_dast_findings = []
            if scope in {"code", "all"}:
                code_candidates = (query.filter(ScanRun.scan_scope == "code", ScanRun.scan_mode == "full")
                                   .order_by(ScanRun.created_at.desc(), ScanRun.id.desc()).all())
                latest_code = next((run for run in code_candidates if not is_empty_stopped_result(run)),
                                   code_candidates[0] if code_candidates else None)
            if latest_code:
                comparison_runs.append(latest_code)
            if scope in {"dast", "all"}:
                dast_runs = query.filter(ScanRun.scan_scope == "dast").all()
                latest_dast = latest_dast_context_runs(dast_runs, project.dast_target_url, is_empty_stopped_result)
                comparison_runs.extend(latest_dast)
                if not status_filter:
                    confirmed_fix_findings(db_session, project, finding_summary_groups, scope="dast",
                                           verified_dast_runs=verified_dast_runs)
                historical_dast_findings = unresolved_active_history(
                    dast_runs, latest_dast, project.dast_target_url, evidence_backed_findings, finding_summary_groups,
                    verified_dast_runs=verified_dast_runs)
            latest_run = max(comparison_runs, key=lambda run: (run.created_at, run.id), default=None)
            findings = [finding for run in comparison_runs for finding in run.findings] + historical_dast_findings
        if status_filter == "fixed":
            groups = lambda values: [[item] for item in summary_representatives(values)]
            findings = confirmed_fix_findings(db_session, project, groups,
                                              scope=scope, source_run_id=selected_run_id)
        # Audit the records before UI filtering. Only reproducible scanner
        # evidence is allowed into aggregate views, reports, and AI context.
        candidate_findings = list(findings)
        verified_findings = evidence_backed_findings(candidate_findings)
        unverified_finding_count = unverified_target_finding_count(candidate_findings)
        findings = (comparison_rows(db_session, verified_findings, other if group != "only_other" else current, group)
                    if comparing else verified_findings)
        severity_filter = request.args.get("severity")
        requested_group = request.args.get("info_group")
        page = request.args.get("info_page", 1, type=int)
        if requested_group and (
            severity_filter != "informational" or not re.fullmatch(r"[0-9a-f]{64}", requested_group) or page < 1
        ):
            abort(404)
        if severity_filter == "risk":
            findings = [finding for finding in findings if finding.severity in RISK_SEVERITIES]
        elif severity_filter:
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
        for run in (() if comparing else comparison_runs):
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
        evidence_instance_count = len(findings)
        representatives = findings if comparing else summary_representatives(findings)
        by_key = {}
        if not comparing:
            for finding in findings:
                by_key.setdefault(finding_summary_key(finding), []).append(finding)
        # Keep an ongoing assignment as the entry point for this group.
        assigned_states = {"assigned", "in_progress", "reassignment_requested", "pending_verification"}
        workflow_owner = {}
        display_statuses = {}
        for finding in representatives:
            if comparing or finding.scan_run.scan_scope != "dast":
                continue
            active_work = [item for item in by_key[finding_summary_key(finding)] if (
                item.status if selected_run_id or status_filter else current_finding_status(item, verified_dast_runs)
            ) in assigned_states]
            if active_work:
                workflow_owner[finding.id] = min(active_work, key=lambda item: item.id)
        if not selected_run_id and not status_filter and any(item.scan_run.scan_scope == "dast" for item in representatives):
            dast_members = [item for item in verified_findings if item.scan_run.scan_scope == "dast"]
            covered = covered_dast_fix_groups(
                finding_summary_groups(dast_members + list(verified_dast_runs)), verified_dast_runs)
            workflow_owner.update(covered)
            display_statuses = {item.id: current_finding_status(workflow_owner.get(item.id, item), verified_dast_runs)
                                for item in representatives}
        findings = sorted(representatives, key=lambda finding: severity_order.get(finding.severity, 9))
        priority_view = not comparing and scope in {"dast", "all"} and not severity_filter and not status_filter
        info_groups = [] if comparing else group_informational_findings(findings)
        selected_info_group = None
        info_pages = 0
        visible_findings = findings if comparing else [item for item in findings if not is_dast_informational(item)]
        if priority_view:
            visible_findings = [item for item in visible_findings if item.severity in RISK_SEVERITIES]
        if requested_group:
            selected_info_group = next((group for group in info_groups if group["key"] == requested_group), None)
            if not selected_info_group:
                abort(404)
            entries = selected_info_group["findings"]
            info_pages = (len(entries) + _INFORMATION_PAGE_SIZE - 1) // _INFORMATION_PAGE_SIZE
            if page > info_pages:
                abort(404)
            offset = (page - 1) * _INFORMATION_PAGE_SIZE
            visible_findings = entries[offset:offset + _INFORMATION_PAGE_SIZE]
        display_groups = {}
        for finding in visible_findings:
            if finding.scan_run.scan_scope == "code" and finding.rule_id and finding.file_path:
                key = (finding.tool, finding.rule_id, finding.file_path.replace("\\", "/"))
            else:
                key = (finding.id,)
            display_groups.setdefault(key, []).append(finding)
        groups_on_page = list(display_groups.values())
        finding_pages = max(1, (len(groups_on_page) + 49) // 50)
        finding_page = min(max(request.args.get("finding_page", 1, type=int), 1), finding_pages)
        groups_on_page = groups_on_page[(finding_page - 1) * 50:finding_page * 50]
        row_dast_runs = {finding.scan_run for group in groups_on_page for finding in group
                         if finding.scan_run.scan_scope == "dast"}
        return render_template(
            "findings.html", project=project, finding_groups=groups_on_page,
            finding_page=finding_page, finding_pages=finding_pages,
            code_group_count=sum(group[0].scan_run.scan_scope == "code" for group in display_groups.values()),
            code_grouped=any(len(group) > 1 for group in display_groups.values()),
            severity_filter=severity_filter, scope=scope, latest_run=latest_run,
            comparison_notes=list(dict.fromkeys(comparison_notes)), selected_run_id=selected_run_id,
            row_auth_labels={run.id: auth_context_label(run) for run in row_dast_runs},
            dast_sources=[run for run in comparison_runs if run.scan_scope == "dast"],
            change_filter=change_filter, unverified_finding_count=unverified_finding_count,
            status_filter=status_filter,
            evidence_instance_count=evidence_instance_count, summary_finding_count=len(findings),
            info_groups=info_groups, selected_info_group=selected_info_group, info_page=page, info_pages=info_pages,
            info_rule_count=len({group["rule_id"] for group in info_groups if group["rule_id"]}),
            info_finding_count=sum(len(group["findings"]) for group in info_groups),
            info_position_count=len(set().union(*(group["positions"] for group in info_groups))),
            priority_view=priority_view, pair_params=pair_params, pair_label=pair_label,
            workflow_owner=workflow_owner,
            display_statuses=display_statuses,
            occurrence_counts={item.id: 1 if comparing else len(by_key[finding_summary_key(item)])
                               for item in visible_findings},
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
        return jsonify(redact_csrf_data(receipt))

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
        run_numbers = assign_project_scan_numbers(db_session, project_id)
        display_status = finding.status
        if (finding.scan_run.scan_scope == "dast" and finding.status == "fixed"
                and finding.scan_run.repository_generation == project.repository_generation
                and matches_current_dast_target(finding.scan_run, project.dast_target_url)):
            verified_dast_runs = {}
            confirmed_fix_findings(db_session, project, finding_summary_groups, scope="dast",
                                   source_run_id=finding.scan_run_id, verified_dast_runs=verified_dast_runs)
            display_status = current_finding_status(finding, verified_dast_runs)
        reappearance = manual_fixed_reappearance(db_session, finding)
        if reappearance:
            reappearance["assistant_question"] = reappearance_assistant_question(finding, reappearance)
        verification_state = (
            rescan_verification_state(db_session, finding)
            if finding.status == "pending_verification" else None
        )
        logs = (db_session.query(FindingStatusLog).filter_by(finding_id=finding_id)
                .order_by(FindingStatusLog.changed_at.desc()).all())
        # Legacy automatic notes saved an ordinal without a run ID.
        log_notes = {log.id: _LEGACY_RESCAN_ORDINAL.sub(r"\1 ", log.note or "") for log in logs}
        comments = (db_session.query(FindingComment).filter_by(finding_id=finding.id)
                    .order_by(FindingComment.created_at.asc()).all())
        feedback = db_session.query(AIFeedback).filter_by(
            finding_id=finding.id, user_id=current_user.id,
        ).first()
        ai_versions = (db_session.query(AIExplanationVersion).filter_by(finding_id=finding.id)
                       .order_by(AIExplanationVersion.created_at.desc(), AIExplanationVersion.id.desc()).limit(8).all())
        quick_version = latest_answer(db_session, finding.id, "quick")
        detail_version = latest_answer(db_session, finding.id, "detail")
        if detail_version is None:
            detail_version = next((version for version in ai_versions if version.mode == "analysis"), None)
        ai_remediations = {
            "quick": ai_remediation_view(finding, quick_version),
            "detail": ai_remediation_view(
                finding, detail_version,
                fallback_response=(finding.ai_explanation or "") if detail_version is None else "",
            ),
        }
        related_dast_findings = []
        if finding.scan_run.scan_scope == "dast":
            key = finding_summary_key(finding)
            related_dast_findings = [
                item for item in evidence_backed_findings(dast_occurrences(db_session, finding.scan_run, finding.tool))
                if finding_summary_key(item) == key
            ]
        return render_template(
            "finding_detail.html", project=project, finding=finding, logs=logs,
            display_status=display_status,
            log_notes=log_notes, run_numbers=run_numbers,
            comments=comments, assignable_members=project_assignable_members(db_session, project),
            my_ai_feedback=feedback,
            related_dast_findings=related_dast_findings, scanner_guidance=scanner_guidance(finding),
            ai_versions=ai_versions, ai_remediations=ai_remediations,
            review_criteria=CRITERIA,
            reviews=review_views(db_session, current_user.id, ai_versions + [quick_version, detail_version]),
            ai_quality_stats=ai_quality_stats(db_session, project_id), reappearance=reappearance,
            dast_aggregation=dast_origin_aggregation(finding), verification_state=verification_state,
            zap_rule_kind=zap_rule_type(finding),
            informational_members=informational_member_page(
                finding, request.args.get("member_page", 1, type=int), _INFORMATION_PAGE_SIZE),
            admission=admission,
        )
