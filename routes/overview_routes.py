"""Project overview and DAST endpoint inventory routes."""

import json

from flask import abort, render_template, request
from flask_login import login_required

from dast.dast_coverage import compare_dast_findings, compare_dast_profiles, summarize_dast_findings
from dast.dast_config import matches_current_dast_target
from dast.dast_endpoint_inventory import coverage_state, endpoint_inventory_summary
from dast.dast_runtime import docker_runtime_status
from scanning.diff_logic import apply_diff_to_status, diff_latest_two_runs
from models import DastEndpointInventory, PendingCodeChange, Project, ScanRun
from scanning.pipeline import (ScannerError, _bootstrap_dast_endpoint_inventory,
                      validate_dast_extra_origin, validate_dast_target)
from repository.route_inventory import suggest_auth_urls
from core.secrets_store import decrypt_secret


def register_overview_routes(
    app,
    session_factory,
    project_access_required,
    current_dast_readiness,
    restore_auto_closed_findings,
    assign_project_scan_numbers,
    get_latest_run,
    is_empty_stopped_result,
    evidence_backed_findings,
    summary_representatives,
    finding_summary_groups,
    ensure_sla_deadlines,
    is_sla_overdue,
    severity_order,
):
    """Register dashboard views with explicit dependencies from the app core."""

    def _dast_discovery_counts(scan_run):
        try:
            discovery = json.loads(scan_run.dast_discovery_json or "{}")
        except (TypeError, ValueError):
            discovery = {}
        if not isinstance(discovery, dict):
            discovery = {}
        requests = discovery.get("requests")
        requests = requests if isinstance(requests, dict) else {}
        return {
            "urls": discovery.get("total") if isinstance(discovery.get("total"), int) else None,
            "requests": requests.get("total") if isinstance(requests.get("total"), int) else None,
        }

    def _dast_profile_summary(scan_run):
        evidence = list(evidence_backed_findings(scan_run.findings))
        normalized = list(summary_representatives(evidence))
        severity = {level: sum(item.severity == level for item in normalized)
                    for level in ("critical", "high", "medium", "low", "informational", "unknown")}
        return {
            "run": scan_run,
            "evidence_count": len(evidence),
            "finding_count": len(normalized),
            "severity": severity,
            **_dast_discovery_counts(scan_run),
            "findings": normalized,
        }

    def _profile_comparison(db_session, run):
        """Return the nearest completed opposite profile for the same snapshot."""
        if (run.scan_scope != "dast" or run.status != "completed"
                or run.scan_profile not in {"baseline", "active"}
                or not run.dast_target_snapshot):
            return None
        counterpart_profile = "active" if run.scan_profile == "baseline" else "baseline"
        candidates = (db_session.query(ScanRun)
                      .filter(ScanRun.project_id == run.project_id,
                              ScanRun.repository_generation == run.repository_generation,
                              ScanRun.scan_scope == "dast",
                              ScanRun.scan_profile == counterpart_profile,
                              ScanRun.status == "completed",
                              ScanRun.dast_target_snapshot == run.dast_target_snapshot)
                      .order_by(ScanRun.created_at.desc(), ScanRun.id.desc()).all())
        if not candidates:
            return None

        def _distance(candidate):
            try:
                return abs((candidate.created_at - run.created_at).total_seconds()), -(candidate.id or 0)
            except (AttributeError, TypeError):
                return 0, -(candidate.id or 0)

        counterpart = min(candidates, key=_distance)
        baseline_run, active_run = (
            (run, counterpart) if run.scan_profile == "baseline" else (counterpart, run)
        )
        baseline = _dast_profile_summary(baseline_run)
        active = _dast_profile_summary(active_run)
        comparison = compare_dast_profiles(baseline["findings"], active["findings"])
        return {"baseline": baseline, "active": active, **comparison}

    @app.route("/project/<int:project_id>")
    @login_required
    @project_access_required
    def overview(project_id):
        db_session = session_factory()
        project = db_session.get(Project, project_id)
        if not project:
            abort(404)
        pending_change = (db_session.query(PendingCodeChange).filter(
            PendingCodeChange.project_id == project_id,
            PendingCodeChange.status == "pending",
        ).order_by(PendingCodeChange.received_at.desc()).first())
        if pending_change:
            for field in ("added", "modified", "removed"):
                try:
                    value = json.loads(getattr(pending_change, f"{field}_files_json") or "[]")
                except (TypeError, ValueError):
                    value = []
                setattr(pending_change, f"{field}_files", value if isinstance(value, list) else [])
        try:
            dast_auth_username_hint = decrypt_secret(project.dast_auth_username_enc) or ""
        except RuntimeError:
            dast_auth_username_hint = ""
        dast_auth_suggestions = suggest_auth_urls(project.dast_target_url, {})
        dast_architecture = None
        runtime_readiness = None
        dast_runtime = docker_runtime_status()
        dast_readiness = current_dast_readiness(project)
        if project.dast_target_url:
            try:
                _bootstrap_dast_endpoint_inventory(
                    db_session, project_id, validate_dast_target(project.dast_target_url),
                    validate_dast_extra_origin(project.dast_extra_origin), project.repository_generation,
                )
                db_session.commit()
            except ScannerError:
                db_session.rollback()
        dast_inventory = endpoint_inventory_summary(db_session, project_id, project.repository_generation)
        auth_route_run = (db_session.query(ScanRun)
                          .filter(ScanRun.project_id == project_id,
                                  ScanRun.repository_generation == project.repository_generation,
                                  ScanRun.scan_scope == "code",
                                  ScanRun.scan_mode == "full",
                                  ScanRun.status.in_(["completed", "partial", "stopped"]))
                          .order_by(ScanRun.created_at.desc()).first())
        if auth_route_run and auth_route_run.code_coverage_json:
            try:
                auth_coverage = json.loads(auth_route_run.code_coverage_json)
                dast_auth_suggestions = suggest_auth_urls(
                    project.dast_target_url, auth_coverage.get("routes", {}))
                architecture = auth_coverage.get("architecture")
                if isinstance(architecture, dict) and architecture.get("classification"):
                    dast_architecture = architecture
                readiness = auth_coverage.get("runtime_readiness")
                if isinstance(readiness, dict) and readiness.get("version"):
                    runtime_readiness = readiness
            except (TypeError, ValueError, AttributeError):
                pass
        restore_auto_closed_findings(db_session, project_id)
        assign_project_scan_numbers(db_session, project_id)
        latest_run = get_latest_run(db_session, project_id)
        if not latest_run:
            return render_template(
                "overview.html", project=project, latest_run=None, results_run=None,
                dast_results_run=None, severity_counts={}, dast_severity_counts={},
                dast_profile_cards=[], runs=[], fixed_count=0,
                code_diff={"new": [], "unchanged": [], "fixed": []},
                combined_diff={"new": [], "unchanged": [], "fixed": []},
                code_new_count=0, dast_new_count=0, code_comparison_ready=False,
                dast_comparison_ready=False, open_finding_count=0, confirmed_fixed_count=0,
                overdue_count=0, release_blocked=False,
                dast_auth_username_hint=dast_auth_username_hint,
                dast_auth_suggestions=dast_auth_suggestions, dast_architecture=dast_architecture,
                runtime_readiness=runtime_readiness, dast_runtime=dast_runtime,
                dast_inventory=dast_inventory, dast_readiness=dast_readiness,
                pending_change=pending_change,
            )
        apply_diff_to_status(
            db_session, project_id, scan_scope=latest_run.scan_scope,
            scan_profile=latest_run.scan_profile,
        )
        code_candidates = (db_session.query(ScanRun)
                           .filter(ScanRun.project_id == project_id,
                                   ScanRun.repository_generation == project.repository_generation,
                                   ScanRun.scan_scope == "code",
                                   ScanRun.scan_mode == "full",
                                   ScanRun.status.in_(["completed", "partial", "stopped"]))
                           .order_by(ScanRun.created_at.desc()).all())
        results_run = next((run for run in code_candidates if not is_empty_stopped_result(run)),
                           code_candidates[0] if code_candidates else None)
        dast_runs = (db_session.query(ScanRun)
                     .filter(ScanRun.project_id == project_id,
                             ScanRun.repository_generation == project.repository_generation,
                             ScanRun.scan_scope == "dast",
                             ScanRun.status.in_(["completed", "partial", "stopped"]))
                     .order_by(ScanRun.created_at.desc()).all())
        latest_dast_by_profile = {}
        for run in dast_runs:
            if (matches_current_dast_target(run, project.dast_target_url)
                    and not is_empty_stopped_result(run)):
                latest_dast_by_profile.setdefault(run.scan_profile or "legacy", run)
        dast_profile_cards = []
        for profile in ("baseline", "active", "legacy"):
            run = latest_dast_by_profile.get(profile)
            if not run:
                continue
            display_findings = evidence_backed_findings(run.findings)
            summary_findings = summary_representatives(display_findings)
            counts = {severity: 0 for severity in ("critical", "high", "medium", "low", "informational", "unknown")}
            for finding in summary_findings:
                if finding.severity in counts:
                    counts[finding.severity] += 1
            dast_profile_cards.append({
                "profile": profile, "run": run, "counts": counts, "findings": display_findings,
                "summary_findings": summary_findings,
                "unverified_count": len(run.findings) - len(display_findings),
            })
        # One dashboard "new" value must describe one current DAST stream.
        # Do not combine the newest Baseline and Active runs: an older
        # Baseline delta is not a change from the user's most recent scan.
        dast_results_run = next((
            run for run in dast_runs
            if matches_current_dast_target(run, project.dast_target_url)
            and not is_empty_stopped_result(run)
        ), dast_runs[0] if dast_runs else None)
        all_code_findings = list(results_run.findings) if results_run else []
        findings = evidence_backed_findings(all_code_findings)
        code_unverified_count = len(all_code_findings) - len(findings)
        severity_counts = {severity: 0 for severity in ("critical", "high", "medium", "low", "unknown")}
        for finding in findings:
            if finding.severity in severity_counts:
                severity_counts[finding.severity] += 1
        dast_severity_counts = (dast_profile_cards[0]["counts"] if dast_profile_cards
                                else {"critical": 0, "high": 0, "medium": 0, "low": 0})
        dast_findings = [finding for card in dast_profile_cards for finding in card["findings"]]
        current_security_findings = list(findings) + list(dast_findings)
        ensure_sla_deadlines(db_session, project, current_security_findings)
        fixed_count = sum(1 for finding in findings if finding.status == "fixed")
        raw_code_diff = (diff_latest_two_runs(db_session, project_id, "code", "code")
                         if results_run else {"new": [], "unchanged": [], "fixed": [],
                                              "comparison_status": "no_completed_run"})
        code_diff = {key: evidence_backed_findings(raw_code_diff.get(key, []))
                     for key in ("new", "unchanged", "fixed")}
        raw_dast_diffs = [
            diff_latest_two_runs(db_session, project_id, "dast", card["profile"])
            for card in dast_profile_cards
        ]
        dast_diffs = [
            {key: evidence_backed_findings(raw_diff.get(key, []))
             for key in ("new", "unchanged", "fixed")}
            for raw_diff in raw_dast_diffs
        ]
        combined_diff = {
            key: code_diff[key] + [finding for diff in dast_diffs for finding in diff[key]]
            for key in ("new", "unchanged", "fixed")
        }
        code_comparison_ready = raw_code_diff.get("comparison_status") == "comparable"
        latest_dast_diff = (
            diff_latest_two_runs(
                db_session, project_id, "dast", dast_results_run.scan_profile,
            )
            if dast_results_run and (dast_results_run.scan_profile or "legacy") != "legacy"
            else {"new": [], "comparison_status": "no_completed_run"}
        )
        dast_comparison_ready = latest_dast_diff.get("comparison_status") == "comparable"
        code_new_count = len(code_diff["new"]) if code_comparison_ready else 0
        dast_new_count = (
            len(finding_summary_groups(evidence_backed_findings(latest_dast_diff.get("new", []))))
            if dast_comparison_ready else 0
        )
        risk_groups = finding_summary_groups(current_security_findings)
        open_finding_count = sum(
            any(finding.severity != "informational" and finding.status not in {"fixed", "ignored"}
                for finding in group)
            for group in risk_groups
        )
        confirmed_fixed_count = sum(
            bool(group) and all(finding.status == "fixed" for finding in group)
            for group in risk_groups
        )
        overdue_count = sum(any(is_sla_overdue(finding) for finding in group) for group in risk_groups)
        release_threshold = {"critical": 0, "high": 1, "medium": 2}.get(project.block_release_severity)
        release_blocked = release_threshold is not None and any(
            any(severity_order.get(finding.severity, 99) <= release_threshold
                and finding.status not in {"fixed", "ignored"} for finding in group)
            for group in risk_groups
        )
        runs = (db_session.query(ScanRun).filter_by(project_id=project_id)
                .order_by(ScanRun.created_at.desc()).limit(10).all())
        for run in runs:
            run.repository_current = run.repository_generation == project.repository_generation
            run.is_incremental = run.scan_scope == "code" and run.scan_mode == "changed"
            run.evidence_findings = evidence_backed_findings(run.findings)
            run.unverified_finding_count = len(run.findings) - len(run.evidence_findings)
            run.code_coverage = None
            run.dast_profile_comparison = None
            if run.scan_scope == "code" and run.code_coverage_json:
                try:
                    run.code_coverage = json.loads(run.code_coverage_json)
                except (ValueError, TypeError):
                    pass
            if run.scan_scope == "dast":
                run.dast_summary_findings = summary_representatives(run.evidence_findings)
                run.dast_finding_counts = summarize_dast_findings(run.dast_summary_findings)
                run.dast_finding_comparison = None
                run.dast_finding_url_count = len({
                    finding.file_path for finding in run.evidence_findings if finding.file_path
                })
                run.dast_alert_type_count = len({
                    (finding.tool, finding.rule_id or finding.title) for finding in run.evidence_findings
                })
                run.dast_discovery = None
                run.dast_preflight = None
                if run.dast_preflight_json:
                    try:
                        run.dast_preflight = json.loads(run.dast_preflight_json)
                    except (ValueError, TypeError):
                        pass
                if run.dast_discovery_json:
                    try:
                        run.dast_discovery = json.loads(run.dast_discovery_json)
                    except (ValueError, TypeError):
                        pass
        for index, run in enumerate(runs):
            if run.scan_scope == "dast" and run.status == "completed" and run.dast_target_snapshot:
                previous_findings_run = next((candidate for candidate in runs[index + 1:]
                    if candidate.scan_scope == "dast" and candidate.status == "completed"
                    and candidate.repository_generation == run.repository_generation
                    and candidate.scan_profile == run.scan_profile
                    and candidate.dast_scan_preset == run.dast_scan_preset
                    and candidate.dast_target_type == run.dast_target_type
                    and candidate.dast_web_discovery == run.dast_web_discovery
                    and candidate.dast_target_snapshot == run.dast_target_snapshot), None)
                if previous_findings_run:
                    finding_comparison = compare_dast_findings(
                        run.evidence_findings,
                        evidence_backed_findings(previous_findings_run.findings),
                    )
                    finding_comparison["previous_run_id"] = previous_findings_run.id
                    run.dast_finding_comparison = finding_comparison
            if run.scan_scope == "dast":
                run.dast_profile_comparison = _profile_comparison(db_session, run)
        detail_id = request.args.get("scan_detail", type=int)
        if detail_id is not None:
            detail_run = next((run for run in runs if run.id == detail_id), None)
            if detail_run is None:
                abort(404)
            return render_template("scan_run_detail.html", project=project, run=detail_run)
        return render_template(
            "overview.html", project=project, latest_run=latest_run, results_run=results_run,
            dast_results_run=dast_results_run, severity_counts=severity_counts,
            dast_severity_counts=dast_severity_counts, dast_profile_cards=dast_profile_cards,
            runs=runs, fixed_count=fixed_count, code_finding_count=len(findings),
            code_unverified_count=code_unverified_count, code_diff=code_diff,
            combined_diff=combined_diff, code_new_count=code_new_count,
            dast_new_count=dast_new_count, code_comparison_ready=code_comparison_ready,
            dast_comparison_ready=dast_comparison_ready, open_finding_count=open_finding_count,
            confirmed_fixed_count=confirmed_fixed_count, overdue_count=overdue_count,
            release_blocked=release_blocked, dast_auth_username_hint=dast_auth_username_hint,
            dast_auth_suggestions=dast_auth_suggestions, dast_architecture=dast_architecture,
            runtime_readiness=runtime_readiness, dast_runtime=dast_runtime,
            dast_inventory=dast_inventory, dast_readiness=dast_readiness,
            pending_change=pending_change,
        )

    @app.route("/project/<int:project_id>/dast-inventory")
    @login_required
    @project_access_required
    def dast_inventory(project_id):
        """Show the non-sensitive endpoint catalogue used to guide DAST."""
        db_session = session_factory()
        project = db_session.get(Project, project_id)
        if not project:
            abort(404)
        generation = max(1, int(project.repository_generation or 1))
        if project.dast_target_url:
            try:
                _bootstrap_dast_endpoint_inventory(
                    db_session, project_id, validate_dast_target(project.dast_target_url),
                    validate_dast_extra_origin(project.dast_extra_origin), generation,
                )
                db_session.commit()
            except ScannerError:
                db_session.rollback()
        records = (db_session.query(DastEndpointInventory)
                   .filter(DastEndpointInventory.project_id == project_id,
                           DastEndpointInventory.repository_generation == generation).all())
        run_numbers = assign_project_scan_numbers(db_session, project_id)
        scope_order = {"target": 0, "extra": 1, "auto": 2}
        scope_labels = {"target": "Target website", "extra": "Backend bổ sung", "auto": "Route từ Code Scan"}
        endpoint_rows = []
        for record in sorted(records, key=lambda item: (
                scope_order.get(item.origin_scope, 9), item.path, item.method, item.id)):
            sources = []
            if record.source_code:
                sources.append("Code Scan")
            if record.source_dast:
                sources.append("ZAP request")
            if record.source_site_tree:
                sources.append("ZAP site tree")
            if record.source_openapi:
                sources.append("OpenAPI")
            if record.seed_eligible and record.method == "GET":
                seed_label, seed_class = "GET an toàn để dẫn đường", "ready"
            elif record.dynamic_path:
                seed_label, seed_class = "Route động: cần giá trị mẫu", "manual"
            else:
                seed_label, seed_class = "Chỉ lưu để theo dõi", "neutral"
            coverage = coverage_state(record)
            endpoint_rows.append({
                "record": record, "sources": sources or ["Chưa xác định nguồn"],
                "source_text": " ".join(sources).lower(),
                "scope_label": scope_labels.get(record.origin_scope, "Khác"),
                "seed_label": seed_label, "seed_class": seed_class, "coverage": coverage,
                "coverage_text": f"{coverage['label']} {coverage['reason']}".lower(),
                "last_seen_number": run_numbers.get(record.last_seen_run_id),
            })
        return render_template(
            "dast_inventory.html", project=project,
            inventory=endpoint_inventory_summary(db_session, project_id, generation),
            endpoint_rows=endpoint_rows, generation=generation,
        )
