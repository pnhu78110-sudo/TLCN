"""Project overview and DAST endpoint inventory routes."""

import json
from urllib.parse import urlsplit, urlunsplit
from scanning.severity_evidence import unverified_target_finding_count

from flask import abort, jsonify, render_template, request, url_for
from flask_login import login_required

from dast.dast_coverage import (
    compare_dast_findings,
    summarize_active_route_progress,
    summarize_baseline_url_progress,
    passive_receipts_by_url,
    _discovery_url_key,
    summarize_dast_findings,
    summarize_run_routes,
    unmatched_active_requests,
    group_route_finding_history,
    observed_auth_contexts,
)
from dast.dast_auth_context import latest_dast_context_runs, _snapshot
from dast.dast_config import matches_current_dast_target
from dast.discovery_view import discovery_view
from dast.detail_tables import saved_detail_tables
from dast.result_comparison import compare_panel
from dast.endpoint_evidence_view import endpoint_contract, endpoint_label, label_active_routes
from dast.finding_presentation import zap_rule_type_counts
from dast.saved_evidence_view import (
    active_assessment, aggregate_active_evidence, current_finding_status,
    is_discovery_only_active, opposite_auth_comparison, unresolved_active_history,
)
from dast.dast_endpoint_inventory import (coverage_state, endpoint_inventory_summary, entries_from_discovery,
                                           is_legacy_active_discovery, scope_key as dast_scope_key)
from dast.dast_runtime import docker_runtime_status
from services.scan_result_view import result_finding_page, result_findings, result_metrics
from services.fixed_statistics import confirmed_fix_findings, covered_dast_fix_groups
from services.finding_verification import _same_dast_auth_context
from scanning.diff_logic import diff_latest_two_runs
from core.task_lifetime import progress_snapshot
from models import DastEndpointInventory, PendingCodeChange, Project, ScanRun, ScanToolRun
from scanning.pipeline import (ScannerError, _bootstrap_dast_endpoint_inventory,
                      _active_attempted_routes_from_history, _active_route_private_id,
                      _dast_seed_url_from_inventory_path, validate_dast_extra_origin,
                      validate_dast_target)
from dast.dast_auth_discovery import code_scan_auth_suggestions
from core.secrets_store import decrypt_secret
from sqlalchemy.orm import defer
from services.scan_result_view import active_receipt_metrics
from dast.view_keys import active_route_display_key as _display_route_key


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
    severity_order,
):
    """Register dashboard views with explicit dependencies from the app core."""

    def summarize_history_run(run):
        findings = run.findings
        run.evidence_findings = evidence_backed_findings(findings)
        run.unverified_finding_count = unverified_target_finding_count(findings)
        if run.scan_scope == "dast":
            run.dast_summary_findings = summary_representatives(run.evidence_findings)
            run.dast_finding_counts = summarize_dast_findings(run.dast_summary_findings)
            run.dast_alert_type_count = len({
                (finding.tool, finding.rule_id or finding.title) for finding in run.evidence_findings
            })

    def prior_finding_comparison(run, history):
        if run.status != "completed" or not run.dast_target_snapshot:
            return None
        previous = next((candidate for candidate in history
                         if candidate.scan_profile == run.scan_profile
                         and candidate.dast_scan_preset == run.dast_scan_preset
                         and candidate.dast_target_type == run.dast_target_type
                         and candidate.dast_web_discovery == run.dast_web_discovery
                         and _same_dast_auth_context(run, candidate)), None)
        if previous:
            comparison = compare_dast_findings(run.evidence_findings, evidence_backed_findings(previous.findings))
            comparison["previous_run_id"] = previous.id
            return comparison
        return None

    def render_scan_detail(db_session, project, detail_id):
        project_id = project.id
        run_numbers = assign_project_scan_numbers(db_session, project_id)
        detail_run = db_session.query(ScanRun).filter_by(project_id=project_id, id=detail_id).first()
        if detail_run is None:
            abort(404)
        legacy_tab, table = request.args.get("dast_tab"), request.args.get("dast_table")
        section = request.args.get("result_tab", "overview")
        if section not in {"overview", "findings", "technical"}:
            section = "overview"
        if detail_run.scan_scope == "dast":
            section = "technical"

        detail_run.repository_current = detail_run.repository_generation == project.repository_generation
        detail_run.dast_discovery = _snapshot(detail_run.dast_discovery_json) if detail_run.dast_discovery_json else None
        detail_run.dast_auth_comparison = detail_run.dast_finding_comparison = None
        snapshot = detail_run.dast_discovery or {}
        code_section = request.args.get("code_section", "")
        if code_section == "routes" and detail_run.scan_mode == "changed":
            code_section = ""
        if code_section not in {"scope", "files", "routes"}:
            code_section = ""

        tab = (
            "sources" if table in {"seed", "api"} else
            "active" if table in {"active", "unmatched", "rules"} else
            "urls" if table in {"urls", "changes", "comparison"} else
            legacy_tab or ""
        )
        dast = detail_run.scan_scope == "dast"
        if dast and tab not in {"urls", "sources", "active"}:
            tab = "runtime"
        if not dast:
            tab = ""
        detail_run.dast_tab = tab
        presentation = {}
        if dast or section in {"overview", "findings"}:
            summarize_history_run(detail_run)
        if dast:
            if detail_run.scan_profile == "active":
                detail_run.dast_active_route_receipt, detail_run.dast_active_request_pairs = active_receipt_metrics(snapshot, detail_run)
            cards, levels = result_metrics(detail_run, detail_run.dast_summary_findings, snapshot)
            if detail_run.scan_profile != "active":
                cards.append(("Cặp có bằng chứng Active", None, None))
            presentation = dict(cards=cards, levels=levels, show_inventory=bool(
                detail_run.repository_current and project.dast_target_url and detail_run.dast_target_snapshot
                and matches_current_dast_target(detail_run, project.dast_target_url)))
            if detail_run.status == "completed":
                selected = request.args.get("compare_to", type=int)
                panel = compare_panel(db_session, detail_run, run_numbers, selected)
                if "compare_to" in request.args and (not selected or selected != panel["selected"]):
                    abort(404)
                presentation["pair_panel"] = panel
            if tab in {"runtime", "active"}:
                detail_run.dast_rule_types = zap_rule_type_counts(detail_run.dast_summary_findings)
            if tab == "active" and detail_run.scan_profile == "active":
                detail_run.dast_current_evidence = active_assessment(detail_run, snapshot)
            if tab == "runtime":
                detail_run.dast_timing = _snapshot(detail_run.task_timing_json)
                detail_run.dast_saved_auth = _snapshot(detail_run.dast_preflight_json).get("auth_mode")

        def render(**context):
            return render_template("scan_run_detail.html", project=project, run=detail_run,
                                   result_tab=section, code_section=code_section, **presentation, **context)

        if section == "overview":
            findings = result_findings(detail_run, severity_order)
            cards, levels = result_metrics(detail_run, findings, snapshot)
            prioritized = [finding for finding in findings
                           if finding.severity in {"critical", "high", "medium", "low"}
                           and finding.status not in {"fixed", "ignored"}][:5]
            return render(cards=cards, levels=levels, prioritized=prioritized, show_inventory=False)
        if section == "findings":
            findings = result_findings(detail_run, severity_order)
            return render(finding_table=result_finding_page(detail_run, findings, request.args))

        if dast and (tab in {"urls", "sources"} or (tab == "active" and detail_run.scan_profile == "active")):
            history = []
            if detail_run.dast_target_snapshot and detail_run.created_at:
                prior_runs = db_session.query(ScanRun)
                if tab == "sources":
                    prior_runs = prior_runs.with_entities(
                        ScanRun.id, ScanRun.created_at, ScanRun.scan_profile, ScanRun.dast_discovery_json,
                        ScanRun.dast_preflight_json)
                prior_runs = (prior_runs.filter(
                    ScanRun.project_id == project_id,
                    ScanRun.repository_generation == detail_run.repository_generation,
                    ScanRun.scan_scope == "dast", ScanRun.status == "completed",
                    ScanRun.dast_target_snapshot == detail_run.dast_target_snapshot,
                    ScanRun.created_at <= detail_run.created_at, ScanRun.id != detail_run.id,
                ).order_by(ScanRun.created_at.asc(), ScanRun.id.asc()))
                prior = (item for item in prior_runs.yield_per(1)
                         if item.created_at < detail_run.created_at or item.id < detail_run.id)
                history = prior if tab == "sources" else list(prior)
            detail_run.dast_comparison_available = tab == "urls" and bool(history)
            detail_run.dast_discovery_view = {}
            if tab == "urls":
                detail_run.dast_baseline_progress = summarize_baseline_url_progress(detail_run, history, detail_run.evidence_findings)
                detail_run.dast_discovery_view = discovery_view(detail_run, detail_run.dast_baseline_progress)
                if table == "comparison":
                    runs = (db_session.query(ScanRun).filter_by(project_id=project_id)
                            .order_by(ScanRun.created_at.desc(), ScanRun.id.desc()).all())
                    detail_run.dast_auth_comparison = opposite_auth_comparison(
                        detail_run, runs, evidence_backed_findings, finding_summary_groups,
                    )
                if table == "changes":
                    detail_run.dast_finding_comparison = prior_finding_comparison(detail_run, reversed(history))
            if tab == "active":
                detail_run.dast_route_progress = summarize_active_route_progress(
                    detail_run, history, detail_run.evidence_findings, retained_run_ids=run_numbers,
                )
                if detail_run.dast_route_progress:
                    receipt = snapshot.get("active_routes") or {}
                    current_keys = {
                        _display_route_key(entry.get("method"), entry.get("url"))
                        for entry in (snapshot.get("requests") or {}).get("items", []) + receipt.get("planned", [])
                        if isinstance(entry, dict)
                    }
                    current_keys.update(_display_route_key("GET", url) for url in snapshot.get("urls", []))
                    progress = detail_run.dast_route_progress
                    progress["rows"] = [row for row in progress["rows"] if row["active_this_run"]
                                        or ("{value}" not in row["url"] and
                                            (row["method"], row["url"]) in current_keys)]
                    label_active_routes(snapshot, progress, endpoint_contract(snapshot))
            view = detail_run.dast_discovery_view
            view["method_choices"] = [(name, name) for name in view.get("methods", ())]
            view["origin_choices"] = [(origin, f"{label.replace('Target / Frontend', 'Mục tiêu chính')} · {origin}")
                                      for origin, label in view.get("origins", ())]
            detail_run.dast_detail_tables = saved_detail_tables(
                detail_run, request.args, tab=tab, history=history, run_numbers=run_numbers)
        if detail_run.scan_scope == "code" and code_section:
            detail_run.code_coverage = _snapshot(detail_run.code_coverage_json)
        if detail_run.scan_scope == "code" and code_section == "routes" and detail_run.code_coverage:
            from dast.route_seed_preview import code_route_seed_preview
            catalog = detail_run.code_coverage.get("routes")
            if isinstance(catalog, dict) and isinstance(catalog.get("items"), list):
                detail_run.code_route_preview = code_route_seed_preview(
                    catalog, project, detail_run.repository_current)
        return render()

    @app.route("/project/<int:project_id>")
    @login_required
    @project_access_required
    def overview(project_id):
        db_session = session_factory()
        project = db_session.get(Project, project_id)
        if not project:
            abort(404)
        detail_id = request.args.get("scan_detail", type=int)
        if detail_id is not None:
            return render_scan_detail(db_session, project, detail_id)
        pending_changes = (db_session.query(PendingCodeChange).filter(
            PendingCodeChange.project_id == project_id,
            PendingCodeChange.status.in_(["pending", "failed"]),
        ).order_by(PendingCodeChange.received_at.desc(), PendingCodeChange.id.desc()).all())
        for pending_change in pending_changes:
            for field in ("added", "modified", "removed"):
                try:
                    value = json.loads(getattr(pending_change, f"{field}_files_json") or "[]")
                except (TypeError, ValueError):
                    value = []
                setattr(pending_change, f"{field}_files", value if isinstance(value, list) else [])
        try:
            dast_auth_username_hint = ((decrypt_secret(project.dast_auth_username_enc) or "")
                                       if project.dast_profile == "active" and project.dast_auth_enabled and project.dast_auth_login_url else "")
        except RuntimeError:
            dast_auth_username_hint = ""
        dast_auth_suggestions = code_scan_auth_suggestions(project.dast_target_url, project.dast_extra_origin, {})
        dast_architecture = None
        runtime_readiness = None
        dast_runtime = docker_runtime_status()
        dast_readiness = current_dast_readiness(project)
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
                dast_auth_suggestions = code_scan_auth_suggestions(
                    project.dast_target_url, project.dast_extra_origin, auth_coverage.get("routes", {}))
                architecture = auth_coverage.get("architecture")
                if isinstance(architecture, dict) and architecture.get("classification"):
                    dast_architecture = architecture
                readiness = auth_coverage.get("runtime_readiness")
                if isinstance(readiness, dict) and readiness.get("version"):
                    runtime_readiness = readiness
            except (TypeError, ValueError, AttributeError):
                pass
        restore_auto_closed_findings(db_session, project_id)
        run_numbers = assign_project_scan_numbers(db_session, project_id)
        latest_run = get_latest_run(db_session, project_id)
        if not latest_run:
            return render_template(
                "overview.html", project=project, latest_run=None, results_run=None,
                dast_results_run=None, severity_counts={}, dast_severity_counts={},
                dast_result_cards={}, runs=[], fixed_count=0,
                code_diff={"new": [], "unchanged": [], "fixed": []},
                code_new_count=0, dast_new_count=0, code_comparison_ready=False,
                dast_comparison_ready=False, open_finding_count=0, confirmed_fixed_count=0,
                release_blocked=False,
                dast_auth_username_hint=dast_auth_username_hint,
                dast_auth_suggestions=dast_auth_suggestions, dast_architecture=dast_architecture,
                runtime_readiness=runtime_readiness, dast_runtime=dast_runtime,
                dast_readiness=dast_readiness,
                pending_changes=pending_changes,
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
        selected_dast_runs = latest_dast_context_runs(dast_runs, project.dast_target_url, is_empty_stopped_result)
        card_runs = latest_dast_context_runs(
            (run for run in dast_runs if not is_discovery_only_active(run)),
            project.dast_target_url, is_empty_stopped_result)
        dast_profile_cards = []
        for run in card_runs:
            profile = run.scan_profile or "legacy"
            display_findings = evidence_backed_findings(run.findings)
            summary_findings = summary_representatives(display_findings)
            counts = {severity: 0 for severity in ("critical", "high", "medium", "low", "informational", "unknown")}
            for finding in summary_findings:
                if finding.severity in counts:
                    counts[finding.severity] += 1
            dast_profile_cards.append({
                "profile": profile, "run": run, "counts": counts, "findings": display_findings,
                "summary_findings": summary_findings,
                "unverified_count": unverified_target_finding_count(run.findings),
            })
        # One dashboard "new" value must describe one current DAST stream.
        # Do not combine the newest Baseline and Active runs: an older
        # Baseline delta is not a change from the user's most recent scan.
        dast_results_run = next(iter(selected_dast_runs), None)
        all_code_findings = list(results_run.findings) if results_run else []
        findings = evidence_backed_findings(all_code_findings)
        code_unverified_count = unverified_target_finding_count(all_code_findings)
        severity_counts = {severity: 0 for severity in ("critical", "high", "medium", "low", "unknown")}
        for finding in findings:
            if finding.severity in severity_counts:
                severity_counts[finding.severity] += 1
        dast_severity_counts = (dast_profile_cards[0]["counts"] if dast_profile_cards
                                else {"critical": 0, "high": 0, "medium": 0, "low": 0})
        verified_dast_runs = {}
        confirmed_fixes = confirmed_fix_findings(db_session, project, finding_summary_groups,
                                                verified_dast_runs=verified_dast_runs)
        dast_findings = [finding for run in selected_dast_runs for finding in evidence_backed_findings(run.findings)]
        dast_findings.extend(unresolved_active_history(
            dast_runs, selected_dast_runs, project.dast_target_url, evidence_backed_findings, finding_summary_groups,
            verified_dast_runs=verified_dast_runs))
        current_security_findings = list(findings) + list(dast_findings)
        fixed_count = sum(item.scan_run.scan_scope == "code" for item in confirmed_fixes)
        confirmed_fixed_count = len(confirmed_fixes)
        raw_code_diff = (diff_latest_two_runs(db_session, project_id, "code", "code")
                         if results_run else {"new": [], "unchanged": [], "fixed": [],
                                              "comparison_status": "no_completed_run"})
        code_diff = {key: evidence_backed_findings(raw_code_diff.get(key, []))
                     for key in ("new", "unchanged", "fixed")}
        code_comparison_ready = raw_code_diff.get("comparison_status") == "comparable"
        latest_dast_diff = (
            diff_latest_two_runs(
                db_session, project_id, "dast", dast_results_run.scan_profile, through_run=dast_results_run,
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
        covered = covered_dast_fix_groups(
            finding_summary_groups(dast_findings + list(verified_dast_runs)), verified_dast_runs)
        open_finding_count = sum(
            any(finding.severity != "informational" and finding.id not in covered
                and current_finding_status(finding, verified_dast_runs) not in {"fixed", "ignored"}
                for finding in group)
            for group in risk_groups
        )
        release_threshold = {"critical": 0, "high": 1, "medium": 2}.get(project.block_release_severity)
        release_blocked = release_threshold is not None and any(
            any(severity_order.get(finding.severity, 99) <= release_threshold
                and finding.id not in covered and current_finding_status(finding, verified_dast_runs) not in {"fixed", "ignored"}
                for finding in group)
            for group in risk_groups
        )
        dast_result_cards = {}
        for card in dast_profile_cards:
            profile = card["profile"]
            if profile in {"baseline", "active"} and profile not in dast_result_cards:
                if profile == "active":
                    card["active_state"] = active_assessment(card["run"], _snapshot(card["run"].dast_discovery_json))["label"]
                dast_result_cards[profile] = card
        history_query = db_session.query(ScanRun).filter_by(project_id=project_id)
        history_total = len(run_numbers)
        history_pages = max(1, (history_total + 9) // 10)
        history_page = min(max(request.args.get("history_page", 1, type=int) or 1, 1), history_pages)
        runs = (history_query.options(defer(ScanRun.dast_discovery_json), defer(ScanRun.dast_preflight_json),
                                     defer(ScanRun.code_coverage_json))
                .order_by(ScanRun.created_at.desc(), ScanRun.id.desc())
                .offset((history_page - 1) * 10).limit(10).all())
        for run in runs:
            run.repository_current = run.repository_generation == project.repository_generation
            run.is_incremental = run.scan_scope == "code" and run.scan_mode == "changed"
            summarize_history_run(run)
        return render_template(
            "overview.html", project=project, latest_run=latest_run, results_run=results_run,
            dast_results_run=dast_results_run, severity_counts=severity_counts,
            dast_severity_counts=dast_severity_counts, dast_result_cards=dast_result_cards,
            runs=runs, history_total=history_total, history_page=history_page, history_pages=history_pages,
            fixed_count=fixed_count, code_finding_count=len(findings),
            code_unverified_count=code_unverified_count, code_diff=code_diff,
            code_new_count=code_new_count,
            dast_new_count=dast_new_count, code_comparison_ready=code_comparison_ready,
            dast_comparison_ready=dast_comparison_ready, open_finding_count=open_finding_count,
            confirmed_fixed_count=confirmed_fixed_count,
            release_blocked=release_blocked, dast_auth_username_hint=dast_auth_username_hint,
            dast_auth_suggestions=dast_auth_suggestions, dast_architecture=dast_architecture,
            runtime_readiness=runtime_readiness, dast_runtime=dast_runtime,
            dast_readiness=dast_readiness,
            pending_changes=pending_changes,
        )

    @app.get("/project/<int:project_id>/scan-runs/<int:run_id>/status")
    @login_required
    @project_access_required
    def scan_status(project_id, run_id):
        db = session_factory()
        query = db.query(ScanRun.status).filter_by(project_id=project_id, id=run_id)
        if request.args.get("progress") == "1":
            row = query.add_columns(
                ScanRun.scan_scope, ScanRun.created_at, ScanRun.started_at, ScanRun.finished_at,
                ScanRun.task_limit_seconds, ScanRun.task_end_reason, ScanRun.task_timing_json,
                ScanRun.dast_preflight_json.isnot(None).label("has_preflight"),
            ).first()
            if not row:
                abort(404)
            tools = (db.query(ScanToolRun.status).filter_by(scan_run_id=run_id).all()
                     if row.status == "running" else [])
            response = jsonify(progress_snapshot(row, tools))
        else:
            status = query.scalar()
            if status is None:
                abort(404)
            response = jsonify(status=status)
        response.cache_control.no_store = True
        return response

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
        target = extra_origin = None
        panel = request.args.get("inventory_panel", "")
        opened_record = request.args.get("inventory_row", type=int)
        inventory_query = db_session.query(DastEndpointInventory).filter_by(
            project_id=project_id, repository_generation=generation,
        )
        if project.dast_target_url:
            try:
                target = validate_dast_target(project.dast_target_url)
                extra_origin = validate_dast_extra_origin(project.dast_extra_origin)
                # Scans and history deletion maintain materialized rows. Older
                # databases without any rows can still recover on this page.
                if inventory_query.with_entities(DastEndpointInventory.id).first() is None:
                    _bootstrap_dast_endpoint_inventory(db_session, project_id, target, extra_origin, generation)
                    db_session.commit()
            except ScannerError:
                db_session.rollback()
        records = inventory_query.all()
        if opened_record and not any(record.id == opened_record for record in records):
            abort(404)
        run_numbers = assign_project_scan_numbers(db_session, project_id)
        active_attempted, _active_runs, active_run_by_route = (
            _active_attempted_routes_from_history(
                db_session, project_id, generation, project.dast_target_url, for_display=True,
            ) if target else (set(), [], {})
        )
        compatible_runs = (db_session.query(ScanRun).filter(
            ScanRun.project_id == project_id, ScanRun.repository_generation == generation,
            ScanRun.scan_scope == "dast", ScanRun.status == "completed",
            ScanRun.dast_target_snapshot == project.dast_target_url,
        ).all()) if target else []
        compatible_runs.sort(key=lambda item: (item.created_at.isoformat() if item.created_at else "", item.id or 0))
        passive_by_url = passive_receipts_by_url(compatible_runs)
        auth_contexts = observed_auth_contexts(compatible_runs)
        latest_active = max((run for run in compatible_runs if run.scan_profile == "active"
                             and not is_discovery_only_active(run)),
                            key=lambda run: (run.created_at, run.id), default=None)
        latest_active_routes = {}
        latest_contract = (set(), set())
        if latest_active:
            try:
                latest_discovery = _snapshot(latest_active.dast_discovery_json)
                latest_contract = endpoint_contract(latest_discovery)
                latest_summary = summarize_run_routes(latest_discovery, evidence_backed_findings(latest_active.findings))
                if latest_summary:
                    latest_active_routes = {(row["method"], row["url"]): row for row in latest_summary["rows"]}
            except (TypeError, ValueError, AttributeError):
                latest_summary = None
        else:
            latest_summary = None
        active_auth_kinds = {}
        payload_history = {}
        request_value_history = {}
        route_finding_history = {}
        for prior_run in compatible_runs:
            active_auth_kinds[prior_run.id] = _snapshot(prior_run.dast_discovery_json).get("auth_context_kind")
        if opened_record:
            route_finding_history = group_route_finding_history(compatible_runs, evidence_backed_findings, summary_representatives)
            for prior_run in compatible_runs:
                try:
                    prior_discovery = _snapshot(prior_run.dast_discovery_json)
                    active_auth_kinds[prior_run.id] = prior_discovery.get("auth_context_kind")
                    valid_findings = evidence_backed_findings(prior_run.findings)
                    all_routes = summarize_run_routes(prior_discovery, valid_findings)
                    if prior_run.scan_profile == "active":
                        route_summary = all_routes
                        for row in (route_summary or {}).get("rows", []):
                            if row.get("request_values"):
                                request_value_history.setdefault((row["method"], row["url"]), []).append({
                                    **row["request_values"], "run_number": run_numbers.get(prior_run.id),
                                })
                            for payload in row.get("payloads", []):
                                payload_history.setdefault((row["method"], row["url"]), []).append({
                                    **payload, "run_number": run_numbers.get(prior_run.id),
                                })
                except (TypeError, ValueError, AttributeError):
                    pass
        scope_order = {"target": 0, "extra": 1, "auto": 2}
        scope_labels = {"target": "Target website", "extra": "Backend bổ sung", "auto": "Route từ Code Scan"}
        endpoint_rows = []
        known_keys = set()
        origins = {scope: (origin, dast_scope_key(origin))
                   for scope, origin in (("target", target), ("extra", extra_origin)) if origin}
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
            origin, target_key = origins.get(record.origin_scope, (None, None))
            if record.target_key != target_key:
                origin = None
            if not origin:
                seed_label, seed_class = "Chưa xác định origin", "neutral"
            elif record.seed_eligible and record.method == "GET":
                seed_label, seed_class = "Ứng viên seed GET", "ready"
            elif record.dynamic_path:
                seed_label, seed_class = "Route động: cần giá trị mẫu", "manual"
            else:
                seed_label, seed_class = "Chỉ lưu để theo dõi", "neutral"
            coverage = coverage_state(record)
            route_url = None
            passive_receipt = None
            if origin:
                route_url = _dast_seed_url_from_inventory_path(origin, record.path, (target, extra_origin))
                parts = urlsplit(origin)
                key = _discovery_url_key(urlunsplit((parts.scheme, parts.netloc, record.path, "", "")))
                passive_receipt = passive_by_url.get(key)
            active_key = _display_route_key(record.method, route_url) if route_url else None
            if active_key:
                known_keys.add(active_key)
            exact_id = _active_route_private_id(record.method, route_url) if route_url else None
            active_history_key = ((record.method, "hmac:" + exact_id)
                                  if exact_id and active_key and "{value}" in active_key[1] else active_key)
            if active_key and urlsplit(active_key[1]).path != urlsplit(route_url).path:
                # Normalized evidence cannot prove a particular concrete ID was checked.
                active_key = None
            if (not active_key and origin and record.origin_scope in {"target", "extra"}
                    and "{value}" in record.path):
                parts = urlsplit(origin)
                normalized_url = urlunsplit((parts.scheme, parts.netloc, record.path, "", ""))
                active_key = _display_route_key(record.method, normalized_url)
            context_labels = []
            if "public" in auth_contexts.get(active_key, set()):
                context_labels.append("Lượt công khai")
            if "authenticated" in auth_contexts.get(active_key, set()):
                context_labels.append("Lượt có tài khoản")
            active_run_id = active_run_by_route.get(active_history_key)
            latest_result = latest_active_routes.get(active_key)
            saved_codes = ([*latest_result["active_http_statuses"], *latest_result["http_statuses"]]
                           if latest_result else [])
            classification = endpoint_label(record.method, route_url, saved_codes, latest_contract)
            expanded = opened_record == record.id
            endpoint_rows.append({
                "record": record, "sources": sources or ["Chưa xác định nguồn"],
                "source_text": " ".join(sources).lower(),
                "scope_label": scope_labels[record.origin_scope] if origin else "Chưa xác định origin",
                "endpoint_label": classification,
                "seed_label": seed_label, "seed_class": seed_class, "coverage": coverage,
                "coverage_text": f"{coverage['label']} {coverage['reason']}".lower(),
                "last_seen_number": run_numbers.get(record.last_seen_run_id),
                "first_seen_number": run_numbers.get(record.first_seen_run_id),
                "active_run_id": active_run_id,
                "active_run_number": run_numbers.get(active_run_id),
                "active_auth_kind": active_auth_kinds.get(active_run_id),
                "passive_run_id": passive_receipt.get("run_id") if passive_receipt else None,
                "passive_run_number": run_numbers.get(passive_receipt.get("run_id")) if passive_receipt else None,
                "passive_auth_kind": passive_receipt.get("auth_kind") if passive_receipt else None,
                "auth_context_labels": context_labels,
                "latest_route_result": latest_result,
                "expanded": expanded,
                "payload_history": payload_history.get(active_key, []) if expanded else [],
                "request_value_history": request_value_history.get(active_key, []) if expanded else [],
                "historical_findings": [{"finding": finding, "run_number": run_numbers.get(finding.scan_run_id)}
                                        for finding in (route_finding_history.get(active_key, []) if expanded else [])],
                "latest_route_run_number": run_numbers.get(latest_active.id) if latest_active else None,
                "latest_route_evidence_incomplete": bool(latest_summary and latest_summary["evidence_incomplete"]),
            })
        request_only = {}
        legacy_only = {}
        if panel in {"requests", "legacy"}:
            for prior_run in compatible_runs:
                if prior_run.scan_profile != "active":
                    continue
                try:
                    prior_discovery = _snapshot(prior_run.dast_discovery_json)
                except (TypeError, ValueError):
                    continue
                for item in unmatched_active_requests(prior_discovery):
                    key = _display_route_key(item["method"], item["url"])
                    if not key or key in known_keys:
                        continue
                    entry = request_only.setdefault(key, {"method": item["method"], "url": item["url"],
                                                          "http_statuses": set(), "runs": {}})
                    entry["http_statuses"].update(item["http_statuses"])
                    entry["runs"][prior_run.id] = run_numbers.get(prior_run.id)
            for entry in request_only.values():
                entry["http_statuses"] = sorted(entry["http_statuses"])
            legacy_only = {}
            for prior_run in compatible_runs:
                try:
                    discovery = _snapshot(prior_run.dast_discovery_json)
                except (TypeError, ValueError):
                    continue
                if not is_legacy_active_discovery(prior_run, discovery):
                    continue
                for entry in entries_from_discovery(discovery, target, extra_origin):
                    origin = target if entry["origin_scope"] == "target" else extra_origin
                    url = _dast_seed_url_from_inventory_path(origin, entry["path"], (target, extra_origin)) if origin else None
                    key = _display_route_key(entry["method"], url) if url else None
                    if not key or key in known_keys or key in request_only:
                        continue
                    item = legacy_only.setdefault(key, {"method": key[0], "url": key[1], "runs": {}})
                    item["runs"][prior_run.id] = run_numbers.get(prior_run.id)
        inventory = endpoint_inventory_summary(db_session, project_id, generation)
        inventory["active_attempted"] = sum(bool(item["active_run_id"]) for item in endpoint_rows)
        filters = {field: (request.args.get(field) or "").strip()[:160]
                   for field in ("inventory_q", "inventory_source", "inventory_seed", "inventory_coverage", "inventory_active")}
        search = filters["inventory_q"].casefold()
        matches = []
        for row in endpoint_rows:
            searchable = " ".join((row["record"].method, row["record"].path, row["source_text"],
                                   row["scope_label"], row["coverage_text"])).casefold()
            if ((not search or search in searchable)
                and (not filters["inventory_source"] or filters["inventory_source"] in row["source_text"])
                and filters["inventory_seed"] in ("", row["seed_class"])
                and filters["inventory_coverage"] in ("", row["coverage"]["key"])
                and filters["inventory_active"] in ("", "sent" if row["active_run_id"] else "unconfirmed")):
                matches.append(row)

        def inventory_url(anchor=None, **changes):
            allowed = (*filters, "inventory_page", "inventory_panel", "inventory_row", "probe_page",
                       "legacy_page", "probe_q", "legacy_q", "reference_run", "from_date", "to_date")
            params = {key: request.args[key] for key in allowed if key in request.args}
            params.update(changes)
            return url_for("dast_inventory", project_id=project_id, _anchor=anchor, **params)

        def bounded_rows(rows, argument, size=30):
            pages = max(1, (len(rows) + size - 1) // size)
            page = min(max(request.args.get(argument, 1, type=int), 1), pages)
            return rows[(page - 1) * size:page * size], page, pages

        page_rows, page, pages = bounded_rows(matches, "inventory_page")
        def matching_observations(observations, argument):
            search_term = (request.args.get(argument) or "").strip()[:160].casefold()
            return [observations[key] for key in sorted(observations)
                    if not search_term or search_term in " ".join(key).casefold()]

        probe_rows, probe_page, probe_pages = bounded_rows(matching_observations(request_only, "probe_q"), "probe_page")
        legacy_rows, legacy_page, legacy_pages = bounded_rows(matching_observations(legacy_only, "legacy_q"), "legacy_page")
        include_active_history = panel == "history" or any(
            key in request.args for key in ("reference_run", "from_date", "to_date"))
        return render_template(
            "dast_inventory.html", project=project, inventory=inventory, endpoint_rows=page_rows,
            generation=generation, matches=len(matches), endpoint_page=page, endpoint_pages=pages,
            filters=filters, inventory_url=inventory_url, inventory_panel=panel,
            unmatched_requests=probe_rows, probe_page=probe_page, probe_pages=probe_pages,
            legacy_discoveries=legacy_rows, legacy_page=legacy_page, legacy_pages=legacy_pages,
            unmatched_request_count=len(request_only), legacy_discovery_count=len(legacy_only),
            has_dast_history=bool(compatible_runs),
            active_evidence=aggregate_active_evidence(
                compatible_runs, evidence_backed_findings, finding_summary_groups,
                reference_run_id=request.args.get("reference_run", type=int),
                from_date=request.args.get("from_date"), to_date=request.args.get("to_date"),
            ) if include_active_history else None,
        )
