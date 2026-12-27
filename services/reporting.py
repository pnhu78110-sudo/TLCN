"""Build evidence-backed project reports."""

import json
from urllib.parse import urlsplit

from sqlalchemy.orm import selectinload

from core.task_lifetime import task_note
from models import DastEndpointInventory, Project, ScanRun
from dast.dast_coverage import (_safe_comparison_display_url, observed_auth_contexts, summarize_run_routes,
                                summarize_baseline_url_progress, summarize_active_route_progress)
from dast.dast_endpoint_inventory import coverage_state, scope_key
from scanning.severity_evidence import severity_evidence, unverified_target_finding_count
from repository.repository_policy import repository_url_for_display
from services.fixed_statistics import confirmed_fix_findings, covered_dast_fix_groups
from dast.dast_auth_context import latest_dast_context_runs, auth_context_label
from dast.saved_evidence_view import active_summary, current_finding_status, is_discovery_only_active, unresolved_active_history
from services.consolidated_report import RESULT_STATUSES, build_sections, scan_label


from services.report_rendering import (
    render_docx,
    render_markdown,
    render_pdf,
)


class ReportService:
    """Report logic with explicit dependencies from the Flask layer."""

    def __init__(
        self,
        *,
        assign_project_scan_numbers,
        evidence_backed_findings,
        summary_representatives,
        finding_summary_groups,
        is_empty_stopped_result,
        severity_order,
        format_vietnam_time,
        finding_status_label,
    ):
        self.assign_project_scan_numbers = assign_project_scan_numbers
        self.evidence_backed_findings = evidence_backed_findings
        self.summary_representatives = summary_representatives
        self.finding_summary_groups = finding_summary_groups
        self.is_empty_stopped_result = is_empty_stopped_result
        self.severity_order = severity_order
        self.format_vietnam_time = format_vietnam_time
        self.finding_status_label = finding_status_label

    def build_data(self, db_session, project_id, scan_scope: str = "all",
                   scan_run_id: int | None = None, *, preview=False):
        """Build presentation-safe metrics for the consolidated view or one run."""
        if scan_scope not in {"code", "dast", "all"}:
            raise ValueError("Invalid report scope")
        project = db_session.get(Project, project_id)
        if not project:
            raise ValueError("Project not found")
        run_numbers = self.assign_project_scan_numbers(db_session, project_id)
        runs_query = db_session.query(ScanRun).filter(
            ScanRun.project_id == project_id,
            ScanRun.repository_generation == project.repository_generation,
            ScanRun.status.in_(RESULT_STATUSES | {"failed", "cancelled"} if scan_run_id is not None else RESULT_STATUSES),
        )
        selected_run = None
        if scan_run_id is not None:
            selected_run = runs_query.filter(ScanRun.id == scan_run_id).first()
            if not selected_run:
                raise ValueError("Scan run không tồn tại hoặc chưa có dữ liệu để xuất báo cáo")
            # A per-run report must use only this exact run, including a narrow
            # changed-file scan. It must never silently add global DAST/code data.
            usable_runs = [selected_run]
        else:
            if scan_scope != "all":
                runs_query = runs_query.filter(ScanRun.scan_scope == scan_scope)
                if scan_scope == "code":
                    runs_query = runs_query.filter(ScanRun.scan_mode == "full")
            if not preview:
                runs_query = runs_query.options(selectinload(ScanRun.tool_runs))
            usable_runs = runs_query.order_by(ScanRun.created_at.desc(), ScanRun.id.desc()).all()

        verified_dast_runs = {}
        fixed_scope = selected_run.scan_scope if selected_run else scan_scope
        confirmed_fixes = confirmed_fix_findings(
            db_session, project, self.finding_summary_groups, scope=fixed_scope,
            source_run_id=selected_run.id if selected_run else None, verified_dast_runs=verified_dast_runs,
        )
        if selected_run:
            latest_code_run = selected_run if selected_run.scan_scope == "code" else None
            latest_dast_runs = [selected_run] if selected_run.scan_scope == "dast" else []
            latest_dast_run = latest_dast_runs[0] if latest_dast_runs else None
            latest_results_run = selected_run
            all_latest_findings = list(selected_run.findings) if selected_run.status in RESULT_STATUSES else []
        else:
            code_candidates = [run for run in usable_runs if run.scan_scope == "code" and run.scan_mode == "full"]
            latest_code_run = next((run for run in code_candidates if not self.is_empty_stopped_result(run)),
                                   code_candidates[0] if code_candidates else None)
            latest_dast_runs = latest_dast_context_runs(usable_runs, project.dast_target_url, self.is_empty_stopped_result)
            latest_dast_run = next(iter(latest_dast_runs), None)
            sources = ([latest_code_run] if latest_code_run else []) + latest_dast_runs
            latest_results_run = max(sources, key=lambda run: (run.created_at, run.id), default=None)
            all_latest_findings = [finding for run in sources for finding in run.findings]
            if scan_scope != "code":
                all_latest_findings.extend(unresolved_active_history(
                    usable_runs, latest_dast_runs, project.dast_target_url,
                    self.evidence_backed_findings, self.finding_summary_groups, verified_dast_runs=verified_dast_runs))

        evidence_findings = self.evidence_backed_findings(all_latest_findings)
        finding_groups = self.finding_summary_groups(evidence_findings)
        latest_findings = self.summary_representatives(evidence_findings)
        covered = covered_dast_fix_groups(
            self.finding_summary_groups(evidence_findings + list(verified_dast_runs)), verified_dast_runs,
        )
        def status(item):
            return current_finding_status(item, verified_dast_runs)

        displayed_status = {item.id: "fixed" if item.id in covered else status(item) for item in latest_findings}
        open_statuses = {"new", "assigned", "in_progress", "reassignment_requested", "pending_verification"}
        open_group_count = 0
        for group, representative in zip(finding_groups, latest_findings, strict=True):
            pending = [item for item in group if item.id not in covered and status(item) not in {"fixed", "ignored"}]
            if any(item.severity != "informational" for item in pending):
                open_group_count += 1
            if selected_run:
                continue
            # Keep ongoing work visible on the grouped report row.
            work = [item for item in pending if status(item) in open_statuses and status(item) != "new"]
            if work:
                displayed_status[representative.id] = status(min(work, key=lambda item: item.id))
            elif pending and displayed_status[representative.id] not in open_statuses:
                displayed_status[representative.id] = "new"
        severity_counts = {key: 0 for key in (
            "critical", "high", "medium", "low", "unknown", "informational"
        )}
        status_counts = {key: 0 for key in (
            "new", "assigned", "in_progress", "reassignment_requested",
            "pending_verification", "fixed", "ignored",
        )}
        tool_counts = {}
        for finding in latest_findings:
            if finding.severity in severity_counts:
                severity_counts[finding.severity] += 1
            if displayed_status[finding.id] in status_counts:
                status_counts[displayed_status[finding.id]] += 1
            tool_counts[finding.tool] = tool_counts.get(finding.tool, 0) + 1

        all_runs = ([selected_run] if selected_run and (preview or selected_run.scan_scope == "code") else
                    db_session.query(ScanRun).filter_by(project_id=project_id)
                    .order_by(ScanRun.created_at.desc(), ScanRun.id.desc()).all())
        report_runs = [item for item in [latest_code_run, *latest_dast_runs] if item]
        recent_runs = [selected_run] if selected_run else [
            run for run in all_runs if run.repository_generation == project.repository_generation
            and run.status in RESULT_STATUSES
        ][:8]
        history_evidence = {}
        recent_run_counts = {}
        recent_run_evidence_counts = {}
        counted_runs = ([selected_run] if selected_run else
                        list(dict.fromkeys(recent_runs + report_runs)) if preview else all_runs)
        for run in counted_runs:
            if run.status in RESULT_STATUSES:
                evidence = evidence_findings if selected_run else self.evidence_backed_findings(run.findings)
                if not evidence and run.status != "completed":
                    continue
                history_evidence[run.id] = evidence
                recent_run_evidence_counts[run.id] = len(evidence)
                recent_run_counts[run.id] = len(latest_findings) if selected_run else len(self.finding_summary_groups(evidence))
        evidence_count_by_run = {run.id: recent_run_evidence_counts.get(run.id) for run in report_runs}
        finding_count_by_run = {run.id: recent_run_counts.get(run.id) for run in report_runs}
        report_notice = self.selected_run_notice(selected_run)
        from dast.dast_auth_context import _snapshot
        snapshots = {run.id: _snapshot(run.dast_discovery_json) for run in latest_dast_runs} if not preview else {}
        dast_route_summaries = []
        dast_progress = []
        for run in latest_dast_runs if selected_run and selected_run.status in RESULT_STATUSES and not preview else ():
            discovery = snapshots[run.id]
            history = ([item for item in reversed(all_runs)
                        if item.id != run.id and item.scan_scope == "dast"
                        and item.repository_generation == run.repository_generation
                        and item.status == "completed" and item.created_at
                        and item.dast_target_snapshot == run.dast_target_snapshot
                        and (item.created_at, item.id) < (run.created_at, run.id)]
                       if run.dast_target_snapshot and run.created_at else [])
            if run.scan_profile == "baseline":
                progress = summarize_baseline_url_progress(run, history, evidence_findings)
            elif run.scan_profile == "active":
                progress = summarize_active_route_progress(
                    run, history, evidence_findings,
                    retained_run_ids=run_numbers,
                )
            else:
                progress = None
            if progress is None:
                summary = summarize_run_routes(discovery, evidence_findings)
                if summary:
                    dast_route_summaries.append({"run": run, "summary": summary})
            else:
                dast_progress.append({"run": run, "progress": progress, "discovery": discovery})
        inventory_rows = []
        if not preview and not selected_run and scan_scope != "code" and project.dast_target_url:
            from scanning.pipeline import (_active_attempted_routes_from_history, _active_only_inventory_keys, _active_route_url_key,
                                           _active_route_private_id,
                                           _dast_seed_url_from_inventory_path, validate_dast_target,
                                           validate_dast_extra_origin, ScannerError)
            try:
                target = validate_dast_target(project.dast_target_url)
                extra = validate_dast_extra_origin(project.dast_extra_origin)
                active_only = _active_only_inventory_keys(db_session, project_id, target, extra, project.repository_generation)
                _, _, active_runs = _active_attempted_routes_from_history(
                    db_session, project_id, project.repository_generation, project.dast_target_url, for_display=True)
                compatible = [run for run in all_runs if run.scan_scope == "dast" and run.status == "completed"
                              and run.repository_generation == project.repository_generation
                              and run.dast_target_snapshot == project.dast_target_url]
                contexts = observed_auth_contexts(compatible)
                for record in db_session.query(DastEndpointInventory).filter_by(
                        project_id=project_id, repository_generation=project.repository_generation).all():
                    if ((record.origin_scope, record.target_key, record.method, record.path) in active_only
                            and not record.source_code and not record.source_openapi):
                        continue
                    if record.origin_scope == "target" and record.target_key != scope_key(target):
                        continue
                    if record.origin_scope == "extra" and (not extra or record.target_key != scope_key(extra)):
                        continue
                    origin = {"target": target, "extra": extra}.get(record.origin_scope)
                    url = _dast_seed_url_from_inventory_path(origin, record.path, (target, extra)) if origin else None
                    key = _active_route_url_key(record.method, url) if url else None
                    route_id = _active_route_private_id(record.method, url) if url else None
                    active_key = ((record.method, "hmac:" + route_id)
                                  if route_id and key and "{value}" in key[1] else key)
                    safe_path = _active_route_url_key(record.method, "http://sentriai.invalid" + record.path)
                    if not safe_path:
                        continue
                    sources = [label for present, label in ((record.source_code, "Code Scan"),
                               (record.source_openapi, "OpenAPI"), (record.source_dast, "ZAP")) if present]
                    observed = contexts.get(key, set())
                    inventory_rows.append({"method": record.method, "path": urlsplit(safe_path[1]).path,
                                           "sources": ", ".join(sources) or "Chưa xác định",
                                           "scope": {"target": "Target", "extra": "Backend"}.get(record.origin_scope, "Chưa rõ origin"),
                                           "state": coverage_state(record)["label"],
                                           "context": ", ".join(label for kind, label in (("public", "Không dùng tài khoản"), ("authenticated", "Có tài khoản")) if kind in observed) or "Chưa xác định",
                                           "active_run": run_numbers.get(active_runs.get(active_key))})
                inventory_rows.sort(key=lambda item: (item["scope"], item["path"], item["method"]))
            except (ScannerError, TypeError, ValueError):
                inventory_rows = []
        data = {
            "report_mode": "selected_run" if selected_run else "consolidated",
            "selected_run": selected_run,
            "result_available": bool(latest_findings or any(
                run.status == "completed" and not unverified_target_finding_count(run.findings)
                and (not run.tool_runs or any(tool.status == "completed" for tool in run.tool_runs))
                for run in report_runs)),
            "limited_runs": [run for run in report_runs if run.status in {"partial", "stopped"}],
            "source_runs": report_runs,
            "open_finding_count": open_group_count,
            "workflow_counts": {self.finding_status_label(key): value for key, value in status_counts.items()},
            "displayed_status_labels": {key: self.finding_status_label(value) for key, value in displayed_status.items()},
            "is_incremental": bool(
                selected_run and selected_run.scan_scope == "code"
                and selected_run.scan_mode == "changed"
            ),
            "report_notice": report_notice,
            "latest_run": latest_results_run,
            "latest_code_run": latest_code_run,
            "latest_dast_run": latest_dast_run,
            "latest_dast_runs": latest_dast_runs,
            "finding_occurrences": {item.id: group for group in finding_groups for item in group}
                                   if not preview else {},
            "finding_count_by_run": finding_count_by_run,
            "evidence_count_by_run": evidence_count_by_run,
            "latest_findings": sorted(
                latest_findings, key=lambda finding: self.severity_order.get(finding.severity, 9)
            ),
            "severity_counts": severity_counts,
            "status_counts": status_counts,
            "displayed_status": displayed_status,
            "confirmed_fixed_count": len(confirmed_fixes),
            "tool_counts": dict(sorted(tool_counts.items(), key=lambda item: (-item[1], item[0]))),
            "all_runs": all_runs,
            "scan_labels": {run.id: scan_label(run, include_preset=False) for run in all_runs},
            "recent_runs": recent_runs,
            "recent_run_counts": recent_run_counts,
            "recent_run_evidence_counts": recent_run_evidence_counts,
            "dast_route_summaries": dast_route_summaries,
            "dast_progress": dast_progress,
            "dast_snapshots": snapshots,
            "dast_inventory_rows": inventory_rows,
            "total_findings": len(latest_findings),
            "deduplicated_dast_evidence_count": len(evidence_findings) - len(latest_findings),
            "unverified_finding_count": unverified_target_finding_count(all_latest_findings),
            "open_high_count": sum(
                1 for finding in latest_findings
                if finding.severity in {"critical", "high"}
                and displayed_status[finding.id] not in {"fixed", "ignored"}
            ),
        }
        if not selected_run:
            data["sections"] = build_sections(
                project, data, [finding for run in all_runs
                                if run.repository_generation == project.repository_generation
                                for finding in history_evidence.get(run.id, ())],
                self.finding_summary_groups, self.format_vietnam_time, preview=preview,
            )
        return data

    @staticmethod
    def selected_run_notice(selected_run) -> str:
        """State the boundary of a per-run report without overstating coverage."""
        if not selected_run:
            return ""
        if selected_run.status in {"failed", "cancelled"}:
            return "Lượt thất bại hoặc đã hủy chỉ có thông tin trạng thái, không có kết luận bảo mật."
        if selected_run.scan_scope == "code" and selected_run.scan_mode == "changed":
            paths = [line.strip() for line in (selected_run.code_scan_include_paths or "").splitlines()
                     if line.strip()]
            displayed = ", ".join(paths)
            scope = f" Phạm vi đã xác nhận: {displayed}." if displayed else ""
            return (
                "Chỉ tính các tệp thay đổi đã chọn. Kết quả này không đủ để xác minh khắc phục trên toàn dự án."
                + scope
            )
        if selected_run.scan_scope == "code":
            return "Mã nguồn tại bản ghi Git của lượt đã chọn."
        if is_discovery_only_active(selected_run):
            return "Lượt này chỉ khám phá và phân tích thụ động theo kế hoạch đã lưu."
        return "Chỉ tính bằng chứng DAST của lượt đã chọn."

    def source_descriptions(self, data: dict) -> list[str]:
        """Describe report sources and their completion state."""
        sources = []
        selected_run = data.get("selected_run")
        if selected_run:
            if selected_run.scan_scope == "code":
                mode = "phần thay đổi" if selected_run.scan_mode == "changed" else "toàn bộ commit"
                sources.append(
                    f"Code Scan {mode} · Lượt #{selected_run.display_number} · "
                    f"{self.format_vietnam_time(selected_run.created_at)} · Trạng thái: {selected_run.status}"
                )
            else:
                profile = scan_label(selected_run, include_preset=False)
                sources.append(
                    f"{profile} · Lượt #{selected_run.display_number} · {auth_context_label(selected_run)} · "
                    f"{self.format_vietnam_time(selected_run.created_at)} · Trạng thái: {selected_run.status}"
                    + (f" · {_safe_comparison_display_url(selected_run.dast_target_snapshot)}"
                       if selected_run.dast_target_snapshot else "")
                )
            if note := task_note(selected_run):
                sources.append(note)
            return sources
        code_run = data.get("latest_code_run")
        if code_run:
            sources.append(
                f"Code Scan · Lượt #{code_run.display_number} · "
                f"{self.format_vietnam_time(code_run.created_at)} · Trạng thái: {code_run.status}"
            )
        for run in data.get("latest_dast_runs", []):
            profile = scan_label(run, include_preset=False)
            sources.append(
                f"{profile} · Lượt #{run.display_number} · {auth_context_label(run)} · "
                f"{self.format_vietnam_time(run.created_at)} · Trạng thái: {run.status}"
                + (f" · {_safe_comparison_display_url(run.dast_target_snapshot)}" if run.dast_target_snapshot else "")
            )
        return sources

    @staticmethod
    def run_details(run):
        """Describe saved scan facts without credentials or request data."""
        from scanning.pipeline import _active_route_url_key
        details = []
        if run.scan_scope == "code":
            details.append(f"Commit: {run.commit_hash}" if run.commit_hash else "Commit: chưa lưu")
        else:
            safe_target = _active_route_url_key("GET", run.dast_target_snapshot or "")
            details.append(f"Target: {safe_target[1]}" if safe_target else "Target: chưa lưu")
            details.append(scan_label(run))
            if run.scan_profile == "active":
                try:
                    discovery = json.loads(run.dast_discovery_json or "{}")
                except (TypeError, ValueError):
                    discovery = {}
                state, duration = active_summary(run, discovery if isinstance(discovery, dict) else {})
                details.append(state + (f" · {duration} giây Active" if duration is not None else ""))
        try:
            seconds = int((run.finished_at - run.started_at).total_seconds()) if run.finished_at and run.started_at else None
        except TypeError:
            seconds = None
        details.append(f"Thời lượng: {seconds} giây" if seconds is not None and seconds >= 0 else "Thời lượng: chưa xác định")
        tools = [f"{item.tool}: {item.status}" for item in run.tool_runs]
        details.append("Công cụ: " + (", ".join(tools) if tools else "chưa lưu trạng thái"))
        return details

    @staticmethod
    def coverage_lines(data):
        run = data.get("latest_code_run")
        try:
            coverage = json.loads(run.code_coverage_json) if run and run.code_coverage_json else None
        except (TypeError, ValueError):
            coverage = None
        if not isinstance(coverage, dict):
            return []
        total = coverage.get("total")
        lines = [f"Số file được kiểm kê: {total if isinstance(total, int) and not isinstance(total, bool) else 'chưa lưu'}."]
        counts = coverage.get("counts")
        for tool, groups in counts.items() if isinstance(counts, dict) else ():
            if isinstance(groups, dict):
                lines.append(f"{tool}: " + "; ".join(f"{label}: {count}" for label, count in groups.items()))
        return lines

    @staticmethod
    def progress_lines(entry):
        run, progress, discovery = entry["run"], entry["progress"], entry["discovery"]
        processing = discovery.get("url_processing")
        urls = processing.get("unique_urls") if isinstance(processing, dict) else None
        if type(urls) is not int or urls < 0:
            urls = discovery.get("total")
        requests = discovery.get("requests")
        requests = requests.get("total") if isinstance(requests, dict) else None
        lines = [f"URL khám phá: {urls if isinstance(urls, int) else 'chưa lưu'}; "
                 f"cặp phương thức–URL khám phá: {requests if isinstance(requests, int) else 'chưa lưu'}."]
        rows = progress.get("rows", [])
        if run.scan_profile == "baseline":
            rows = [row for row in rows if not row.get("comparison_only")]
            lines.append(f"URL trong danh sách đến lượt này: {len(rows)}; có biên nhận phân tích thụ động: "
                         f"{sum(bool(row.get('passive_run_id')) for row in rows)}; "
                         f"có thể dùng GET ở chế độ ngắn: {sum(bool(row.get('active_eligible')) for row in rows)}; "
                         f"chỉ chế độ Chuyên sâu: {sum(bool(row.get('active_deep_only')) for row in rows)}.")
        else:
            current = (sum(row.get('state') == 'current' for row in rows)
                       if progress.get('receipt_confirmed') else 'chưa xác định')
            lines.append(f"Nhóm đường dẫn trong danh sách có yêu cầu Active ở lượt này: {current}; "
                         f"đã ghi nhận ở lượt trước: {sum(row.get('state') == 'previous' for row in rows)}; "
                         f"chưa đủ bằng chứng hoặc cần xem xét: "
                         f"{sum(row.get('state') in {'pending', 'unknown', 'manual', 'other'} for row in rows)}.")
        if progress.get("incomplete"):
            lines.append("Dữ liệu tiến độ chưa đầy đủ.")
        return lines

    @staticmethod
    def progress_rows(entry):
        run, progress = entry["run"], entry["progress"]
        result = []
        for row in progress.get("rows", []):
            if row.get("comparison_only"):
                continue
            if run.scan_profile == "baseline":
                passive = (f"Đã ghi nhận · lượt {run.display_label_for(row['passive_run_id'])}"
                           if row.get("passive_run_id") else "Chưa xác định")
                active = ("Có thể dùng GET" if row.get("active_eligible") else
                          "Chỉ dùng ở chế độ Chuyên sâu" if row.get("active_deep_only") else "Không dùng làm điểm bắt đầu")
                statuses = row.get("get_http_statuses") or []
                if statuses:
                    active += " · HTTP " + ", ".join(map(str, statuses))
                finding = "Có cảnh báo liên quan" if row.get("finding_id") else "Không có liên kết"
                result.append(("URL", row["url"], passive, f"{active}: {row.get('active_seed_reason', '')}", finding))
            else:
                state = {"current": "Đã gửi yêu cầu ở lượt này", "previous": "Đã gửi yêu cầu ở lượt trước",
                         "other": "Ngữ cảnh xác thực khác",
                         "pending": "Chưa có bằng chứng", "unknown": "Chưa xác định",
                         "manual": "Cần xem xét"}.get(row.get("state"), "Chưa xác định")
                if "{value}" in row.get("url", "") and row.get("state") in {"current", "previous"}:
                    state = "Đã gửi yêu cầu cho nhóm đường dẫn"
                origin = (f"{row['source_label']} · lượt {run.display_label_for(row['source_run_id'])}"
                          if row.get("source_run_id") else "Chưa xác định")
                request_values = row.get("request_values") or {}
                for sample in request_values.get("samples", []):
                    origin += f" · {sample['location']}"
                    if sample.get("http_statuses"):
                        origin += " · HTTP " + ", ".join(map(str, sample["http_statuses"]))
                if request_values.get("masked_count"):
                    origin += f" · Đã che {request_values['masked_count']} giá trị"
                if request_values.get("truncated"):
                    origin += " · Dữ liệu chưa đầy đủ"
                finding = (str(row["finding_count"]) if row.get("finding_count") else
                           "Chưa đủ dữ liệu" if progress.get("evidence_incomplete") else "Không có liên kết")
                result.append((row["method"], row["url"], state, origin, finding))
        return result

    def markdown(self, project, data):
        return render_markdown(self, project, data)

    def docx(self, project, data):
        return render_docx(self, project, data)

    def pdf(self, project, data):
        return render_pdf(self, project, data)
