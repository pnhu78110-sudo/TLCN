"""Shared sections for the consolidated report, independent of export format."""

import json
from collections import defaultdict
from urllib.parse import urlencode, urlsplit

from core.task_lifetime import STATUS_LABELS, task_note
from dast.dast_auth_context import auth_context_label
from dast.dast_config import dast_preset_label
from dast.dast_coverage import _discovery_url_key, _safe_comparison_display_url, matched_active_requests
from dast.dast_endpoint_inventory import is_legacy_active_discovery
from dast.finding_presentation import group_informational_findings, is_dast_informational
from dast.saved_evidence_view import is_discovery_only_active, plan_identity, receipt_context_matches
from scanning.severity_evidence import severity_evidence
from services.ai_service import redact_sensitive_text

RESULT_STATUSES = {"completed", "partial", "stopped"}
SEVERITY_LABELS = {
    "critical": "Critical", "high": "High", "medium": "Medium", "low": "Low",
    "informational": "Informational", "unknown": "Chưa xác định",
}


def _object(value):
    return value if isinstance(value, dict) else {}


def _records(value):
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _saved_object(value):
    try:
        data = json.loads(value or "{}")
    except (TypeError, ValueError):
        return {}
    return _object(data)


def report_text(value):
    return redact_sensitive_text(str(value or ""), max_length=None)


def report_title(project):
    return f"Báo cáo tổng hợp bảo mật — {report_text(project.name)}"


def scan_label(run, *, include_preset=True):
    if run.scan_scope == "code":
        return "Code Scan · Phần thay đổi" if run.scan_mode == "changed" else "Code Scan · Toàn bộ"
    profile = {"baseline": "Baseline", "active": "Active"}.get(run.scan_profile, "Cũ")
    preset = ""
    if include_preset and run.scan_profile == "active" and run.dast_scan_preset:
        preset = f" · {dast_preset_label(run.dast_scan_preset)}"
    activity = " · Chỉ khám phá" if is_discovery_only_active(run) else ""
    return f"DAST {profile}{preset}{activity}"


def _location(finding):
    if not finding.file_path:
        return "—"
    if finding.scan_run.scan_scope == "dast":
        return _safe_comparison_display_url(finding.file_path)
    suffix = f":{finding.line_number}" if finding.line_number is not None else ""
    return report_text(finding.file_path) + suffix


def _evidence_history(current, all_evidence, group_findings):
    """Link saved occurrences without treating historical-only issues as current."""
    ids = {finding.id for finding in current}
    history = {}
    dast_groups = group_findings(finding for finding in all_evidence if finding.scan_run.scan_scope == "dast")
    for group in dast_groups:
        for finding in group:
            if finding.id in ids:
                history[finding.id] = group

    # Require the saved identity and exact occurrence for Code Scan references.
    # This avoids assigning one historical SAST hit to several current locations.
    code = defaultdict(list)
    for finding in all_evidence:
        if finding.scan_run.scan_scope == "code" and finding.fingerprint and finding.file_path:
            code[(finding.scan_run.repository_generation, finding.tool, finding.fingerprint,
                  finding.file_path, finding.line_number)].append(finding)
    for finding in current:
        key = (finding.scan_run.repository_generation, finding.tool, finding.fingerprint,
               finding.file_path, finding.line_number)
        if finding.scan_run.scan_scope == "code" and key in code:
            history[finding.id] = code[key]
    return history


def _finding_row(finding, history, current_ids, data):
    receipts = []
    by_run = defaultdict(list)
    for item in history:
        by_run[item.scan_run].append(item.id)
    for run, ids in sorted(by_run.items(), key=lambda entry: entry[0].display_number, reverse=True):
        label = f"#{run.display_number} {scan_label(run)}"
        if run.scan_scope == "dast":
            label += f" · {auth_context_label(run)}"
        if run.id not in current_ids:
            label += " · Lịch sử"
        receipts.append((label, sorted(ids)))
    evidence = severity_evidence(finding)
    references = " | ".join(f"{label}: " + ", ".join(f"#{item_id}" for item_id in ids)
                            for label, ids in receipts)
    basis = " · ".join(report_text(value) for value in (finding.rule_id, evidence.get("original")) if value)
    return {
        "values": [report_text(finding.title), _location(finding),
                   f"{finding.tool} · {SEVERITY_LABELS.get(finding.severity, finding.severity)}",
                   data["displayed_status_labels"][finding.id],
                   f"{basis}. {references}" if basis else references],
        "finding_id": finding.id,
        "receipts": receipts,
        "basis": basis,
    }


def _dast_summary(snapshots, inventory_count, finding_count):
    origins = defaultdict(lambda: {"urls": set(), "requests": set(), "active": set()})
    saved = {"urls": False, "requests": False, "active": False}
    incomplete = False

    def record(key, field, method=None):
        if not key:
            return False
        parsed = urlsplit(key)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        origins[origin][field].add((method, key) if method else key)
        return True

    for run, discovery in snapshots:
        urls = discovery.get("urls")
        requests = _object(discovery.get("requests"))
        legacy = is_legacy_active_discovery(run, discovery)
        if isinstance(urls, list) and not legacy:
            saved["urls"] = True
            for url in urls:
                incomplete |= not record(_discovery_url_key(url), "urls")
        else:
            incomplete = True
        if isinstance(requests.get("items"), list):
            saved["requests"] = True
            total = requests.get("total")
            incomplete |= type(total) is int and total > len(requests["items"])
            for item in requests["items"]:
                method = item.get("method") if isinstance(item, dict) else None
                if isinstance(method, str) and method:
                    incomplete |= not record(_discovery_url_key(item.get("url")), "requests", method.upper())
        else:
            incomplete = True
        incomplete |= bool(discovery.get("truncated") or requests.get("truncated"))
        receipt = _object(discovery.get("active_routes"))
        if (run.scan_profile == "active" and not is_discovery_only_active(run) and receipt.get("receipt_available")
                and receipt.get("evidence") == "zap_har_after_active_marker"):
            if (receipt.get("receipt_truncated") or not isinstance(receipt.get("attempted"), list)
                    or not receipt_context_matches(run, discovery)):
                incomplete = True
                continue
            saved["active"] = True
            for item in matched_active_requests(discovery):
                identity = plan_identity(item, run, discovery)
                if not identity:
                    incomplete = True
                    continue
                address = urlsplit(identity[1])
                origins[f"{address.scheme}://{address.netloc}"]["active"].add(identity)

    headers = ("Origin", "URL khám phá", "Cặp phương thức–URL khám phá", "Cặp có request Active khớp")
    fields = ("urls", "requests", "active")
    rows = [{"values": [origin, *(len(routes[key]) if saved[key] else "Chưa lưu" for key in fields)]}
            for origin, routes in sorted(origins.items())]
    rows.append({"values": ["Tổng", *(sum(len(routes[key]) for routes in origins.values())
                                       if saved[key] else "Chưa lưu" for key in fields)]})
    lines = [f"{finding_count} phát hiện DAST trong kết quả hiện tại · {inventory_count} mục trong danh sách endpoint.",
             "Các cặp phương thức–URL được đếm theo định danh đã lưu. Một cặp có thể có nhiều yêu cầu HTTP."]
    if incomplete:
        lines.append("Một số snapshot thiếu danh sách, đã rút gọn hoặc không đủ căn cứ để đối chiếu URL. "
                     "Số liệu chỉ tính các định danh đối chiếu được.")
    return lines, headers, rows


def _api_rows(code_run, snapshots):
    coverage = _saved_object(code_run.code_coverage_json) if code_run else {}
    catalog = _object(_object(coverage.get("routes")).get("api_documents"))
    documents = {}
    for doc in _records(catalog.get("documents")):
        if doc.get("file"):
            documents[("repository", doc["file"])] = (doc, [f"Code Scan #{code_run.display_number}"], [])

    for run, discovery in snapshots:
        guidance = _object(discovery.get("scan_guidance", discovery.get("seed_guidance")))
        if not catalog and (not code_run or guidance.get("code_run_id") == code_run.id):
            for doc in _records(_object(guidance.get("repository_api_documents")).get("documents")):
                if doc.get("file"):
                    entry = documents.setdefault(("repository", doc["file"]), (doc, [], []))
                    entry[1].append(f"DAST #{run.display_number}")
        runtime = _records(discovery.get("openapi_sources"))
        job = _object(discovery.get("openapi_job"))
        for doc in runtime:
            source = doc.get("source_url")
            identity = _discovery_url_key(source)
            key = ("runtime", identity or source or doc.get("origin"), run.id if source and not identity else None)
            entry = documents.setdefault(key, (doc, [], []))
            entry[1].append(f"DAST #{run.display_number}")
            if job.get("job_finished") and doc.get("status") == "candidate":
                result = "ZAP báo hoàn tất" if len(runtime) == 1 else "ZAP báo hoàn tất bước nhập chung"
                entry[2].append(f"#{run.display_number} {result}")
            elif discovery.get("openapi_import_attempted") and doc.get("status") == "candidate":
                entry[2].append(f"#{run.display_number} đã lên kế hoạch")

    rows = []
    for key, (doc, runs, imports) in documents.items():
        repository = key[0] == "repository"
        source = (report_text(doc.get("file")) if repository else
                  _safe_comparison_display_url(doc.get("source_url") or doc.get("origin")))
        state = ("Đã đọc" if doc.get("valid") else report_text(doc.get("reason") or "Không đọc được")) if repository else {
            "candidate": "Đã đọc", "invalid": "Không đọc được", "unsupported_version": "Phiên bản chưa hỗ trợ",
        }.get(doc.get("status"), report_text(doc.get("status") or "Chưa xác định"))
        rows.append({"values": [
            source, report_text(doc.get("version") or "—"), state,
            doc.get("operation_count", "—"), doc.get("duplicate_operations", "—"),
            ", ".join(dict.fromkeys(runs)),
            " | ".join(dict.fromkeys(imports)) or ("Trích operation trong repo" if repository and doc.get("valid") else "Chưa xác nhận"),
        ]})
    return rows


def build_sections(project, data, all_evidence, group_findings, format_time, *, preview=False):
    def section(title, headers=(), rows=(), lines=()):
        return {"title": title, "headers": headers, "rows": rows, "lines": lines}

    current = data["latest_findings"]
    detailed = [finding for finding in current if not is_dast_informational(finding)]
    informational = group_informational_findings(current)
    if not preview:
        data["informational_groups"] = informational
    current_ids = {run.id for run in data["source_runs"]}
    history = {} if preview else _evidence_history(detailed, all_evidence, group_findings)
    lines = [
        f"Kết quả quét: {data['total_findings']} · Cần xử lý: {data['open_finding_count']} "
        f"· Đã xác minh khắc phục: {data['confirmed_fixed_count']}.",
        "Kết quả hiện tại lấy từ Code Scan toàn bộ của repository hiện tại và các lượt DAST được chọn "
        "theo profile, target và ngữ cảnh đã lưu. Bảng lịch sử ghi rõ lượt nào đóng góp vào tổng hợp.",
    ]
    if data["unverified_finding_count"]:
        lines.append(f"Đã loại {data['unverified_finding_count']} bản ghi thiếu raw output scanner "
                     "hoặc mức độ không khớp bằng chứng.")
    if data["tool_counts"]:
        lines.append("Theo công cụ · " + " · ".join(f"{tool}: {count}" for tool, count in data["tool_counts"].items()))
    if data["total_findings"]:
        lines.append("Trạng thái xử lý · " + " · ".join(
            f"{label}: {count}" for label, count in data["workflow_counts"].items() if count
        ))
    sections = [section("Hiện trạng bảo mật", tuple(SEVERITY_LABELS.values()),
                        [{"values": [data["severity_counts"][name] for name in SEVERITY_LABELS]}], lines)]
    if not preview:
        sections.append(section("Phát hiện trong kết quả hiện tại",
                            ("Phát hiện", "Vị trí", "Công cụ và mức độ", "Trạng thái", "Lịch sử và bằng chứng"),
                            [_finding_row(finding, history.get(finding.id, [finding]), current_ids, data) for finding in detailed],
                            [] if current else ["Không có phát hiện hợp lệ trong nguồn đã chọn."]))
    if informational:
        rows = []
        for group in informational:
            members = group["findings"]
            run_labels = ", ".join(f"#{number}" for number in sorted({item.scan_run.display_number for item in members}))
            query = urlencode({"scope": "dast", "severity": "informational", "info_group": group["key"]})
            path = f"/project/{project.id}/findings?{query}"
            rows.append({
                "values": [
                    report_text(f"{group['rule_id']} · {group['title']}"),
                    report_text(group["origin"] or "Chưa rõ địa chỉ gốc"),
                    len(members), len(group["positions"]),
                    f"Lượt {run_labels} · ví dụ finding #{members[0].id} · {path}",
                ],
                "finding_path": path,
            })
        rule_count = len({group["rule_id"] for group in informational if group["rule_id"]})
        finding_count = sum(len(group["findings"]) for group in informational)
        position_count = len(set().union(*(group["positions"] for group in informational)))
        informational_section = section(
            "Nhóm cảnh báo Informational",
            ("Quy tắc và mẫu bằng chứng", "Địa chỉ gốc", "Finding", "Vị trí", "Tra cứu bằng chứng"),
            rows, [
                f"{rule_count} loại cảnh báo · {finding_count} finding · {position_count} vị trí.",
                "Mở đường dẫn nhóm trên máy chủ SentriAI để xem từng bản ghi. "
                "Có thể tra lại dữ liệu lịch sử theo số lượt trong cột bằng chứng.",
            ],
        )
        informational_section["kind"] = "dast_informational"
        sections.append(informational_section)
    if preview:
        return sections
    snapshots = [(run, data["dast_snapshots"][run.id]) for run in data["latest_dast_runs"]]
    inventory = data["dast_inventory_rows"]
    if snapshots:
        lines, headers, rows = _dast_summary(snapshots, len(inventory), sum(item.scan_run.scan_scope == "dast" for item in current))
        sections.append(section("Tổng hợp DAST", headers, rows, lines))
    if inventory:
        sections.append(section("Danh sách endpoint DAST", ("Phương thức", "Đường dẫn", "Phạm vi", "Nguồn", "Quan sát", "Active"),
                                [{"values": [row["method"], row["path"], row["scope"], row["sources"],
                                             f"{row['state']} · {row['context']}",
                                             f"Lượt #{row['active_run']}" if row["active_run"] else "Chưa có biên nhận"]}
                                 for row in inventory]))
    api_rows = _api_rows(data["latest_code_run"], snapshots)
    if api_rows:
        sections.append(section("Tài liệu API", ("Nguồn", "Phiên bản", "Đọc", "Operation", "Trùng", "Lượt ghi nhận", "Sử dụng"),
                                api_rows))
    history_rows = []
    for run in data["all_runs"]:
        selected = run.id in current_ids
        auth = auth_context_label(run) if run.scan_scope == "dast" else "—"
        label = scan_label(run)
        if run.scan_scope == "dast" and run.dast_target_snapshot:
            label += " · " + _safe_comparison_display_url(run.dast_target_snapshot)
        elif run.scan_scope == "code" and run.commit_hash:
            label += f" · {run.commit_hash[:8]}"
        if run.repository_generation != project.repository_generation:
            label += " · Repository trước"
        counts = data["recent_run_counts"].get(run.id)
        result = "Chưa có kết quả báo cáo" if counts is None else (
            f"{counts} phát hiện · {data['recent_run_evidence_counts'][run.id]} bản ghi"
            + (" · Nguồn tổng hợp" if selected else " · Lịch sử")
        )
        history_rows.append({
            "values": [f"#{run.display_number}", format_time(run.created_at), label, auth,
                       " · ".join(filter(None, (STATUS_LABELS.get(run.status, run.status), task_note(run)))), result],
            "run_id": run.id if counts is not None and run.repository_generation == project.repository_generation else None,
        })
    sections.append(section("Lịch sử lượt quét",
                            ("Lượt", "Thời gian", "Chế độ", "Xác thực", "Trạng thái", "Kết quả quét"),
                            history_rows, [] if history_rows else ["Chưa có lượt quét."]))
    return sections
