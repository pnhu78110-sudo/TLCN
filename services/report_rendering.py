"""One export layout for run snapshots and consolidated project reports."""

from collections import Counter, defaultdict
from datetime import datetime, timezone
from functools import lru_cache
from html import escape, unescape
from io import BytesIO
import os
import re
from urllib.parse import urlsplit
from xml.sax.saxutils import escape as xml_escape

from core.task_lifetime import task_note
from dast.dast_auth_context import auth_context_label
from dast.dast_config import dast_preset_label
from dast.dast_coverage import _safe_comparison_display_url
from dast.finding_presentation import (
    group_informational_findings, is_dast_informational, warning_url_counts, zap_rule_type_counts,
)
from dast.saved_evidence_view import (
    active_assessment, active_pair_indexes, active_plan_counts, is_discovery_only_active, plan_identity, plan_summary,
    receipt_context_matches,
)
from dast.dast_coverage import _saved_request_rule_ids, active_job_omitted, matched_active_requests
from repository.repository_policy import repository_url_for_display
from scanning.severity_evidence import severity_evidence
from services.ai_service import scanner_guidance
from services.consolidated_report import (
    SEVERITY_LABELS, STATUS_LABELS, _location, _saved_object, report_text, scan_label,
)
from services.scan_result_view import _dependency_label


_URL = re.compile(r"https?://[^\s<>'\"|]+", re.I)
_PRIVATE = re.compile(r"(?i)\bgithub_pat_[\w-]+|[\w.+-]+@[\w.-]+\.[a-z]{2,}|[a-z]:[\\/]Users[\\/][^\\/\s]+")
_INVALID = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]")


def _hide_url(match):
    raw = match.group()
    url = raw.rstrip(",;)")
    try:
        return _safe_comparison_display_url(url) + raw[len(url):]
    except (TypeError, ValueError):
        return "[URL đã che]"


def _clean(value):
    text = _INVALID.sub("", str(value))
    text = _URL.sub(_hide_url, text)
    return " ".join(report_text(_PRIVATE.sub("[REDACTED]", text)).split())


def _batches(items, limit=340):
    """Bound paragraph height, never the number of evidence entries."""
    part = []
    length = 0
    for value in items:
        if part and length + len(value) > limit:
            yield ", ".join(part)
            part, length = [], 0
        part.append(value)
        length += len(value) + 2
    if part:
        yield ", ".join(part)


def _grouped_paths(rows, index):
    groups = defaultdict(Counter)
    for row in rows:
        key = tuple(str(v) for n, v in enumerate(row) if n != index)
        path = str(row[index])
        if path.lower().startswith(("http://", "https://")):
            match = _URL.match(path)
            safe = _hide_url(match) if match else "[URL đã che]"
            parsed = urlsplit(safe)
            if parsed.netloc:
                key += (f"{parsed.scheme}://{parsed.netloc}",)
                path = parsed.path or "/"
            else:
                path = safe
        # Count identical display strings only within the same evidence context.
        groups[key][_clean(path)] += 1
    for key, paths in groups.items():
        labels = (f"{path} ({n} dòng)" if n > 1 else path for path, n in paths.items())
        for batch in _batches(labels):
            yield (" · ".join(key), batch)


def _timing(run):
    if not run.started_at or not run.finished_at:
        return "Chưa lưu đủ thời điểm"
    def utc(dt):
        return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    seconds = (utc(run.finished_at) - utc(run.started_at)).total_seconds()
    return f"{seconds:.2f} giây".replace(".", ",") if seconds >= 0 else "Thời điểm không nhất quán"


def _trace_rows(data):
    """The per-finding link stays behind the existing project access checks."""
    sources = {run.id for run in data["source_runs"]}
    for representative in data["latest_findings"]:
        for item in data.get("finding_occurrences", {}).get(representative.id, [representative]):
            run = item.scan_run
            label = "Nguồn hiện tại" if run.id in sources else "Lịch sử"
            location = f"#{run.display_number} · {label} · #{item.id}"
            for title, digest in (("Fingerprint", item.fingerprint), ("SHA-256", item.evidence_sha256)):
                valid = isinstance(digest, str) and re.fullmatch(r"[0-9a-fA-F]{64}", digest)
                yield (location + " · " + title, digest if valid else "Chưa xác định")


def _url_members(run, saved):
    from types import SimpleNamespace
    from dast.discovery_view import discovery_view

    view = discovery_view(SimpleNamespace(dast_discovery=saved, dast_target_snapshot=run.dast_target_snapshot), None)
    groups = defaultdict(list)
    for row in view["rows"]:
        if row.get("family"):
            groups[row["family"]].append(row)
    for family, rows in groups.items():
        if len(rows) < 2:
            continue
        path = f"/project/{run.project_id}?scan_detail={run.id}&dast_table=urls&dast_family={family}"
        yield "text", f"Lượt #{run.display_number} · {rows[0]['url']} · {len(rows)} URL · {path}"
        statuses = defaultdict(list)
        for row in rows:
            observation = ", ".join(
                f"{item['method']} HTTP " + (", ".join(map(str, item["statuses"])) or "chưa xác định")
                for item in row["requests"]) or "Chưa có mã HTTP khám phá"
            statuses[observation].append(str(row["label_index"]))
        yield "table", (("HTTP khám phá", "Số URL thành viên trong nhóm hiển thị"),
                        [(name, batch) for name, indexes in statuses.items() for batch in _batches(indexes)], (32, 68))


def _receipt_rows(run, saved, *, selected):
    """Keep each record distinct even when its URL label is redacted."""
    receipt = saved.get("active_routes")
    if (not isinstance(receipt, dict) or receipt.get("receipt_available") is not True
            or receipt.get("evidence") != "zap_har_after_active_marker" or active_job_omitted(saved)
            or not isinstance(receipt.get("attempted"), list)):
        return
    plan, received = active_pair_indexes(saved, run)
    matched = set()
    if not selected:
        if plan is not None:
            matched = plan.keys()
        else:
            matched = {key for item in matched_active_requests(saved) if (key := plan_identity(item, run, saved))}
    groups = defaultdict(list)
    for index, item in enumerate(receipt["attempted"], 1):
        if not isinstance(item, dict) or not receipt_context_matches(run, saved, item):
            continue
        key = plan_identity(item, run, saved)
        if not selected and key not in matched:
            continue
        method = item.get("method")
        method = method if isinstance(method, str) and re.fullmatch("[A-Z]{3,10}", method) else "—"
        label = _safe_comparison_display_url(item.get("url"))
        codes = item.get("http_statuses")
        codes = {c for c in codes if type(c) is int and 100 <= c <= 599} if isinstance(codes, list) else set()
        rules = sorted(_saved_request_rule_ids(item))
        by_rule = item.get("rule_unparameterized_http_statuses")
        evidence = []
        for rule in rules:
            direct = by_rule.get(str(rule)) if isinstance(by_rule, dict) else None
            precise = (isinstance(direct, list) and direct and all(type(n) is int and n in codes for n in direct))
            evidence.append(str(rule) + (" (HTTP " + ", ".join(map(str, direct)) + ")" if precise else ""))
        group = (f"{method} {label}", ", ".join(map(str, sorted(codes))) or "Chưa xác định",
                 ", ".join(evidence) or "Chưa xác định")
        lines = plan.get(key) if plan is not None else None
        reference = "/".join(map(str, lines)) if lines else "—"
        groups[group].append(f"{index} → {reference}")
    if plan is not None and received is not None:
        for key, lines in plan.items():
            if key not in received:
                group = (f"{key[0]} {_safe_comparison_display_url(key[1])}", "Chưa khớp", "Chưa xác định")
                groups[group].append("— → " + "/".join(map(str, lines)))
    for group, references in groups.items():
        for batch in _batches(references, 180):
            yield (*group, batch)


def _technical_entries(report, data):
    if data["latest_findings"]:
        yield "sub", "Đối chiếu định danh và bằng chứng đã lưu"
        sample = data["latest_findings"][0]
        yield "text", f"Tra cứu theo mã phát hiện, ví dụ /project/{sample.scan_run.project_id}/findings/{sample.id}"
        yield "table", (("Lượt, phát hiện và loại mã", "Giá trị lưu trong SentriAI"), _trace_rows(data), (28, 72))
    for run in data["latest_dast_runs"]:
        if run.status not in {"completed", "partial", "stopped"}:
            continue
        saved = data["dast_snapshots"][run.id]
        yield "text", f"Tra cứu URL lượt #{run.display_number} · /project/{run.project_id}?scan_detail={run.id}&dast_tab=urls"
        yield from _url_members(run, saved)
        if run.scan_profile == "active":
            yield "text", f"Tra cứu bằng chứng Active lượt #{run.display_number} · /project/{run.project_id}?scan_detail={run.id}&dast_tab=active"
            yield "table", (("Phương thức và URL", "HTTP Active", "Mã quy tắc đã gửi", "Biên nhận → dòng kế hoạch"),
                            _receipt_rows(run, saved, selected=bool(data["selected_run"])), (32, 13, 20, 35))
    for entry in data["dast_progress"]:
        run = entry["run"]
        yield "sub", f"Tiến độ DAST lượt #{run.display_number}"
        for line in report.progress_lines(entry):
            yield "text", line
        if run.scan_profile == "baseline":
            yield "table", (("Phương thức", "URL", "Thụ động", "Điều kiện Active", "Cảnh báo"),
                            report.progress_rows(entry), (13, 30, 16, 27, 14))
        else:
            yield "table", (("Phương thức, trạng thái, nguồn, số phát hiện và địa chỉ gốc", "Đường dẫn hiển thị và số dòng cùng mẫu"),
                            _grouped_paths(report.progress_rows(entry), 1), (33, 67))
        unmatched = entry["progress"].get("unmatched_active_requests", [])
        if unmatched:
            yield "sub", "URL kiểm thử ngoài danh sách lượt này"
            yield "text", "Có yêu cầu HTTP tới các địa chỉ sau. Sự tồn tại của từng tài nguyên chưa được xác nhận."
            yield "table", (("Phương thức", "URL yêu cầu", "HTTP"),
                            [(row["method"], row["url"], ", ".join(map(str, row["http_statuses"])) or "Chưa lưu")
                             for row in unmatched], (17, 66, 17))
    for entry in data["dast_route_summaries"]:
        summary = entry["summary"]
        yield "sub", f"Route DAST lượt #{entry['run'].display_number}"
        yield "table", (("Phương thức", "URL", "HTTP khám phá", "HTTP Active", "Phát hiện"),
                        [(row["method"], row["url"], ", ".join(row["http_status_labels"]) or "Chưa lưu",
                          ", ".join(row["active_http_status_labels"]) or "Chưa lưu",
                          row["finding_count"] or ("Chưa rõ" if summary["evidence_incomplete"] else "—"))
                         for row in summary["rows"]], (15, 39, 15, 16, 15))
    for section in data.get("sections", []):
        title = section["title"]
        widths = {"Tổng hợp DAST": (30, 17, 26, 27), "Tài liệu API": (25, 12, 12, 14, 10, 13, 14),
                  "Danh sách endpoint DAST": (36, 64)}.get(title)
        if not widths:
            continue
        yield "sub", title
        for line in section["lines"]:
            yield "text", line
        headers = section["headers"]
        rows = [row["values"] for row in section["rows"]]
        if title == "Danh sách endpoint DAST":
            headers = ("Phương thức, phạm vi, nguồn, quan sát và lượt Active", "Đường dẫn hiển thị và số dòng cùng mẫu")
            rows = _grouped_paths(rows, 1)
        yield "table", (headers, rows, widths)


def _detail(finding, data, receipts):
    evidence = severity_evidence(finding)
    facts = [f"{SEVERITY_LABELS.get(finding.severity, finding.severity)} · {finding.tool} · {finding.rule_id or 'Chưa lưu mã quy tắc'}",
             _location(finding), data["displayed_status_labels"][finding.id]]
    alert = {}
    if finding.tool == "zap":
        raw = _saved_object(finding.raw_output)
        alert = raw.get("alert") if isinstance(raw.get("alert"), dict) else {}
        instance = raw.get("instance") if isinstance(raw.get("instance"), dict) else {}
        method = str(instance.get("method") or "").upper()
        if re.fullmatch(r"[A-Z]{3,10}", method):
            facts[1] = method + " " + facts[1]
        parameter = str(instance.get("param") or "")
        if re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9._-]{0,63}", parameter):
            facts.append("Trường " + parameter)
    elif dependency := _dependency_label(finding):
        facts.append("Gói " + dependency)
    yield "sub", f"#{finding.id}  {finding.title}"
    yield "text", " · ".join(facts)
    basis = [str(evidence[k]) for k in ("original", "cwe") if evidence.get(k)]
    if evidence.get("confidence"):
        basis.append(f"Độ tin cậy {evidence['confidence']}")
    if finding.tool == "osv-scanner" and evidence.get("reason"):
        basis.append(str(evidence["reason"]))
    if evidence.get("vectors"):
        basis.extend(map(str, evidence["vectors"]))
    if basis:
        yield "text", "Căn cứ mức độ: " + " · ".join(basis)
    if receipts:
        yield "text", "Ghi nhận tại " + " | ".join(
            f"{label}: " + ", ".join(f"#{i}" for i in ids) for label, ids in receipts)
    solution = alert.get("solution")
    if not solution:
        guidance = scanner_guidance(finding)
        if guidance.get("reference") and finding.tool != "zap":
            solution = guidance.get("remediation")
    if isinstance(solution, str) and solution.strip():
        yield "text", "Hướng khắc phục: " + re.sub(r"<[^>]*>", " ", unescape(solution))


def _blocks(report, project, data):
    selected = data.get("selected_run")
    sections = {sec["title"]: sec for sec in data.get("sections", [])}
    title = "Báo cáo tổng hợp bảo mật"
    if selected:
        title = "Báo cáo Code Scan phần thay đổi" if data["is_incremental"] else "Báo cáo theo lượt quét"
    yield "title", f"{title} — {project.name}"
    yield "heading", "1. Thông tin dự án và lượt quét"
    yield "text", "Repository: " + repository_url_for_display(project.repo_url)
    yield "text", "Thời điểm xuất: " + report.format_vietnam_time(datetime.now(timezone.utc), "%d/%m/%Y %H:%M") + " (GMT+7)"
    if selected:
        yield "text", (f"Lượt #{selected.display_number} · {scan_label(selected, include_preset=False)} · "
                       f"{STATUS_LABELS.get(selected.status, selected.status)} · {report.format_vietnam_time(selected.created_at)}")
        if selected.scan_scope == "code":
            yield "text", f"Commit: {selected.commit_hash or 'chưa lưu'}"
        else:
            yield "text", f"Target: {selected.dast_target_snapshot or 'chưa lưu'} · {auth_context_label(selected)}"
        if data["result_available"]:
            yield "text", "Nguồn số liệu: evidence của đúng lượt quét đã chọn."
    else:
        yield "text", sections["Hiện trạng bảo mật"]["lines"][1]
        if data["source_runs"]:
            yield "text", "Nguồn hiện tại: " + ", ".join(
                f"#{r.display_number} {scan_label(r, include_preset=False)}" for r in data["source_runs"])
    yield "heading", "2. Tổng quan kết quả"
    if data["limited_runs"]:
        numbers = ", ".join(f"#{r.display_number}" for r in data["limited_runs"])
        yield "text", f"Kết quả một phần từ lượt {numbers}. Thiếu phát hiện trong các lượt này không đủ căn cứ xác minh đã sửa."
    if data["unverified_finding_count"]:
        yield "text", f"Đã loại {data['unverified_finding_count']} bản ghi thiếu raw output scanner hoặc có mức độ lệch bằng chứng."
    if data["result_available"]:
        if selected:
            yield "metric", ("Kết quả quét", data["total_findings"])
            yield "metric", ("Cần xử lý", data["open_finding_count"])
            yield "metric", ("Đã xác minh khắc phục trong phạm vi báo cáo", data["confirmed_fixed_count"])
        else:
            yield "sub", "Hiện trạng bảo mật"
            yield "text", sections["Hiện trạng bảo mật"]["lines"][0]
        levels = data["severity_counts"]
        yield "metric", ("Rủi ro bảo mật", sum(levels[k] for k in ("critical", "high", "medium", "low")))
        yield "table", (tuple(SEVERITY_LABELS.values()), [[levels[k] for k in SEVERITY_LABELS]], (14, 12, 17, 11, 21, 25))
        if data["tool_counts"]:
            yield "text", "Theo công cụ · " + " · ".join(f"{k}: {v}" for k, v in data["tool_counts"].items())
            yield "text", "Trạng thái · " + " · ".join(f"{k}: {v}" for k, v in data["workflow_counts"].items() if v)
    else:
        yield "text", "Chưa có kết quả đủ bằng chứng để thống kê."
    findings = data["latest_findings"]
    detailed = [item for item in findings if item.severity != "informational"]
    yield "heading", "3. Rủi ro bảo mật cần xử lý"
    pending = defaultdict(list)
    for item in detailed:
        status = data["displayed_status"][item.id]
        if status not in {"fixed", "ignored"} and item.severity not in {"unknown", "informational"}:
            pending[(item.severity, item.tool, status)].append(f"#{item.id}")
    if pending:
        yield "table", (("Mức độ", "Công cụ", "Trạng thái", "Mã phát hiện"),
                        [(SEVERITY_LABELS[level], tool, report.finding_status_label(status), batch)
                         for (level, tool, status), ids in pending.items() for batch in _batches(ids, 140)], (15, 16, 24, 45))
    else:
        yield "text", "Không có rủi ro cần xử lý trong dữ liệu đủ căn cứ." if findings else "Không có phát hiện hợp lệ trong nguồn đã chọn."
    yield "heading", "4. Chi tiết phát hiện và hướng khắc phục"
    references = {row["finding_id"]: row["receipts"] for row in sections.get("Phát hiện trong kết quả hiện tại", {}).get("rows", [])}
    for item in detailed:
        yield from _detail(item, data, references.get(item.id))
    if not detailed:
        yield "text", "Không có chi tiết rủi ro để trình bày."
    yield "heading", "5. Thông tin bổ sung (Informational)"
    groups = data.get("informational_groups")
    if groups is None:
        groups = group_informational_findings(findings)
    other_info = [item for item in findings if item.severity == "informational" and not is_dast_informational(item)]
    if groups:
        yield "sub", "Nhóm cảnh báo Informational"
        rules = len({g["rule_id"] for g in groups if g["rule_id"]})
        count = sum(len(g["findings"]) for g in groups)
        positions = len(set().union(*(group["positions"] for group in groups)))
        yield "text", f"{rules} loại cảnh báo · {count} finding · {positions} vị trí."
        yield "table", (("Nhóm", "Quy tắc và mẫu bằng chứng", "Địa chỉ gốc", "Finding", "Vị trí"),
                        [(n, f"{g['rule_id']} · {g['title']}", g["origin"] or "Chưa rõ", len(g["findings"]), len(g["positions"]))
                         for n, g in enumerate(groups, 1)], (10, 39, 27, 12, 12))
    for item in other_info:
        yield from _detail(item, data, references.get(item.id))
    if not groups and not other_info:
        yield "text", "Chưa ghi nhận thông tin bổ sung."
    yield "heading", "6. Phạm vi, trạng thái và giới hạn kiểm thử"
    if data["report_notice"] and (data["is_incremental"] or not data["result_available"] or is_discovery_only_active(selected)):
        yield "text", data["report_notice"]
    for run in data["source_runs"]:
        note = task_note(run)
        yield "sub", (f"Lượt #{run.display_number} · {STATUS_LABELS.get(run.status, run.status)}" if not selected else "Thời gian và công cụ")
        yield "text", f"Thời lượng toàn tác vụ từ lúc bắt đầu: {_timing(run)}" + (" · " + note if note else "")
        if run.tool_runs:
            labels = dict(STATUS_LABELS, not_applicable="Không áp dụng", skipped="Bỏ qua", timeout="Hết thời gian")
            yield "text", " · ".join(f"{tr.tool}: {labels.get(tr.status, tr.status)}" for tr in run.tool_runs)
        if run.scan_scope == "dast" and run.scan_profile == "active":
            yield "text", "Giới hạn riêng của bước Active: " + dast_preset_label(run.dast_scan_preset)
            discovery = data["dast_snapshots"][run.id]
            assessment = active_assessment(run, discovery)
            duration = assessment["seconds"]
            yield "text", "Trạng thái tác vụ · " + STATUS_LABELS.get(run.status, "Chưa xác định")
            yield "text", "Thực hiện Active · " + (assessment["label"] or "Chưa xác định")
            yield "text", assessment["state"] + (f" · Thời lượng Active đã lưu: {duration} giây" if duration is not None else "")
            yield "text", assessment["detail"] or "Tiến độ quy tắc · Chưa xác định"
            if not active_job_omitted(discovery):
                indexes = active_pair_indexes(discovery, run)
                received = indexes[1]
                total = len(received) if received is not None else "chưa đủ dữ liệu"
                yield "text", f"Cặp phương thức–URL có bằng chứng Active: {total}."
                yield "text", plan_summary(active_plan_counts(discovery, None, run, indexes=indexes))
        if run.scan_scope == "dast" and selected and selected.status not in {"failed", "cancelled"}:
            for tr in run.tool_runs:
                if tr.tool == "zap" and tr.status == "completed":
                    yield "text", f"ZAP: {tr.finding_count} bản ghi alert gốc."
            if findings:
                totals = warning_url_counts(findings)
                types = zap_rule_type_counts(findings)
                yield "text", f"URL đại diện: {totals['representative']} · URL thành viên có bằng chứng: {totals['members']}"
                yield "text", "Theo loại quy tắc ZAP · " + " · ".join(
                    f"{'Chưa rõ' if key == 'unknown' else key.capitalize()}: {value}" for key, value in types.items())
    if any(run.scan_profile == "active" for run in data["latest_dast_runs"]):
        yield "text", "Bằng chứng gửi yêu cầu HTTP chỉ xác nhận hoạt động đã ghi nhận. Chưa đủ căn cứ kết luận mọi đầu vào đã được kiểm thử."
    if not data["source_runs"]:
        yield "text", "Chưa có nguồn dữ liệu phù hợp."
    yield "heading", "7. Phụ lục kỹ thuật"
    if "Lịch sử lượt quét" in sections:
        hist = sections["Lịch sử lượt quét"]
        yield "sub", hist["title"]
        yield "table", (hist["headers"], [r["values"] for r in hist["rows"]], (9, 16, 26, 15, 14, 20))
        for line in hist["lines"]:
            yield "text", line
    coverage = report.coverage_lines(data)
    if coverage:
        yield "sub", "Kiểm kê tệp"
        for line in coverage:
            yield "text", line
    if groups:
        yield "sub", "Tra cứu bằng chứng Informational theo mã phát hiện"
        rows = []
        for index, group in enumerate(groups, 1):
            members = defaultdict(list)
            for item in group["findings"]:
                members[item.scan_run.display_number].append(f"#{item.id}")
            path = f"/project/{project.id}/findings?scope=dast&severity=informational&info_group={group['key']}"
            if selected:
                path += f"&run_id={selected.id}"
            rows.append((index, "—", path))
            for number, ids in members.items():
                rows.extend((index, f"#{number}", text) for text in _batches(ids))
        yield "table", (("Nhóm", "Lượt", "Đường dẫn tra cứu và mã phát hiện trong SentriAI"), rows, (10, 10, 80))
    yield from _technical_entries(report, data)
    if selected and not (groups or coverage or data["dast_progress"] or data["dast_route_summaries"]):
        yield "text", "Không có thêm dữ liệu kỹ thuật đã lưu."


def _layout(report, project, data):
    # Keep repeated labels in this export only. No project context survives a request.
    clean = lru_cache(maxsize=1024)(_clean)
    for kind, value in _blocks(report, project, data):
        if kind == "table":
            headers, rows, widths = value
            rows = [tuple(clean(str(cell)) for cell in row) for row in rows]
            if rows:
                yield kind, (headers, rows, widths)
        elif kind == "metric":
            yield kind, value
        else:
            yield kind, clean(value)


def _md(value):
    value = escape(value, quote=False).replace(chr(96), "&#96;")
    return re.sub(r"([\\|*\[\]])", r"\\\1", value)


def render_markdown(report, project, data):
    lines = []
    prefixes = {"title": "# ", "heading": "## ", "sub": "### ", "text": ""}
    for kind, value in _layout(report, project, data):
        if kind == "table":
            headers, rows, _ = value
            for row in [headers, ["---"] * len(headers), *rows]:
                lines.append("| " + " | ".join(_md(cell) for cell in row) + " |")
        elif kind == "metric":
            lines.append(f"- {value[0]}: **{value[1]}**")
        else:
            lines.append(prefixes[kind] + _md(value))
        lines.append("")
    return "\n".join(lines)


def _word_table(document, headers, rows, ratios, total_width):
    """Write fixed-width rows in one pass, including for large inventories."""
    from docx.oxml import parse_xml
    from docx.oxml.ns import nsdecls

    widths = [int(total_width * n / sum(ratios)) for n in ratios]
    widths[-1] += total_width - sum(widths)
    borders = "".join(f'<w:{side} w:val="single" w:sz="5" w:color="D9D9D9"/>'
                      for side in ("top", "bottom", "left", "right", "insideH", "insideV"))
    grid = "".join(f'<w:gridCol w:w="{width}"/>' for width in widths)
    xml = [f'<w:tbl {nsdecls("w")}><w:tblPr><w:tblW w:w="{total_width}" w:type="dxa"/>'
           f'<w:tblBorders>{borders}</w:tblBorders><w:tblLayout w:type="fixed"/>'
           f'</w:tblPr><w:tblGrid>{grid}</w:tblGrid>']
    for i, row in enumerate([headers, *rows]):
        props = "<w:cantSplit/>" if all(len(s) < 900 for s in row) else ""
        if i == 0:
            props += "<w:tblHeader/>"
        xml.append(f"<w:tr><w:trPr>{props}</w:trPr>")
        for text, width in zip(row, widths, strict=True):
            fill = '<w:shd w:fill="EDEDED"/>' if not i else ""
            align = "right" if i and text.isdigit() else "left"
            bold = "<w:b/>" if not i else ""
            keep = "<w:keepNext/>" if not i else ""
            xml.append(f'<w:tc><w:tcPr><w:tcW w:w="{width}" w:type="dxa"/>{fill}</w:tcPr>'
                       f'<w:p><w:pPr>{keep}<w:wordWrap/><w:spacing w:before="54" w:after="54" w:line="240" w:lineRule="auto"/>'
                       f'<w:jc w:val="{align}"/></w:pPr><w:r><w:rPr>{bold}<w:sz w:val="20"/></w:rPr>'
                       f'<w:t xml:space="preserve">{xml_escape(text)}</w:t></w:r></w:p></w:tc>')
        xml.append("</w:tr>")
    xml.append("</w:tbl>")
    document._element.body.insert_element_before(parse_xml("".join(xml)), "w:sectPr")


def render_docx(report, project, data):
    from docx import Document
    from docx.oxml import parse_xml
    from docx.oxml.ns import nsdecls, qn
    from docx.shared import Pt, RGBColor

    doc = Document()
    section = doc.sections[0]
    section.left_margin = section.right_margin = Pt(64)
    section.top_margin = section.bottom_margin = Pt(60)
    width = int((section.page_width - section.left_margin - section.right_margin) / 635) - 200
    styles = {"title": "Title", "heading": "Heading 1", "sub": "Heading 2"}
    for name, size in (("Normal", 12), ("Title", 18), ("Heading 1", 15), ("Heading 2", 12), ("Footer", 10)):
        style = doc.styles[name]
        style.font.name = "Times New Roman"
        fonts = style.element.rPr.rFonts
        for attr in list(fonts.attrib):
            if "theme" in attr.lower():
                del fonts.attrib[attr]
        for script in ("cs", "eastAsia"):
            fonts.set(qn(f"w:{script}"), "Times New Roman")
        style.font.size = Pt(size)
        style.font.color.rgb = RGBColor(0, 0, 0)
        style.font.bold = name in styles.values()
        style.paragraph_format.space_before = Pt(10 if name == "Heading 1" else 5 if name == "Heading 2" else 0)
        style.paragraph_format.space_after = Pt(5)
        style.paragraph_format.line_spacing = 1.1
        for border in style.element.xpath("./w:pPr/w:pBdr"):
            border.getparent().remove(border)
    footer = section.footer.paragraphs[0]
    footer.alignment = 1
    footer.add_run("Trang ")
    footer._p.append(parse_xml(f'<w:fldSimple {nsdecls("w")} w:instr=" PAGE "><w:r><w:t>1</w:t></w:r></w:fldSimple>'))
    for kind, value in _layout(report, project, data):
        if kind == "table":
            _word_table(doc, *value, width)
        else:
            text = f"{value[0]}: {value[1]}" if kind == "metric" else value
            p = doc.add_paragraph(text, style=styles.get(kind, "Normal"))
            p.paragraph_format.keep_with_next = kind in styles
    output = BytesIO()
    doc.save(output)
    return output.getvalue()


def _pdf_fonts():
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont

    choices = ((os.environ.get("SECPIPE_PDF_FONT_PATH"), None),
               (r"C:\Windows\Fonts\arial.ttf", r"C:\Windows\Fonts\arialbd.ttf"),
               ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"),
               ("/usr/share/fonts/dejavu/DejaVuSans.ttf", "/usr/share/fonts/dejavu/DejaVuSans-Bold.ttf"))
    for normal, bold in choices:
        if normal and os.path.isfile(normal):
            for name, path in (("SentriText", normal), ("SentriBold", bold if bold and os.path.isfile(bold) else normal)):
                if name not in pdfmetrics.getRegisteredFontNames():
                    pdfmetrics.registerFont(TTFont(name, path))
            return
    raise RuntimeError("Không tìm được font Unicode. Kiểm tra SECPIPE_PDF_FONT_PATH.")


def render_pdf(report, project, data):
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.utils import simpleSplit
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfgen.canvas import Canvas

    _pdf_fonts()
    output = BytesIO()
    page = Canvas(output, pagesize=A4, pageCompression=1)
    page.setTitle("SentriAI | Báo cáo bảo mật")
    margin, top, bottom = 42, A4[1] - 53, 48
    width = A4[0] - 2 * margin
    y = top

    @lru_cache(maxsize=1024)
    def wrap(text, font, size, space):
        # simpleSplit keeps long identifiers intact. Hard-wrap only those above the margin.
        lines = []
        for line in simpleSplit(text, font, size, space):
            while pdfmetrics.stringWidth(line, font, size) > space:
                begin, end = 1, len(line)
                while begin + 1 < end:
                    mid = (begin + end) // 2
                    if pdfmetrics.stringWidth(line[:mid], font, size) <= space:
                        begin = mid
                    else:
                        end = mid
                slash = line.rfind("/", 0, begin)
                if slash >= begin // 3:
                    begin = slash + 1
                lines.append(line[:begin])
                line = line[begin:]
            lines.append(line)
        return lines or [""]

    def finish():
        nonlocal y
        page.setStrokeColorRGB(.77, .80, .84)
        page.line(margin, 37, margin + width, 37)
        page.setFillColorRGB(.29, .35, .42)
        page.setFont("SentriText", 9)
        page.drawString(margin, 22, "SentriAI     Báo cáo bảo mật")
        page.drawRightString(margin + width, 22, f"Trang {page.getPageNumber()}")
        page.showPage()
        y = top

    def table(headers, rows, ratios):
        nonlocal y
        sizes = [width * n / sum(ratios) for n in ratios]

        def cells(row, font):
            return [wrap(cell, font, 9, space - 10) for cell, space in zip(row, sizes, strict=True)]

        def draw(columns, header=False):
            nonlocal y
            height = max(map(len, columns)) * 12 + 8
            if header:
                page.setFillColorRGB(.91, .94, .97)
                page.rect(margin, y - height, width, height, fill=1, stroke=0)
            page.setFillColorRGB(.08, .13, .19)
            page.setStrokeColorRGB(.81, .85, .89)
            page.setLineWidth(.45)
            page.setFont("SentriBold" if header else "SentriText", 9)
            x = margin
            for space, lines in zip(sizes, columns):
                page.rect(x, y - height, space, height)
                for line_index, text in enumerate(lines):
                    if text.isdigit() and not header:
                        page.drawRightString(x + space - 5, y - 13 - 12 * line_index, text)
                    else:
                        page.drawString(x + 5, y - 13 - 12 * line_index, text)
                x += space
            y -= height

        head = cells(headers, "SentriBold")
        head_height = max(map(len, head)) * 12 + 8
        capacity = int((top - bottom - head_height - 8) // 12)
        first = True
        for row in rows:
            column_text = cells(row, "SentriText")
            for offset in range(0, max(map(len, column_text)), capacity):
                part = [lines[offset:offset + capacity] for lines in column_text]
                if y - bottom < 8 + 12 * max(map(len, part)) + (head_height if first else 0):
                    finish()
                    first = True
                if first:
                    draw(head, True)
                    first = False
                draw(part)
        y -= 9

    for kind, value in _layout(report, project, data):
        if kind == "table":
            table(*value)
            continue
        if kind == "metric":
            value = f"{value[0]}: {value[1]}"
        size = {"title": 19, "heading": 14, "sub": 11}.get(kind, 10)
        font = "SentriBold" if size > 10 else "SentriText"
        lines = wrap(value, font, size, width)
        gap = 8 if size > 10 else 0
        reserve = {"heading": 135, "sub": 85}.get(kind, 0)
        if y - bottom < (size + 4) * len(lines) + gap + reserve and y != top:
            finish()
        y -= gap
        for line in lines:
            if y < bottom + size + 4:
                finish()
            page.setFillColorRGB(.08, .19, .34) if size > 10 else page.setFillColorRGB(.12, .15, .18)
            page.setFont(font, size)
            page.drawString(margin, y - size, line)
            y -= size + 4
        y -= 5
    finish()
    page.save()
    return output.getvalue()
