"""Presentation of findings and metrics from one stored scan result."""

import json
from collections import Counter

from services.ai_redaction import redact_sensitive_text

from dast.finding_presentation import RISK_SEVERITIES


SEVERITIES = (*RISK_SEVERITIES, "informational", "unknown")
STATUSES = (
    "new", "assigned", "in_progress", "reassignment_requested",
    "pending_verification", "fixed", "ignored",
)


def result_findings(run, severity_order):
    findings = run.dast_summary_findings if run.scan_scope == "dast" else run.evidence_findings
    return sorted(findings, key=lambda finding: (severity_order.get(finding.severity, 99), finding.id))


def active_receipt_metrics(snapshot, run=None):
    from dast.dast_coverage import summarize_active_route_receipt
    from dast.saved_evidence_view import active_pair_indexes

    receipt = summarize_active_route_receipt(snapshot)
    _, received = active_pair_indexes(snapshot, run)
    return receipt, len(received) if received is not None else None


def result_metrics(run, findings, discovery):
    levels = Counter(finding.severity for finding in findings)
    statuses = {tool.tool: tool.status for tool in run.tool_runs}
    missing = getattr(run, "unverified_finding_count", 0)
    available = bool(findings) or ("completed" in statuses.values() and not missing)
    if run.scan_scope == "dast":
        availability = bool(findings) or (statuses.get("zap") == "completed" and not missing)
        processing = discovery.get("url_processing")
        count = processing.get("unique_urls") if isinstance(processing, dict) else None
        if not isinstance(count, int) or isinstance(count, bool):
            count = discovery.get("total")
        if type(count) is not int or count < 0:
            count = None
        cards = [
            ("Rủi ro bảo mật", sum(levels[level] for level in RISK_SEVERITIES) if availability else None, None),
            ("Informational", levels["informational"] if availability else None, None),
            ("URL khám phá", count, None),
        ]
        if run.scan_profile == "active":
            receipt = run.dast_active_route_receipt or {}
            pairs = getattr(run, "dast_active_request_pairs", None)
            if not receipt.get("receipt_available") or receipt.get("receipt_truncated"):
                pairs = None
            cards.append(("Cặp có bằng chứng Active", pairs, None))
        return cards, levels if availability else None

    counts = Counter(finding.tool for finding in findings)
    cards = [("Tổng finding", len(findings) if available else None, None)]
    explanations = {
        "failed": "Lỗi thực thi", "stopped": "Đã dừng",
        "not_applicable": "Không áp dụng", "partial": "Kết quả một phần",
        "running": "Đang thực thi",
    }
    for tool, label in (("bandit", "Bandit"), ("semgrep", "Semgrep"), ("osv-scanner", "OSV-Scanner")):
        status = statuses.get(tool)
        count = counts[tool] if counts[tool] or (status == "completed" and not missing) else None
        note = explanations.get(status, "Chưa lưu trạng thái" if status is None else None)
        cards.append((label, count, note))
    return cards, levels if available else None


def _dependency_label(finding):
    if finding.tool != "osv-scanner":
        return ""
    try:
        raw = json.loads(finding.raw_output or "{}")
    except (ValueError, TypeError):
        return ""
    package = raw.get("package") if isinstance(raw, dict) else None
    if not isinstance(package, dict) or not isinstance(package.get("name"), str):
        return ""
    values = [package["name"], package.get("version")]
    return redact_sensitive_text(" ".join(v for v in values if isinstance(v, str)), 180)


def result_finding_page(run, findings, args):
    dast = run.scan_scope == "dast"
    tools = sorted({finding.tool for finding in findings})
    level = args.get("finding_severity") or ("risk" if dast else "all")
    if level not in {"all", "risk", *SEVERITIES}:
        level = "risk" if dast else "all"
    state = args.get("finding_status")
    if state not in {"all", "open", *STATUSES}:
        state = "open" if dast and level == "risk" else "all"
    tool = args.get("finding_tool")
    tool = tool if tool in tools else ""
    search = (args.get("finding_q") or "").strip()[:160]
    needle = search.casefold()
    matches = []
    for finding in findings:
        if level == "risk" and finding.severity not in RISK_SEVERITIES:
            continue
        if level not in {"all", "risk"} and finding.severity != level:
            continue
        if state == "open" and finding.status in {"fixed", "ignored"}:
            continue
        if state not in {"all", "open"} and finding.status != state:
            continue
        if tool and finding.tool != tool:
            continue
        location = finding.file_path or ""
        if needle and needle not in f"{finding.title} {location} {finding.rule_id or ''}".casefold():
            continue
        matches.append(finding)
    size = 20
    last = max(1, (len(matches) + size - 1) // size)
    page = min(max(args.get("finding_page", 1, type=int), 1), last)
    filters = {"finding_severity": level, "finding_status": state}
    if search:
        filters["finding_q"] = search
    if tool:
        filters["finding_tool"] = tool
    rows = matches[(page - 1) * size:page * size]
    return {
        "dependencies": {row.id: _dependency_label(row) for row in rows if row.tool == "osv-scanner"},
        "rows": rows, "total": len(matches),
        "page": page, "pages": last, "filters": filters, "tools": tools,
        "severities": SEVERITIES, "statuses": STATUSES,
    }
