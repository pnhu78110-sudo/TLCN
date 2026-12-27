"""Read-only presentation of saved ZAP evidence."""

import json
import re
from collections import defaultdict
from datetime import date, timezone
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

from dast.dast_auth_context import auth_context_label, saved_auth_kind
from dast.dast_config import matches_current_dast_target
from dast.dast_coverage import (
    _discovery_url_key, _safe_comparison_display_url, active_job_omitted, displayed_active_requests,
)
from dast.dast_endpoint_inventory import is_legacy_active_discovery


_SHORT_PRESETS = {"demo", "balanced", "advanced"}
_METHODS = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
_PHASES = {"1": "active", "3": "passive"}
_VIETNAM = ZoneInfo("Asia/Ho_Chi_Minh")


def _dict(value):
    return value if isinstance(value, dict) else {}


def _objects(value):
    return (item for item in value if isinstance(item, dict)) if isinstance(value, list) else ()


def _snapshot(run):
    try:
        return _dict(json.loads(run.dast_discovery_json or "{}"))
    except (TypeError, ValueError):
        return {}


def alert_source(finding):
    """Identify the phase only from alert records with ZAP API provenance."""
    try:
        raw = _dict(json.loads(finding.raw_output or "{}"))
    except (TypeError, ValueError):
        return "unknown"
    alert = _dict(raw.get("alert"))
    # Traditional JSON uses the same key for a history record, not an alert source.
    if not {"messageId", "sourceMessageId"}.issubset(alert) or "instances" in alert:
        return "unknown"
    return _PHASES.get(str(alert.get("sourceid")), "unknown")


def finding_sources(findings, group_findings):
    phases = {"passive": [], "active": [], "mixed": [], "unknown": []}
    for group in group_findings(findings):
        by_source = {alert_source(item): item for item in reversed(group)}
        known = set(by_source)
        phase = next(iter(known)) if len(known) == 1 else "mixed" if known == {"active", "passive"} else "unknown"
        phases[phase].append(by_source["active"] if phase == "mixed" else group[0])
    return phases


def is_discovery_only_active(run):
    if run.scan_profile != "active":
        return False
    return active_job_omitted(_snapshot(run))


def current_finding_status(finding, verified_dast_runs):
    if (finding.scan_run.scan_scope == "dast" and finding.status == "fixed"
            and finding not in verified_dast_runs):
        return "pending_verification"
    return finding.status


def unresolved_active_history(runs, current_runs, target_url, evidence_filter, group_findings, *, verified_dast_runs=()):
    """Keep evidenced Active findings open until their workflow records a resolution."""
    from dast.finding_presentation import zap_rule_type
    current_ids = {run.id for run in current_runs}
    observed = []
    for run in runs:
        if (run.scan_scope != "dast" or run.scan_profile != "active"
                or not matches_current_dast_target(run, target_url) or is_discovery_only_active(run)):
            continue
        progress = _dict(_snapshot(run).get("active_rule_evidence"))
        rules_with_alerts = {
            str(row["rule_id"]) for row in _objects(progress.get("progress"))
            if progress.get("source") == "zap_active_scan_views"
            and type(row.get("rule_id")) is int and type(row.get("requests")) is int and row["requests"] > 0
            and type(row.get("alerts")) is int and row["alerts"] > 0
        }
        for item in evidence_filter(run.findings):
            if item.severity in {"critical", "high", "medium", "low", "informational"} and (
                    zap_rule_type(item) == "active" or item.rule_id in rules_with_alerts
                    or alert_source(item) == "active"):
                observed.append(item)
    latest = [max(group, key=lambda item: (item.scan_run.created_at, item.id))
              for group in group_findings(observed) if group]
    return [item for item in latest if item.scan_run_id not in current_ids
            and current_finding_status(item, verified_dast_runs) not in {"fixed", "ignored"}]


def active_end_state(run, discovery):
    duration = _dict(discovery.get("phase_seconds")).get("activeScan")
    omitted = active_job_omitted(discovery)
    duration = duration if not omitted and type(duration) is int and duration >= 0 else None
    receipt = _dict(discovery.get("active_routes"))
    if run.status in {"failed", "partial"}:
        diagnostic = getattr(run, "error_message", None) or ""
        if re.search(r"ZAP vượt giới hạn \d+ phút cho toàn bộ tiến trình", diagnostic):
            return "Tiến trình ZAP hết thời gian", duration
        if diagnostic.startswith(("ZAP không xác minh được phiên JWT", "Chưa xác minh được đăng nhập/URL kiểm tra")):
            return "Xác minh phiên đăng nhập thất bại", duration
        if diagnostic.startswith(("Danh sách dẫn đường có URL không hợp lệ", "Danh sách loại trừ",
                                  "URL OpenAPI phải nằm trong phạm vi", "Login URL phải nằm trong phạm vi",
                                  "URL kiểm tra đăng nhập phải cùng phạm vi")):
            return "Đầu vào hoặc phạm vi DAST không hợp lệ", duration
        if run.status == "partial":
            return "Lượt quét chỉ có kết quả một phần", duration
        return "Tiến trình lỗi hoặc gián đoạn", duration
    if run.status in {"stopped", "cancelled"}:
        return "Lượt quét đã dừng hoặc hủy", duration
    if run.status != "completed":
        return "Chưa có kết quả kết thúc", duration
    if omitted:
        if receipt.get("mode") == "no_new_eligible_routes" and receipt.get("planned_total") == 0:
            return "Chỉ khám phá · chưa kiểm thử chủ động vì không còn URL phù hợp", None
        return "Chỉ khám phá · chưa kiểm thử chủ động theo kế hoạch đã lưu", None
    diagnostics = _dict(discovery.get("active_diagnostics"))
    progress = _dict(discovery.get("active_rule_evidence"))
    skip_reasons = set()
    if progress.get("source") == "zap_active_scan_views":
        skip_reasons = {row["reason"] for row in _objects(progress.get("progress"))
                        if row.get("state") == "skipped" and isinstance(row.get("reason"), str)}
    if "scan_timeout" in skip_reasons:
        return "ZAP ghi nhận quy tắc bị bỏ qua do hết thời gian bước Active", duration
    if type(diagnostics.get("jobs_terminated")) is int and diagnostics["jobs_terminated"] > 0:
        return "ZAP báo dừng bước Active · chưa lưu lý do", duration
    started, finished = diagnostics.get("jobs_started"), diagnostics.get("jobs_finished")
    if (type(started) is int and type(finished) is int and finished > 0 and finished == started
            and type(diagnostics.get("exit_code")) is int and diagnostics["exit_code"] == 0):
        if "rule_timeout" in skip_reasons:
            return "ZAP báo bước Active đã kết thúc · có quy tắc hết thời gian", duration
        return "ZAP báo bước Active đã kết thúc bình thường", duration
    if duration is not None:
        return "Bước Active đã kết thúc · chưa lưu lý do", duration
    if type(diagnostics.get("jobs_started")) is int and diagnostics["jobs_started"] > 0:
        return "ZAP đã báo bắt đầu · chưa lưu trạng thái kết thúc", None
    return "Chưa đủ bằng chứng kết thúc bước Active", None


def receipt_context_matches(run, discovery, entry=None):
    """Check explicit identifiers within this snapshot, never infer a missing identity."""
    receipt = _dict(discovery.get("active_routes"))
    entry = _dict(entry)
    for value in (receipt, entry):
        for field in ("scan_run_id", "run_id"):
            if field in value and (type(value[field]) is not int or value[field] != getattr(run, "id", None)):
                return False
    keys = [discovery.get("auth_context_key"), receipt.get("context_key"),
            entry.get("auth_context_key"), entry.get("context_key")]
    return all(isinstance(key, str) for key in keys if key is not None) and len(set(filter(None, keys))) <= 1


def plan_identity(row, run, discovery):
    from dast.view_keys import active_route_display_key
    if (not isinstance(row, dict) or not isinstance(row.get("method"), str)
            or row["method"].upper() not in _METHODS or not receipt_context_matches(run, discovery, row)):
        return None
    key = active_route_display_key(row["method"], row.get("url"))
    if not key or "?" in row["url"] or "#" in row["url"]:
        return None
    if "{value}" not in key[1]:
        return key
    route_id = row.get("route_id")
    if isinstance(route_id, str) and re.fullmatch("[a-f0-9]{64}", route_id):
        return (*key, route_id)
    return None


def _pair_index(rows, run, discovery):
    """Keep the original line numbers for traceability without exposing private IDs."""
    index = {}
    for number, row in enumerate(rows, 1):
        key = plan_identity(row, run, discovery)
        if key is None:
            return None
        index.setdefault(key, []).append(number)
    return index


def active_pair_indexes(discovery, run=None):
    """None means an unreliable list. An empty index is a confirmed empty list."""
    receipt = _dict(discovery).get("active_routes")
    if (not isinstance(receipt, dict) or active_job_omitted(discovery)
            or not receipt_context_matches(run, discovery)):
        return None, None
    planned = received = None
    rows = receipt.get("planned")
    if (receipt.get("mode") == "incremental" and receipt.get("route_evidence_version") == 2
            and isinstance(rows, list) and type(receipt.get("planned_total")) is int
            and receipt["planned_total"] == len(rows)):
        planned = _pair_index(rows, run, discovery)
    entries = receipt.get("attempted")
    if (receipt.get("receipt_available") is True and not receipt.get("receipt_truncated")
            and receipt.get("evidence") == "zap_har_after_active_marker" and isinstance(entries, list)):
        total = receipt.get("attempted_total", len(entries))
        if type(total) is int and total == len(entries):
            received = _pair_index(entries, run, discovery)
    return planned, received


def active_plan_counts(discovery, progress, run=None, *, indexes=None):
    """Compare original identities, never the already grouped display paths."""
    planned, received = indexes if indexes is not None else active_pair_indexes(discovery, run)
    counts = dict(planned=len(planned) if planned is not None else None,
                  matched=None, missing=None, outside=None)
    if planned is not None and received is not None:
        counts["matched"] = len(planned.keys() & received.keys())
        counts["missing"] = len(planned) - counts["matched"]
        counts["outside"] = len(received) - counts["matched"]
    return counts


def plan_summary(counts):
    if counts["matched"] is not None:
        return (f"Mục tiêu trong kế hoạch {counts['planned']} · Khớp biên nhận {counts['matched']} · "
                f"{counts['missing']} mục tiêu chưa khớp biên nhận · "
                f"{counts['outside']} cặp có bằng chứng ngoài kế hoạch")
    planned = counts["planned"] if counts["planned"] is not None else "Chưa xác định"
    return f"Mục tiêu trong kế hoạch {planned} · Khớp biên nhận Chưa xác định · Chưa khớp biên nhận · Chưa xác định"


def active_assessment(run, discovery):
    """Separate job termination from rule observations. Never infer URL coverage."""
    state, seconds = active_end_state(run, discovery)
    result = dict(state=state, seconds=seconds, label="", detail="")
    if active_job_omitted(discovery):
        result["label"] = "Chỉ khám phá" if run.status == "completed" else "Không có bước Active"
        return result
    receipt = _dict(discovery.get("active_routes"))
    progress = _dict(discovery.get("active_rule_evidence"))
    records = list(_objects(progress.get("progress"))) if progress.get("source") == "zap_active_scan_views" else []
    seen = {}
    conflict = not receipt_context_matches(run, discovery)
    for row in records:
        host, scan, rule = row.get("host"), row.get("scan_id"), row.get("rule_id")
        if not isinstance(host, str) or not host or type(scan) is not int or type(rule) is not int:
            conflict = True
            continue
        key = (host, scan, rule)
        if (not receipt_context_matches(run, discovery, row)
                or (_dict(progress.get("policy")).get(str(rule)) is False and row.get("requests"))
                or (key in seen and row != seen[key])
                or (row.get("state") == "complete" and row.get("reason"))):
            conflict = True
        seen[key] = row
    values = list(seen.values())
    completed = sum(r.get("state") == "complete" for r in values)
    skipped = sum(r.get("state") == "skipped" for r in values)
    reasons = [r.get("reason") for r in values if r.get("state") == "skipped"]
    expired = reasons.count("rule_timeout")
    scan_limit = reasons.count("scan_timeout")
    known = sum(reason in ("dependency", "alert_limit", "no_input_vectors", "no_nodes",
                           "technologies", "user_action") for reason in reasons)
    unexplained = skipped - expired - scan_limit - known
    sent = any(type(r.get("requests")) is int and r["requests"] > 0 for r in values)
    if receipt.get("receipt_available") is True and receipt.get("evidence") == "zap_har_after_active_marker":
        for entry in _objects(receipt.get("attempted")):
            if not receipt_context_matches(run, discovery, entry):
                conflict = True
            elif isinstance(entry.get("method"), str) and entry["method"] in _METHODS and entry.get("url"):
                sent = True
    if conflict or not values:
        result["label"] = "Chưa xác định"
    else:
        unit = "Quy tắc" if len({k[:2] for k in seen}) == 1 else "Lượt chạy quy tắc theo máy chủ"
        result["detail"] = f"{unit} · {completed} hoàn tất · {skipped} bỏ qua"
        result["rules"] = dict(complete=completed, rule_timeout=expired, scan_timeout=scan_limit,
                               other_reason=known, no_reason=unexplained,
                               unknown=len(values) - completed - skipped)
        if skipped:
            breakdown = [f"{number} {label}" for number, label in (
                (expired, "hết giờ riêng"), (scan_limit, "hết thời gian bước Active"),
                (known, "có lý do khác"), (unexplained, "chưa rõ lý do")) if number]
            result["detail"] += " (" + ", ".join(breakdown) + ")"
        if len(values) > completed + skipped:
            result["detail"] += f" · {len(values) - completed - skipped} chưa rõ kết quả"
        enabled = {int(k) for k, v in _dict(progress.get("policy")).items()
                   if v is True and re.fullmatch(r"[0-9]{1,10}", str(k))}
        missing = enabled.difference(k[2] for k in seen)
        if missing:
            result["detail"] += f" · {len(missing)} quy tắc chưa có tiến độ"
        if sent and (run.status != "completed" or skipped or receipt.get("receipt_truncated")
                     or any(r.get("state") in ("running", "pending") for r in values)):
            result["label"] = "Kiểm thử một phần"
        elif not sent or completed != len(values) or missing:
            result["label"] = "Chưa xác định"
        else:
            result["label"] = "Đã ghi nhận yêu cầu"
    return result


def active_summary(run, discovery):
    result = active_assessment(run, discovery)
    parts = [result["state"]]
    if result["label"] and result["label"] not in result["state"]:
        parts.append(result["label"])
    if result["detail"]:
        parts.append(result["detail"])
    return " · ".join(parts), result["seconds"]


def _pair(item):
    method = item.get("method")
    key = _discovery_url_key(item.get("url"))
    if isinstance(method, str) and method in _METHODS and key:
        return method, key
    return None


def _http(discovery):
    pairs = defaultdict(set)
    for entry in _objects(_dict(discovery.get("requests")).get("items")):
        key = _pair(entry)
        statuses = entry.get("http_statuses")
        if key:
            statuses = statuses if isinstance(statuses, list) else []
            pairs[key].update(code for code in statuses if type(code) is int and 100 <= code <= 599)
    return pairs


def _revision(run, discovery):
    guidance = _dict(discovery.get("scan_guidance"))
    saved = run.commit_hash or guidance.get("code_commit_hash")
    if guidance.get("latest_push_commit") and guidance.get("latest_push_commit") != saved:
        return None
    return saved if isinstance(saved, str) and re.fullmatch("[0-9a-fA-F]{40,64}", saved) else None


def _origins(discovery):
    origins = set()
    for entry in _objects(discovery.get("origins")):
        key = _discovery_url_key(entry.get("origin"))
        if key:
            parts = urlsplit(key)
            origins.add((parts.scheme, parts.netloc))
    return tuple(sorted(origins))


def _scope(run, discovery):
    meta = _dict(discovery.get("scan_metadata"))
    revision = _revision(run, discovery)
    origins = _origins(discovery)
    if not (revision and origins and run.dast_target_snapshot and meta.get("zap_version")):
        return None
    target_type = meta.get("target_type") or run.dast_target_type
    if not target_type:
        return None
    return (run.project_id, run.repository_generation, run.dast_target_snapshot, origins, revision,
            target_type, run.dast_web_discovery, run.dast_api_definition_url, meta["zap_version"], meta.get("image"))


def _active_context(run, discovery):
    if is_discovery_only_active(run):
        return None
    scope = _scope(run, discovery)
    receipt = _dict(discovery.get("active_routes"))
    context = receipt.get("context_key")
    config = _dict(_dict(discovery.get("scan_metadata")).get("active_settings"))
    policy = tuple(config.get(key) for key in ("maxRuleDurationInMins", "defaultStrength", "defaultThreshold"))
    if (not scope or not isinstance(context, str) or not context or not all(policy)
            or saved_auth_kind(run) == "unknown"
            or receipt.get("evidence") != "zap_har_after_active_marker" or not receipt.get("receipt_available")):
        return None
    return scope, saved_auth_kind(run), context, policy


def active_pairs(discovery):
    pairs = {}
    for entry in displayed_active_requests(discovery):
        key = _pair(entry)
        if key:
            pairs[key] = entry
    return pairs


def _known_urls(run, discovery):
    urls = discovery.get("urls")
    if is_legacy_active_discovery(run, discovery) or not isinstance(urls, list):
        return set(), True
    keys = {_discovery_url_key(value) for value in urls}
    return keys - {None}, None in keys or bool(discovery.get("truncated"))


def _wall_seconds(runs):
    total = 0
    for run in runs:
        if not run.started_at or not run.finished_at or run.finished_at < run.started_at:
            return None
        total += int((run.finished_at - run.started_at).total_seconds())
    return total


def _safe_pairs(keys):
    return [(method, _safe_comparison_display_url(url)) for method, url in sorted(keys)]


def current_active_evidence(run, discovery, history):
    state, seconds = active_end_state(run, discovery)
    receipt = _dict(discovery.get("active_routes"))
    if active_job_omitted(discovery) or receipt.get("receipt_truncated"):
        return {"state": state, "seconds": seconds, "pairs": None, "new": None, "repeated": None}
    pairs = active_pairs(discovery)
    scope = _active_context(run, discovery)
    prior = set()
    comparable = False
    for earlier in history:
        if earlier.scan_profile != "active":
            continue
        saved = _snapshot(earlier)
        if scope and _active_context(earlier, saved) == scope:
            if _dict(saved.get("active_routes")).get("receipt_truncated"):
                comparable = False
                break
            comparable = True
            prior.update(active_pairs(saved))
    marked = receipt.get("evidence") == "zap_har_after_active_marker" and receipt.get("receipt_available")
    return {"state": state, "seconds": seconds, "pairs": len(pairs) if marked else None,
            "new": len(pairs.keys() - prior) if comparable else None,
            "repeated": len(pairs.keys() & prior) if comparable else None}


def opposite_auth_comparison(run, candidates, evidence_filter, group_findings):
    saved = _snapshot(run)
    scope = _scope(run, saved)
    kind = saved_auth_kind(run)
    if not scope or kind == "unknown" or run.status != "completed":
        return None
    other_kind = "authenticated" if kind == "public" else "public"
    for other in candidates:
        if (other.scan_profile != run.scan_profile or other.dast_scan_preset != run.dast_scan_preset
                or other.status != "completed" or saved_auth_kind(other) != other_kind):
            continue
        other_saved = _snapshot(other)
        if _scope(other, other_saved) != scope:
            continue
        current_policy = _dict(saved.get("scan_metadata")).get("active_settings")
        other_policy = _dict(other_saved.get("scan_metadata")).get("active_settings")
        if run.scan_profile == "active" and current_policy != other_policy:
            continue
        current_pairs, other_pairs = _http(saved), _http(other_saved)
        rows = [{"method": method, "url": _safe_comparison_display_url(url),
                 "current": sorted(current_pairs.get((method, url), ())),
                 "other": sorted(other_pairs.get((method, url), ()))}
                for method, url in sorted(current_pairs.keys() | other_pairs.keys())]
        current_findings = evidence_filter(run.findings)
        other_findings = evidence_filter(other.findings)
        current_urls, current_uncertain = _known_urls(run, saved)
        other_urls, other_uncertain = _known_urls(other, other_saved)
        return {"other": other, "rows": rows,
                "current_urls": None if current_uncertain else len(current_urls),
                "other_urls": None if other_uncertain else len(other_urls),
                "current_findings": len(group_findings(current_findings)),
                "other_findings": len(group_findings(other_findings)),
                "shared_findings": sum(len({item.scan_run_id for item in group}) > 1
                                       for group in group_findings(current_findings + other_findings))}
    return None


def _comparison_dates(start, end):
    def parse(value):
        if isinstance(value, str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
            try:
                return date.fromisoformat(value)
            except ValueError:
                pass
        return None

    start_date, end_date = parse(start), parse(end)
    invalid = bool((start and not start_date) or (end and not end_date)
                   or (start_date and end_date and start_date > end_date))
    return start_date, end_date, invalid


def aggregate_active_evidence(runs, evidence_filter, group_findings, *, reference_run_id=None,
                              from_date=None, to_date=None):
    start, end, invalid_dates = _comparison_dates(from_date, to_date)
    groups = {}
    separate = []
    legacy_full = []
    for run in runs:
        if run.scan_profile != "active" or run.status != "completed" or is_discovery_only_active(run):
            continue
        discovery = _snapshot(run)
        receipt = _dict(discovery.get("active_routes"))
        if run.dast_scan_preset == "deep":
            budget = _dict(discovery.get("scan_metadata")).get("active_budget_minutes")
            if budget == 20 and receipt.get("mode") == "full_scope":
                legacy_full.append(run)
            continue
        if run.dast_scan_preset not in _SHORT_PRESETS:
            continue
        if invalid_dates:
            continue
        if start or end:
            created = run.created_at
            if created is None:
                continue
            if created.tzinfo is None:
                created = created.replace(tzinfo=timezone.utc)
            local_date = created.astimezone(_VIETNAM).date()
            if (start and local_date < start) or (end and local_date > end):
                continue
        scope = _active_context(run, discovery)
        if not scope:
            separate.append(run)
            continue
        group = groups.setdefault(scope, {"runs": [], "urls": set(), "http": set(), "pairs": defaultdict(list),
                                          "evidence": [], "incomplete": False})
        group["runs"].append(run)
        urls, incomplete = _known_urls(run, discovery)
        group["urls"].update(urls)
        group["incomplete"] |= (incomplete or bool(receipt.get("receipt_truncated"))
                                or bool(_dict(discovery.get("requests")).get("truncated")))
        group["http"].update(key for key, statuses in _http(discovery).items() if statuses)
        group["incomplete"] |= any(_pair(entry) is None for entry in displayed_active_requests(discovery))
        for key in active_pairs(discovery):
            group["pairs"][key].append(run)
        group["evidence"].extend(evidence_filter(run.findings))

    reference = next((run for run in legacy_full if run.id == reference_run_id), None)
    comparison = None
    if reference:
        snapshot = _snapshot(reference)
        group = groups.get(_active_context(reference, snapshot))
        if group:
            group_findings_list = group["evidence"]
            reference_findings = evidence_filter(reference.findings)
            left_ids = {run.id for run in group["runs"]}
            finding_diff = {"both": [], "short": [], "reference": []}
            for occurrences in group_findings(group_findings_list + reference_findings):
                found_short = any(item.scan_run_id in left_ids for item in occurrences)
                found_reference = any(item.scan_run_id == reference.id for item in occurrences)
                category = "both" if found_short and found_reference else "short" if found_short else "reference"
                finding_diff[category].append(occurrences[0])
            right_urls, right_incomplete = _known_urls(reference, snapshot)
            right_http = {key for key, statuses in _http(snapshot).items() if statuses}
            left = group["pairs"].keys()
            right = active_pairs(snapshot).keys()
            left_phases = finding_sources(group_findings_list, group_findings)
            right_phases = finding_sources(reference_findings, group_findings)
            comparison = {
                "reference": reference, "runs": group["runs"],
                "summary": [
                    ("Lượt quét", len(group["runs"]), 1),
                    ("URL khám phá", len(group["urls"]), len(right_urls)),
                    ("Cặp phương thức–URL có mã HTTP", len(group["http"]), len(right_http)),
                    ("Cặp phương thức–URL có yêu cầu Active khớp", len(left), len(right)),
                    ("Phát hiện Passive", len(left_phases["passive"]), len(right_phases["passive"])),
                    ("Phát hiện Active", len(left_phases["active"]), len(right_phases["active"])),
                    ("Phát hiện từ cả hai nguồn", len(left_phases["mixed"]), len(right_phases["mixed"])),
                    ("Phát hiện chưa rõ nguồn", len(left_phases["unknown"]), len(right_phases["unknown"])),
                    ("Tổng thời lượng", _wall_seconds(group["runs"]), _wall_seconds([reference])),
                ],
                "incomplete": right_incomplete or group["incomplete"],
                "pairs_both": _safe_pairs(left & right),
                "pairs_short": _safe_pairs(left - right),
                "pairs_reference": _safe_pairs(right - left),
                "finding_diff": finding_diff,
            }

    for group in groups.values():
        phase = finding_sources(group.pop("evidence"), group_findings)
        group["findings"] = {key: len(value) for key, value in phase.items()}
        group["auth"] = auth_context_label(group["runs"][-1])
        group["seconds"] = _wall_seconds(group["runs"])
        group["pair_rows"] = [{"method": method, "url": _safe_comparison_display_url(url), "runs": occurrences}
                              for (method, url), occurrences in sorted(group.pop("pairs").items())]
    return {"groups": list(reversed(groups.values())), "separate": separate, "legacy_full": list(reversed(legacy_full)),
            "reference": reference, "comparison": comparison, "invalid_dates": invalid_dates,
            "from_date": start.isoformat() if start else "", "to_date": end.isoformat() if end else ""}
