"""Comparison and presentation summaries for sanitized ZAP discovery data."""

import json
import re
from core.request_memo import request_memo
from dast.view_keys import active_route_display_key as _active_route_url_key
from dast.dast_auth_context import _snapshot
from urllib.parse import unquote, urlsplit


from .discovery_comparison import (
    _DYNAMIC_PATH_PART,
    _discovery_comparison_sets,
    _discovery_url_key,
    _origin_and_path,
    _safe_comparison_display_url,
    compare_saved_discovery_urls,
    passive_receipts_by_url,
    summarize_dast_discovery_by_origin,
)
from .finding_comparisons import (
    compare_dast_findings,
    compare_dast_profiles,
    compare_discovered_requests,
    newly_discovered_dast_findings,
    observed_auth_contexts,
    summarize_dast_findings,
)


def _displayable_zap_attack(value):
    """Keep recognizable test syntax while masking arbitrary identifiers."""
    if not isinstance(value, str) or not value:
        return None
    if re.search(r"(?i)token|secret|passw|bearer|authorization|api[_-]?key|cookie|@", value):
        return None
    if not re.search(r"(?i)<script|alert\s*\(|onerror\s*=|\b(?:union|select|sleep|exec|benchmark|waitfor|concat|updatexml|extractvalue|xp_cmdshell)\b|(?:['\"]\s*(?:or|and)\s*['\"\d])|\b(?:or|and)\s+\d+\s*=|\.\.[/\\]|%2e%2e(?:%2f|%5c)|\$\{|\{\{|\|\||&&|<svg|<img|https?://|(?:;|\||`)\s*(?:id|whoami|cat|ping|nslookup|curl)\b", value):
        return None
    value = re.sub(r"(?i)\b(https?)://[^/\s?#]+", r"\1://[MASKED]", value)
    allowed = {"script", "alert", "onerror", "or", "and", "union", "select", "sleep",
               "true", "false", "null", "svg", "img", "src", "javascript", "xss",
               "from", "where", "as", "exec", "benchmark", "waitfor", "delay", "concat",
               "updatexml", "extractvalue", "xp_cmdshell", "and", "order", "by", "group",
               "onload", "prompt", "document", "window", "confirm", "eval", "etc", "passwd", "masked",
               "http", "https", "id", "whoami", "cat", "ping", "nslookup", "curl"}
    def mask_word(match):
        word = match.group()
        return word if word.lower() in allowed else "[MASKED]"
    value = re.sub(r"[^\W\d]+(?:_[^\W\d]+)*", mask_word, value)
    return re.sub(r"\d{4,}", "[MASKED]", value)


def summarize_baseline_url_progress(run, history, findings=()):
    """Build a cumulative URL-level Baseline view from compatible saved runs."""
    from dast.dast_endpoint_inventory import (_has_repeated_scope_base_path, _same_scope,
                                              normalize_path, path_flags)
    from scanning.pipeline import (_DAST_SEED_DANGEROUS_PATH, _DAST_SEED_STATIC_PATH,
                                   _safe_dast_seed_url, normalize_dast_target, ScannerError)

    try:
        target = normalize_dast_target(run.dast_target_snapshot) if getattr(run, "dast_target_snapshot", None) else None
    except (ScannerError, ValueError):
        target = None

    def parse(candidate):
        return _snapshot(getattr(candidate, "dast_discovery_json", None))

    current = parse(run)
    current_urls = current.get("urls")
    if not isinstance(current_urls, list):
        return None
    current_origins = {_origin_and_path(value)[0] for value in current_urls}
    if target:
        current_origins.add(_origin_and_path(target)[0])
    current_origins.discard(None)
    context = current.get("auth_context_key")
    from dast.dast_endpoint_inventory import is_legacy_active_discovery
    prior = [item for item in history if getattr(item, "scan_profile", None) == "baseline"
             or (getattr(item, "scan_profile", None) == "active"
                 and not is_legacy_active_discovery(item, parse(item)))]
    all_runs = [*prior, run]
    comparison_history = ([item for item in history if getattr(item, "scan_profile", None) == "baseline"]
                          if getattr(run, "scan_profile", None) == "baseline" else history)
    compared = _discovery_comparison_sets(run, comparison_history)
    comparison_groups = compared[2] if compared else {}
    passive = passive_receipts_by_url([item for item in all_runs
                                       if item is run or (context and parse(item).get("auth_context_key") == context)],
                                      include_active=True)
    profiles_by_run = {item.id: item.scan_profile for item in all_runs}
    requests_by_run = {}
    rows = {}
    incomplete = False
    for item in all_runs:
        saved = parse(item)
        urls = saved.get("urls")
        if not isinstance(urls, list):
            incomplete = True
            continue
        incomplete = incomplete or bool(saved.get("truncated"))
        for url in urls:
            key = _discovery_url_key(url)
            if not key:
                continue
            row = rows.setdefault(key, {"url": key, "first_run_id": item.id, "last_run_id": item.id,
                                        "passive_run_id": None, "active_options": [], "finding_id": None,
                                        "seen_run_ids": [], "compatible_observed": False})
            if item.id not in row["seen_run_ids"]:
                row["seen_run_ids"].append(item.id)
            if item is run or (context and saved.get("auth_context_key") == context):
                row["compatible_observed"] = True
            row["last_run_id"] = item.id
        requests = saved.get("requests")
        status_urls = set()
        for request in requests.get("items", []) if isinstance(requests, dict) else []:
            if isinstance(request, dict) and request.get("method") in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}:
                request_key = _discovery_url_key(request.get("url"))
                if request_key:
                    statuses = request.get("http_statuses")
                    by_method = requests_by_run.setdefault(item.id, {}).setdefault(request_key, {})
                    saved_statuses = by_method.setdefault(request["method"], set())
                    if isinstance(statuses, list):
                        saved_statuses.update(v for v in statuses if type(v) is int and 100 <= v <= 599)
            if not isinstance(request, dict) or request.get("method") != "GET":
                continue
            row = rows.get(_discovery_url_key(request.get("url")))
            statuses = request.get("http_statuses")
            if row and (item is run or (context and saved.get("auth_context_key") == context)):
                url_key = _discovery_url_key(request.get("url"))
                if url_key not in status_urls:
                    row["_get_http_statuses"] = []
                    status_urls.add(url_key)
                if isinstance(statuses, list):
                    row["_get_http_statuses"].extend(
                        value for value in statuses if isinstance(value, int) and not isinstance(value, bool))
        candidates = summarize_baseline_active_candidates(saved)
        for candidate in (candidates or {}).get("rows", []):
            key = _discovery_url_key(candidate.get("url"))
            row = rows.get(key)
            if row:
                row.setdefault("_candidates", {})[candidate["method"]] = {
                    "method": candidate["method"], "kind": candidate["kind"], "label": candidate["label"],
                    "reason": candidate["reason"], "http_status_labels": candidate["http_status_labels"],
                }

    if compared:
        for key in comparison_groups['missing'] - rows.keys():
            rows[key] = {'url': key, 'first_run_id': compared[0], 'last_run_id': compared[0],
                         'passive_run_id': None, 'active_options': [], 'finding_id': None,
                         'seen_run_ids': [compared[0]], 'compatible_observed': False,
                         'comparison_only': True}

    for group in summarize_dast_discovery_by_origin(current, findings, evidence_findings=findings):
        for item in group.get("web_url_rows", []) + group.get("api_url_rows", []):
            row = rows.get(_discovery_url_key(item.get("url")))
            if row and item.get("finding_id"):
                row["finding_id"] = item["finding_id"]
    for key, row in rows.items():
        row['safe_display_url'] = _safe_comparison_display_url(key)
        row['comparison_group'] = next((name for name, values in comparison_groups.items() if key in values), '')
        row['seen_in_current'] = run.id in row['seen_run_ids']
        if key in passive:
            row["passive_run_id"] = passive[key]["run_id"]
        row["passive_profile"] = profiles_by_run.get(row["passive_run_id"])
        by_method = requests_by_run.get(row["passive_run_id"], {}).get(key, {})
        row["passive_requests"] = [
            {"method": method, "statuses": sorted(statuses)} for method, statuses in sorted(by_method.items())
        ]
        row["active_options"] = list(row.pop("_candidates", {}).values())
        origin, path = _origin_and_path(key)
        stored_path = normalize_path(key)
        dynamic, seed_eligible = path_flags(stored_path) if stored_path else (0, 0)
        repeated = _same_scope(key, target) and _has_repeated_scope_base_path(key, target)
        row["active_eligible"] = bool(origin and origin in current_origins and seed_eligible and not repeated and _safe_dast_seed_url(key, (origin,)))
        unverified_legacy = (is_legacy_active_discovery(run, current)
                             and row["seen_run_ids"] == [run.id])
        if unverified_legacy:
            row["active_eligible"] = False
        row["get_http_statuses"] = row.pop("_get_http_statuses", [])
        not_found = bool(row["get_http_statuses"] and set(row["get_http_statuses"]) == {404})
        row["active_deep_only"] = bool(not_found and row["active_eligible"])
        if row["active_deep_only"]:
            row["active_eligible"] = False
        if row.get('comparison_only'):
            row['active_eligible'] = False
            row['active_deep_only'] = False
            row['active_seed_reason'] = 'Chưa có dữ liệu ở lượt này.'
        elif unverified_legacy:
            row["active_seed_reason"] = "Dữ liệu Active cũ chưa xác định được nguồn khám phá; cần đối chiếu lại."
        elif row["active_deep_only"]:
            row["active_seed_reason"] = "GET gần nhất trả HTTP 404; có thể thử ở chế độ Chuyên sâu."
        elif row["active_eligible"]:
            row["active_seed_reason"] = "URL có thể dùng làm điểm bắt đầu GET."
        elif origin not in current_origins:
            row["active_seed_reason"] = "Chưa thấy địa chỉ gốc này trong lượt hiện tại."
        elif repeated:
            row["active_seed_reason"] = "Đường dẫn lặp tiền tố của ứng dụng; cần kiểm tra lại URL."
        elif dynamic:
            row["active_seed_reason"] = "Đường dẫn cần giá trị cụ thể trước khi gửi request."
        elif path and _DAST_SEED_DANGEROUS_PATH.search(unquote(path)):
            row["active_seed_reason"] = "Tên đường dẫn có thể gắn với thao tác thay đổi dữ liệu."
        elif path and _DAST_SEED_STATIC_PATH.search(unquote(path)):
            row["active_seed_reason"] = "Tài nguyên tĩnh không được chọn làm điểm bắt đầu GET."
        else:
            row["active_seed_reason"] = "URL chưa đáp ứng điều kiện chọn điểm bắt đầu GET."
    display_groups = {}
    for key in sorted(rows):
        display_groups.setdefault(rows[key]['safe_display_url'], []).append(key)
    for keys in display_groups.values():
        if len(keys) > 1:
            for index, key in enumerate(keys, 1):
                rows[key]['display_label'] = f'URL {index}'
    return {"rows": [rows[key] for key in sorted(rows)], "incomplete": incomplete,
            "comparison": compare_saved_discovery_urls(run, [item for item in history if getattr(item, "scan_profile", None) == "baseline"])}


@request_memo(48, snapshot=True)
def matched_active_requests(discovery):
    """Return marked requests that exactly match a known pre-Active route."""
    if not isinstance(discovery, dict):
        return []
    receipt = discovery.get("active_routes")
    if (not isinstance(receipt, dict) or not receipt.get("receipt_available") or
            receipt.get("evidence") != "zap_har_after_active_marker"):
        return []
    known, known_ids = set(), set()
    selected_only = receipt.get("route_evidence_version") == 2 and receipt.get("mode") != "full_scope"
    if not selected_only:
        observations = discovery.get("requests")
        items = observations.get("items") if isinstance(observations, dict) else []
        for item in items if isinstance(items, list) else []:
            if isinstance(item, dict):
                key = _active_route_url_key(item.get("method"), item.get("url"))
                route_id = item.get("route_id")
                if key and isinstance(route_id, str) and re.fullmatch(r"[0-9a-f]{64}", route_id):
                    known_ids.add((key[0], route_id))
                if key and "{value}" not in key[1]:
                    known.add(key)
        for url in discovery.get("urls", []) if isinstance(discovery.get("urls"), list) else []:
            key = _active_route_url_key("GET", url)
            if key and "{value}" not in key[1]:
                known.add(key)
    # New snapshots contain a preselected route list; legacy snapshots can
    # include Active-generated URLs and must not supply provenance by themselves.
    if receipt.get("route_evidence_version") == 2:
        for item in receipt.get("planned", []) if isinstance(receipt.get("planned"), list) else []:
            if isinstance(item, dict):
                key = _active_route_url_key(item.get("method"), item.get("url"))
                route_id = item.get("route_id")
                if key and isinstance(route_id, str) and re.fullmatch(r"[0-9a-f]{64}", route_id):
                    known_ids.add((key[0], route_id))
                if key and "{value}" not in key[1]:
                    known.add(key)
    matched = []
    for item in receipt.get("attempted", []) if isinstance(receipt.get("attempted"), list) else []:
        if isinstance(item, dict):
            key = _active_route_url_key(item.get("method"), item.get("url"))
            route_id = item.get("route_id")
            if key and (key in known or (isinstance(route_id, str) and (key[0], route_id) in known_ids)):
                matched.append(item)
    return matched


def _saved_request_rule_ids(item):
    values = item.get("rule_ids")
    return {value for value in values if type(value) is int and 0 < value <= 2_147_483_647} if isinstance(values, list) else set()


def active_job_omitted(discovery):
    """An explicit plan without an Active job rules out Active evidence."""
    metadata = discovery.get("scan_metadata") if isinstance(discovery, dict) else None
    jobs = metadata.get("automation_jobs") if isinstance(metadata, dict) else None
    return isinstance(jobs, list) and "activeScan" not in jobs


def displayed_active_requests(discovery):
    """Read observations for presentation, preserving legacy unknown plans."""
    return [] if active_job_omitted(discovery) else matched_active_requests(discovery)


@request_memo(48, snapshot=True)
def unmatched_active_requests(discovery):
    """Keep unmatched Active request URLs separate from route progress."""
    if not isinstance(discovery, dict) or active_job_omitted(discovery):
        return []
    receipt = discovery.get("active_routes")
    if (not isinstance(receipt, dict) or not receipt.get("receipt_available") or
            receipt.get("evidence") != "zap_har_after_active_marker"):
        return []
    matched = {(_active_route_url_key(item.get("method"), item.get("url")), item.get("route_id"))
               for item in displayed_active_requests(discovery)}
    def saved_keys(field):
        entries = receipt.get(field)
        return [(_active_route_url_key(item.get("method"), item.get("url")), item.get("route_id"))
                for item in entries if isinstance(item, dict)] if isinstance(entries, list) else []

    methods_by_url = {}
    for key, _ in saved_keys("planned"):
        if key and "{value}" not in key[1]:
            methods_by_url.setdefault(key[1], set()).add(key[0])
    previous = {(key, route_id if "{value}" in key[1] else None)
                for key, route_id in saved_keys("previous_attempted")
                if key and ("{value}" not in key[1] or route_id)}

    rows = {}
    attempted = receipt.get("attempted")
    for item in attempted if isinstance(attempted, list) else []:
        if not isinstance(item, dict):
            continue
        key = _active_route_url_key(item.get("method"), item.get("url"))
        if not key or (key, item.get("route_id")) in matched:
            continue
        row = rows.setdefault(key, {"method": key[0], "url": key[1], "http_statuses": set(), "samples": [], "rule_ids": set()})
        row["rule_ids"].update(_saved_request_rule_ids(item))
        methods = methods_by_url.get(key[1])
        if methods and key[0] not in methods:
            row["different_planned_method"] = True
        previous_key = (key, item.get("route_id") if "{value}" in key[1] else None)
        if previous_key in previous:
            row["seen_in_previous_active"] = True
        statuses = item.get("http_statuses")
        if isinstance(statuses, list):
            row["http_statuses"].update(value for value in statuses
                                        if isinstance(value, int) and not isinstance(value, bool) and 100 <= value <= 599)
        values = item.get("request_values")
        samples = values.get("samples") if isinstance(values, dict) else []
        for sample in samples if isinstance(samples, list) else []:
            if not isinstance(sample, dict) or sample.get("location") not in {"query", "body", "header", "path"}:
                continue
            safe = _displayable_zap_attack(sample.get("value"))
            pair = {"location": sample["location"], "value": safe}
            if safe and pair not in row["samples"]:
                row["samples"].append(pair)
    for row in rows.values():
        row["http_statuses"] = sorted(row["http_statuses"])
        rule_ids = row.pop("rule_ids")
        if rule_ids:
            row["rule_ids"] = sorted(rule_ids)
    return [rows[key] for key in sorted(rows)]


def summarize_active_route_receipt(discovery):
    """Prepare a route-level Active receipt for presentation only.

    The source is the post-Active HAR marker recorded by the pipeline.  A
    planned route is kept separate from an attempted route so an interrupted
    ZAP job cannot inflate testing history in the UI.
    """
    if not isinstance(discovery, dict):
        return None
    raw = discovery.get("active_routes")
    if not isinstance(raw, dict):
        return None
    confirmed = bool(not active_job_omitted(discovery) and raw.get("receipt_available")
                     and raw.get("evidence") == "zap_har_after_active_marker")
    attempted = displayed_active_requests(discovery) if confirmed else []
    attempted_keys = {
        (str(item.get("method") or "").upper(), item.get("url"))
        for item in attempted if isinstance(item, dict) and isinstance(item.get("url"), str)
    }
    planned_by_key = {
        (str(item.get("method") or "GET").upper(), item.get("url")): item
        for item in raw.get("planned", [])
        if isinstance(item, dict) and isinstance(item.get("url"), str)
    }
    attempted_rows = []
    for item in attempted:
        if not isinstance(item, dict) or not isinstance(item.get("url"), str):
            continue
        key = (str(item.get("method") or "GET").upper(), item["url"])
        planned = planned_by_key.get(key, {})
        attempted_rows.append({
            "method": key[0], "url": item["url"],
            "reason": planned.get("reason", "active_scan"),
        })
    planned_rows = []
    for item in raw.get("planned", []) if isinstance(raw.get("planned"), list) else []:
        if not isinstance(item, dict) or not isinstance(item.get("url"), str):
            continue
        key = (str(item.get("method") or "GET").upper(), item["url"])
        planned_rows.append({
            **item,
            "attempted_this_run": key in attempted_keys,
        })
    return {
        "mode": raw.get("mode"),
        "receipt_available": confirmed,
        "receipt_truncated": bool(raw.get("receipt_truncated")),
        "previously_attempted_total": raw.get("previously_attempted_total", 0),
        "planned_total": raw.get("planned_total", len(planned_rows)),
        "attempted_total": len(attempted) if confirmed else None,
        "eligible_total": raw.get("eligible_total", 0),
        "verification_priority_total": raw.get("verification_priority_total", 0),
        "previous_active_run_id": raw.get("previous_active_run_id"),
        "attempted_rows": attempted_rows,
        "planned_rows": planned_rows,
        "attempted": attempted,
        "previous_attempted": raw.get("previous_attempted", []),
        "deferred": raw.get("deferred", []),
    }


def summarize_run_routes(discovery, findings=()):
    """Associate only saved request and scanner evidence for one DAST run."""
    if not isinstance(discovery, dict):
        return None

    def safe_statuses(values):
        return sorted({value for value in values if isinstance(value, int) and not isinstance(value, bool)
                       and 100 <= value <= 599}) if isinstance(values, list) else []

    requests = discovery.get("requests")
    if not isinstance(requests, dict) or not isinstance(requests.get("items"), list):
        return None
    rows = {}
    for item in requests["items"]:
        if not isinstance(item, dict) or not isinstance(item.get("method"), str):
            continue
        key = _active_route_url_key(item.get("method"), item.get("url"))
        if key:
            row = rows.setdefault(key, {"method": key[0], "url": key[1], "observed": True,
                                        "active_sent": False, "finding_count": 0,
                                        "http_statuses": [], "active_http_statuses": []})
            row["http_statuses"] = sorted(set(row["http_statuses"]) | set(safe_statuses(item.get("http_statuses"))))
    receipt = discovery.get("active_routes")
    receipt_confirmed = bool(not active_job_omitted(discovery) and isinstance(receipt, dict) and receipt.get("receipt_available")
                             and receipt.get("evidence") == "zap_har_after_active_marker")
    if receipt_confirmed:
        attempted = displayed_active_requests(discovery)
        for item in attempted if isinstance(attempted, list) else []:
            if not isinstance(item, dict) or not isinstance(item.get("method"), str):
                continue
            key = _active_route_url_key(item.get("method"), item.get("url"))
            if key:
                row = rows.setdefault(key, {"method": key[0], "url": key[1], "observed": False,
                                            "active_sent": False, "finding_count": 0,
                                            "http_statuses": [], "active_http_statuses": []})
                row["active_sent"] = True
                row["active_http_statuses"] = safe_statuses(item.get("http_statuses"))
                rule_ids = _saved_request_rule_ids(item)
                if rule_ids:
                    row["request_rule_ids"] = sorted(rule_ids | set(row.get("request_rule_ids", [])))
                values = item.get("request_values")
                if isinstance(values, dict):
                    samples = values.get("samples")
                    row["request_values"] = {
                        "samples": [{"location": sample["location"], "value": safe_value,
                                     "http_statuses": safe_statuses(sample.get("http_statuses"))}
                                    for sample in (samples if isinstance(samples, list) else [])
                                    if isinstance(sample, dict) and sample.get("location") in {"query", "body", "header", "path"}
                                    and (safe_value := _displayable_zap_attack(sample.get("value")))],
                        "masked_count": values.get("masked_count") if isinstance(values.get("masked_count"), int) and values["masked_count"] >= 0 else 0,
                        "truncated": bool(values.get("truncated")),
                    }
    evidence_incomplete = False
    for finding in findings:
        if getattr(finding, "tool", None) != "zap":
            continue
        try:
            raw = json.loads(finding.raw_output or "{}")
            instances = raw.get("related_instances") or [raw.get("instance")]
            if raw.get("related_instances_truncated") or not isinstance(instances, list):
                evidence_incomplete = True
                continue
            keys = set()
            for item in instances:
                if not isinstance(item, dict) or not isinstance(item.get("method"), str):
                    evidence_incomplete = True
                    continue
                key = _active_route_url_key(item.get("method"), item.get("uri") or item.get("url"))
                if key:
                    keys.add(key)
                    payload = _displayable_zap_attack(item.get("attack"))
                    if key in rows and payload and getattr(finding, "id", None):
                        entry = {"value": payload, "finding_id": finding.id}
                        values = rows[key].setdefault("payloads", [])
                        if entry not in values and len(values) < 10:
                            values.append(entry)
                else:
                    evidence_incomplete = True
            for key in keys:
                if key in rows:
                    rows[key]["finding_count"] += 1
                    if getattr(finding, "id", None):
                        rows[key].setdefault("finding_ids", []).append(finding.id)
        except (TypeError, ValueError, AttributeError):
            evidence_incomplete = True
    def status_label(status):
        label = {401: "chưa được xác thực", 403: "bị từ chối", 404: "không tìm thấy"}.get(status)
        if label is None and 500 <= status <= 599:
            label = "phản hồi lỗi máy chủ"
        return f"{status} ({label})" if label else str(status)

    ordered_rows = [rows[key] for key in sorted(rows)]
    for row in ordered_rows:
        row.setdefault("payloads", [])
        row["http_status_labels"] = [status_label(status) for status in row["http_statuses"]]
        row["active_http_status_labels"] = [status_label(status) for status in row["active_http_statuses"]]
    return {
        "rows": ordered_rows,
        "receipt_confirmed": receipt_confirmed,
        "truncated": bool(requests.get("truncated") or
                          (isinstance(receipt, dict) and receipt.get("receipt_truncated"))),
        "evidence_incomplete": evidence_incomplete,
    }


def group_route_finding_history(runs, evidence_filter, group_representatives):
    """Group attributable saved findings without converting missing findings into fixes."""
    grouped = {}
    for run in runs:
        try:
            discovery = json.loads(run.dast_discovery_json or "{}")
            valid = evidence_filter(run.findings)
            by_id = {finding.id: finding for finding in valid}
            summary = summarize_run_routes(discovery, valid)
            for row in (summary or {}).get("rows", []):
                if "{value}" in row["url"]:
                    continue
                for finding_id in row.get("finding_ids", []):
                    if finding_id in by_id:
                        grouped.setdefault((row["method"], row["url"]), []).append(by_id[finding_id])
        except (TypeError, ValueError, AttributeError):
            continue
    return {key: group_representatives(findings) for key, findings in grouped.items()}


def summarize_active_route_progress(run, history, findings=(), retained_run_ids=()):
    """Join retained route and Active evidence as of one scan."""
    from scanning.pipeline import _active_route_private_id, _safe_dast_seed_url

    def parse(candidate):
        return _snapshot(getattr(candidate, "dast_discovery_json", None))

    discovery = parse(run)
    receipt = discovery.get("active_routes")
    summary = summarize_run_routes(discovery, findings)
    if not isinstance(receipt, dict):
        if summary is None:
            return None
        receipt = {}
    rows = {}

    def get_row(item):
        if not isinstance(item, dict) or not isinstance(item.get("method"), str) or not item.get("method"):
            return None
        key = _active_route_url_key(item.get("method"), item.get("url"))
        if not key or not key[0] in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}:
            return None
        route_id = item.get("route_id") or _active_route_private_id(item.get("method"), item.get("url"))
        if "{value}" in key[1] and route_id:
            key = (*key, route_id)
        row = rows.setdefault(key, {"method": key[0], "url": key[1], "source_run_id": None,
                                    "source_label": None, "last_active_run_id": None,
                                    "active_this_run": False, "eligible": False,
                                    "finding_count": 0, "http_status_labels": [],
                                    "active_http_status_labels": []})
        origin, _ = _origin_and_path(row["url"])
        row["eligible"] = row["eligible"] or bool(
            row["method"] == "GET" and origin and _safe_dast_seed_url(row["url"], (origin,)))
        return row

    planned = (receipt.get("planned") if receipt.get("route_evidence_version") == 2
               and isinstance(receipt.get("planned"), list) else [])
    for url in discovery.get("urls", []) if isinstance(discovery.get("urls"), list) else []:
        get_row({"method": "GET", "url": url})
    for item in planned:
        row = get_row(item)
        if row:
            row["eligible"] = True
    for item in (summary or {}).get("rows", []):
        row = get_row(item)
        if not row:
            continue
        row["finding_count"] = item.get("finding_count", 0)
        row["http_status_labels"] = item.get("http_status_labels", [])
        row["active_http_status_labels"] = item.get("active_http_status_labels", [])
        row["payloads"] = item.get("payloads", [])
        row["request_values"] = item.get("request_values")
        if item.get("active_sent") and "{value}" not in row["url"]:
            row["active_this_run"] = True
            row["last_active_run_id"] = run.id
    confirmed = bool(not active_job_omitted(discovery) and receipt.get("receipt_available")
                     and receipt.get("evidence") == "zap_har_after_active_marker")
    if confirmed:
        attempted = displayed_active_requests(discovery)
        for item in attempted if isinstance(attempted, list) else []:
            row = get_row(item)
            if row:
                row["active_this_run"] = True
                row["last_active_run_id"] = run.id
                rule_ids = _saved_request_rule_ids(item)
                if rule_ids:
                    row["request_rule_ids"] = sorted(rule_ids | set(row.get("request_rule_ids", [])))

    context_key = discovery.get("auth_context_key")
    history_incomplete = False
    for previous in history:
        saved = parse(previous)
        previous_receipt = saved.get("active_routes")
        from dast.dast_endpoint_inventory import is_legacy_active_discovery
        if not is_legacy_active_discovery(previous, saved):
            for url in saved.get("urls", []) if isinstance(saved.get("urls"), list) else []:
                get_row({"method": "GET", "url": url})
        if context_key and saved.get("auth_context_key") == context_key:
            for url in saved.get("urls", []) if isinstance(saved.get("urls"), list) else []:
                get_row({"method": "GET", "url": url})
            previous_requests = saved.get("requests")
            items = previous_requests.get("items") if isinstance(previous_requests, dict) else None
            if not isinstance(items, list) or previous_requests.get("truncated"):
                history_incomplete = True
            for item in items if isinstance(items, list) else []:
                get_row(item)
            if (getattr(previous, "scan_profile", None) == "active" and
                    (not isinstance(previous_receipt, dict) or not previous_receipt.get("receipt_available")
                     or previous_receipt.get("evidence") != "zap_har_after_active_marker"
                     or previous_receipt.get("receipt_truncated"))):
                history_incomplete = True
        if (context_key and saved.get("auth_context_key") == context_key
                and getattr(previous, "scan_profile", None) == "active"
                and isinstance(previous_receipt, dict)
                and previous_receipt.get("context_key") == context_key
                and previous_receipt.get("receipt_available")
                and previous_receipt.get("evidence") == "zap_har_after_active_marker"):
            attempted = displayed_active_requests(saved)
            for item in attempted if isinstance(attempted, list) else []:
                row = get_row(item)
                if row and row["method"] == "GET":
                    row["eligible"] = True
                if row and not row["active_this_run"]:
                    row["last_active_run_id"] = previous.id

    rows_by_url = {}
    for row in rows.values():
        rows_by_url.setdefault(row["url"], []).append(row)
    for previous in [*history, run]:
        saved = parse(previous)
        observations = saved.get("requests")
        items = observations.get("items") if isinstance(observations, dict) else None
        for item in items if isinstance(items, list) else []:
            if not isinstance(item, dict):
                continue
            row = get_row(item)
            if row and row["source_run_id"] is None:
                row["source_run_id"] = previous.id
                row["source_label"] = "ZAP"
        urls = saved.get("urls")
        for url in urls if isinstance(urls, list) else []:
            key = _active_route_url_key("GET", url) if isinstance(url, str) else None
            matching = rows_by_url.get(key[1] if key else None, [])
            if key and "{value}" in key[1] and len(matching) != 1:
                continue
            for row in matching:
                if row["source_run_id"] is None:
                    row["source_run_id"] = previous.id
                    row["source_label"] = "URL ZAP"

    guidance = discovery.get("scan_guidance")
    if (isinstance(guidance, dict) and isinstance(guidance.get("code_run_id"), int)
            and guidance["code_run_id"] in retained_run_ids):
        code_run_id = guidance["code_run_id"]
        seed_routes = guidance.get("seed_routes")
        rows_by_path = {}
        for row in rows.values():
            rows_by_path.setdefault((row["method"], urlsplit(row["url"]).path), []).append(row)
        for seed in seed_routes if isinstance(seed_routes, list) else []:
            if not isinstance(seed, dict) or "Route Code Scan" not in (seed.get("sources") or []):
                continue
            matching = [row for row in rows_by_path.get((seed.get("method"), seed.get("path")), [])
                        if row["source_run_id"] is None]
            if len(matching) == 1:
                matching[0]["source_run_id"] = code_run_id
                matching[0]["source_label"] = "Code Scan"

    # A marked Active request proves when this request URL was observed, not
    # which application route or crawler produced it.
    for row in rows.values():
        if row["active_this_run"] and row["source_run_id"] is None:
            row["source_run_id"] = run.id
            row["source_label"] = "Request Active"

    # Display retained receipts from other login contexts without using them
    # to decide whether the current context has already been tested.
    for candidate in [*history, run]:
        saved = discovery if candidate is run else parse(candidate)
        saved_receipt = saved.get("active_routes")
        if (getattr(candidate, "scan_profile", None) != "active" or
                not isinstance(saved_receipt, dict) or not saved_receipt.get("receipt_available") or
                saved_receipt.get("evidence") != "zap_har_after_active_marker"):
            continue
        kind = saved.get("auth_context_kind")
        if kind not in {"public", "authenticated"}:
            kind = "unknown"
        same_context = bool(context_key and saved.get("auth_context_key") == context_key and
                            saved_receipt.get("context_key") == context_key)
        attempted = displayed_active_requests(saved)
        for item in attempted if isinstance(attempted, list) else []:
            key = _active_route_url_key(item.get("method"), item.get("url")) if isinstance(item, dict) else None
            if not key:
                continue
            route_id = item.get("route_id") or _active_route_private_id(item.get("method"), item.get("url"))
            row_key = (*key, route_id) if "{value}" in key[1] and route_id else key
            existed = row_key in rows
            row = get_row(item)
            if not row:
                continue
            if not existed:
                row["other_context_only"] = True
                row["source_run_id"] = candidate.id
                row["source_label"] = "Active"
            observations = row.setdefault("active_contexts", {})
            observations[(kind, same_context)] = candidate.id
            if candidate is not run:
                previous_observations = row.setdefault("previous_active_contexts", {})
                previous_observations[(kind, same_context)] = candidate.id

    ordered = [rows[key] for key in sorted(rows)]
    incomplete = (not confirmed or summary is None or history_incomplete or bool((summary or {}).get("truncated"))
                  or bool(receipt.get("receipt_truncated")))
    for row in ordered:
        if row.get("other_context_only"):
            row["state"] = "other"
        elif row["active_this_run"]:
            row["state"] = "current"
        elif row["last_active_run_id"]:
            row["state"] = "previous"
        elif not row["eligible"]:
            row["state"] = "manual"
        else:
            row["state"] = "unknown" if incomplete else "pending"
    eligible = [row for row in ordered if row["eligible"] and not row.get("other_context_only")]
    expected = receipt.get("eligible_total")
    all_sent = bool(
        getattr(run, "status", None) == "completed" and not incomplete and context_key
        and isinstance(expected, int) and expected > 0 and len(eligible) == expected
        and receipt.get("planned_total") == len(planned)
        and all("{value}" not in row["url"] for row in eligible)
        and all(row["last_active_run_id"] for row in eligible)
    )
    return {"rows": ordered, "unmatched_active_requests": unmatched_active_requests(discovery),
            "receipt_confirmed": confirmed, "incomplete": incomplete,
            "receipt_error": receipt.get("receipt_error") if receipt.get("receipt_error") == "har_too_large" else None,
            "comparison": compare_saved_discovery_urls(run, history),
            "evidence_incomplete": bool((summary or {}).get("evidence_incomplete")), "all_sent": all_sent}


def summarize_baseline_active_candidates(discovery):
    """Describe reusable discovery evidence without asserting Active eligibility."""
    from scanning.pipeline import (_DAST_SEED_DANGEROUS_PATH, _DAST_SEED_STATIC_PATH,
                                   _safe_dast_seed_url)

    summary = summarize_run_routes(discovery)
    if not isinstance(discovery, dict):
        return None
    source_rows = list(summary["rows"]) if summary else []
    seen_urls = {row["url"] for row in source_rows}
    saved_urls = discovery.get("urls")
    for value in saved_urls if isinstance(saved_urls, list) else []:
        key = _active_route_url_key("UNKNOWN", value)
        if key and key[1] not in seen_urls:
            source_rows.append({"method": "UNKNOWN", "url": key[1], "observed": True, "site_tree_only": True,
                                "http_statuses": [], "http_status_labels": []})
            seen_urls.add(key[1])
    rows = []
    for row in source_rows:
        if not row["observed"]:
            continue
        method, url = row["method"], row["url"]
        origin, path = _origin_and_path(url)
        if not origin or not path:
            continue
        if method == "GET" and _safe_dast_seed_url(url, (origin,)):
            kind = "seed"
            label = "Có thể làm điểm bắt đầu"
            reason = "GET có đường dẫn phù hợp để dẫn đường."
        elif _DYNAMIC_PATH_PART.search(path):
            kind = "rediscover"
            label = "Cần khám phá lại"
            reason = "Đường dẫn được chuẩn hóa có giá trị động; cần URL cụ thể."
        elif _DAST_SEED_DANGEROUS_PATH.search(path):
            kind = "review"
            label = "Cần xem xét"
            reason = "Đường dẫn có tên thao tác có thể thay đổi dữ liệu; không tự dùng làm điểm bắt đầu."
        elif method == "UNKNOWN" and row.get("site_tree_only") and _safe_dast_seed_url(url, (origin,)):
            kind = "seed"
            label = "Có thể thử GET dẫn đường"
            reason = "Site tree có URL nhưng chưa lưu phương thức request."
        elif method == "UNKNOWN":
            kind = "unknown"
            label = "Chưa xác định"
            reason = "Chưa ghi nhận phương thức request."
        elif method != "GET":
            kind = "rediscover"
            label = "Cần khám phá lại"
            reason = "Request cũ không lưu body; cần ZAP ghi nhận lại request phù hợp trong phiên mới."
        elif _DAST_SEED_STATIC_PATH.search(path):
            kind = "review"
            label = "Không dùng dẫn đường"
            reason = "Đường dẫn tài nguyên tĩnh không được dùng làm điểm bắt đầu."
        else:
            kind = "unknown"
            label = "Chưa xác định"
            reason = "Dữ liệu đã lưu chưa đủ để chọn làm điểm bắt đầu."
        statuses = row.get("http_statuses", [])
        if len(statuses) > 1 and all(status >= 400 for status in statuses):
            category, category_label = "error", "Phản hồi HTTP lỗi"
            category_reason = f"ZAP nhận các mã HTTP {', '.join(map(str, statuses))}; chưa xác định nguyên nhân cụ thể."
        elif len(statuses) > 1:
            category, category_label = "unknown", "Chưa xác định"
            category_reason = "Các request cùng đường dẫn chuẩn hóa nhận nhiều mã HTTP khác nhau."
        elif not statuses:
            category, category_label = "unknown", "Chưa xác định"
            category_reason = "Chưa lưu mã phản hồi HTTP. " + reason
        elif statuses[0] >= 400:
            category, category_label = "error", "Phản hồi HTTP lỗi"
            category_reason = f"ZAP nhận HTTP {statuses[0]}; chưa xác định được nguyên nhân cụ thể."
        elif statuses[0] >= 300:
            category, category_label = "unknown", "Chưa xác định"
            category_reason = f"ZAP nhận HTTP {statuses[0]}; chưa đủ dữ liệu xác định phản hồi tiếp theo."
        elif statuses[0] < 200:
            category, category_label = "unknown", "Chưa xác định"
            category_reason = f"ZAP ghi nhận HTTP {statuses[0]}; chưa có phản hồi cuối."
        elif kind == "seed":
            category, category_label = "ready", "Có thể dùng dẫn đường"
            category_reason = reason
        else:
            category, category_label = "unknown", "Chưa xác định"
            category_reason = reason
        rows.append({"method": method, "url": url, "kind": kind, "label": label,
                     "reason": reason, "http_status_labels": row["http_status_labels"],
                     "category": category, "category_label": category_label,
                     "category_reason": category_reason})
    return {"rows": sorted(rows, key=lambda row: (row["url"], row["method"])),
            "truncated": bool(discovery.get("truncated") or (summary and summary["truncated"]))}
