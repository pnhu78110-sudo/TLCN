"""Build bounded pages from evidence already saved for one DAST run."""

from collections import defaultdict
from collections.abc import Mapping
from urllib.parse import urlsplit

from dast.active_rule_evidence import active_rule_view
from dast.dast_auth_context import _snapshot, saved_auth_kind
from dast.dast_endpoint_inventory import entries_from_discovery, is_legacy_active_discovery
from dast.view_keys import active_route_display_key

from dast.dast_coverage import (_safe_comparison_display_url, active_job_omitted,
                                _saved_request_rule_ids)
from dast.saved_evidence_view import active_pair_indexes, active_plan_counts, plan_summary, receipt_context_matches


def _text(row, *fields):
    return " ".join(str(row.get(field) or "") for field in fields)


def _page(args, table, tab, rows, search, **filters):
    selected = args.get("dast_table") == table
    values = {"dast_table": table}
    query = (args.get("dast_q") or "").strip()[:160] if selected else ""
    if query:
        values["dast_q"] = query
    matches = rows
    for key, (choices, predicate) in filters.items():
        value = args.get(key) if selected else None
        if value in choices:
            matches = [row for row in matches if predicate(row, value)]
            values[key] = value
    if query:
        needle = query.casefold()
        matches = [row for row in matches if needle in search(row).casefold()]
    if table == "urls":
        family = args.get("dast_family") if selected else None
        if family and family.isdecimal():
            values["dast_family"] = family
            matches = [row for row in matches if row.get("family") == family]
        else:
            groups = {}
            for row in matches:
                if row.get("family"):
                    groups.setdefault(row["family"], []).append(row)
            compact = []
            for row in matches:
                members = groups.get(row.get("family"), ())
                if len(members) < 2:
                    compact.append(row)
                elif row is members[0]:
                    compact.append(dict(row, family_count=len(members),
                                        family_link=dict(values, dast_family=row["family"])))
            matches = compact
    page_size = 20
    last = max(1, (len(matches) + page_size - 1) // page_size)
    requested = args.get("dast_page", type=int) if selected else None
    page = min(max(requested or 1, 1), last)
    start = (page - 1) * page_size
    return {"name": table, "tab": tab, "selected": selected, "params": values, "query": query,
            "back": {k: v for k, v in values.items() if k != "dast_family"} if "dast_family" in values else None,
            "rows": matches[start:start + page_size], "total": len(rows), "count": len(matches),
            "start": start + 1, "end": min(start + page_size, len(matches)),
            "previous": dict(values, dast_page=page - 1) if page > 1 else None,
            "next": dict(values, dast_page=page + 1) if page < last else None}


def _seed_rows(seed, target=None):
    """Match only exact, selected candidates to the saved per-URL receipt."""
    rows = []
    chosen = defaultdict(list)
    for kind in ("seed_routes", "code_route_candidates", "inventory_candidates"):
        for item in seed.get(kind) or ():
            if not isinstance(item, Mapping):
                continue
            selected = kind == "seed_routes" or item.get("selected")
            state = "selected" if selected else "eligible" if item.get("eligible") else "ineligible"
            raw = item.get("url") or item.get("path", "")
            display = (_safe_comparison_display_url("https://display.invalid" + raw).removeprefix("https://display.invalid")
                       if isinstance(raw, str) and raw.startswith("/") and not raw.startswith("//")
                       else _safe_comparison_display_url(raw))
            row = dict(item, kind=kind, state=state, display_url=display)
            path = item.get("path")
            scope = item.get("origin_scope")
            url = item.get("url")
            if selected and isinstance(path, str) and path.startswith("/") and "{" not in path and "[" not in path:
                if not url and scope == "target" and target and not item.get("source_bases"):
                    url = target.rstrip("/") + path
                if url and url == _safe_comparison_display_url(url) and urlsplit(url).path == path:
                    identity = (item.get("method"), url)
                    if kind == "seed_routes":
                        chosen[identity].append(row)
                    elif len(chosen.get(identity, ())) == 1:
                        result = chosen[identity][0]
                        if scope and result.get("origin_scope") in (scope, "auto"):
                            if scope == "target" and target and url == target.rstrip("/") + path:
                                result["origin_scope"] = scope
                            files = list(item.get("source_files") or [])
                            if item.get("file"):
                                files.append(item["file"])
                            labels = list(item.get("sources") or [])
                            if kind == "code_route_candidates":
                                labels.extend({"repository_openapi": ["OpenAPI"],
                                               "combined": ["Route Code Scan", "OpenAPI"]}.get(
                                                   item.get("source_kind"), ["Route Code Scan"]))
                            if "Danh sách kiểm thử" in result.get("sources", ()):
                                labels = [name for name in labels if name != "DAST trước"]
                            for name, values in (("sources", labels), ("source_files", files)):
                                result[name] = list(dict.fromkeys(list(result.get(name) or []) + values))
                            for name in ("source_run_id", "code_run_id"):
                                if name not in result and name in item:
                                    result[name] = item[name]
                            continue
            rows.append(row)
    return rows


def _discovery_state(row):
    progress = row.get("progress") or {}
    return progress.get("comparison_group")


def _active_state(row):
    return "current" if row.get("active_this_run") else "missing"


def _source_key(row):
    return row.get("origin_scope"), row.get("method", "GET"), row.get("path")


def _source_labels(run, rows, history, numbers):
    """Separate saved attribution from earlier observations of the same unmasked URL."""
    from scanning.pipeline import ScannerError, normalize_dast_target

    snapshot = run.dast_discovery or {}
    seed = snapshot.get("scan_guidance") or snapshot.get("seed_guidance") or {}
    receipt = snapshot.get("active_routes") or {}
    try:
        target = normalize_dast_target(getattr(run, "dast_target_snapshot", "") or "")
    except (ScannerError, ValueError):
        target = None
    candidates = {_source_key(x) for x in seed.get("inventory_candidates") or ()
                  if isinstance(x, Mapping) and x.get("selected") and "DAST trước" in (x.get("sources") or [])}
    planned = {(i.get("method"), _safe_comparison_display_url(i.get("url")))
               for i in receipt.get("planned") or () if isinstance(i, Mapping)}
    relevant = {}
    for row in rows:
        code = numbers.get(row.get("code_run_id", seed.get("code_run_id")))
        names = {"Route Code Scan": f"Code Scan #{code}" if code else "Code Scan",
                 "OpenAPI": "Tài liệu API", "Inventory": "Danh mục endpoint"}
        key = _source_key(row)
        labels = row.get("sources") or []
        if row["kind"] == "code_route_candidates":
            labels = {"repository_openapi": ["OpenAPI"], "combined": ["Route Code Scan", "OpenAPI"]}.get(
                row.get("source_kind"), ["Route Code Scan"])
        fallback = "Danh sách kiểm thử" in labels
        planned_here = fallback and (key[1], row["display_url"]) in planned
        row["source_labels"] = [names.get(label, label) for label in labels
                                if label not in {"DAST trước", "Danh sách kiểm thử"}]
        if fallback:
            row["source_labels"].append("Kế hoạch Active" if planned_here else "Nguồn chưa lưu")
        if "DAST trước" not in labels and not (planned_here and key in candidates):
            continue
        if "DAST trước" in labels:
            source_id = row.get("source_run_id")
            number = numbers.get(source_id) if type(source_id) is int else None
            row["source_labels"].append(f"DAST #{number}" if number else "Danh mục DAST")
        if "{value}" in row["display_url"]:
            row["masked_path"] = True
            continue
        if not target or not key[2] or row["display_url"].startswith("["):
            continue
        if key[0] == "target":
            origin = target
        elif key[0] == "extra" and row.get("url"):
            parts = urlsplit(row["display_url"])
            origin = f"{parts.scheme}://{parts.netloc}"
        else:
            continue
        # Candidate paths can be relative to a mount. Never join an ambiguous prefix.
        if row.get("url"):
            parts = urlsplit(row["display_url"])
            if (parts.netloc != urlsplit(origin).netloc or parts.scheme != urlsplit(origin).scheme
                    or parts.path != key[2]):
                continue
        relevant.setdefault((origin, key[1], key[2]), []).append(row)
    if not relevant:
        return

    seen = defaultdict(list)
    compatible = defaultdict(list)
    context = snapshot.get("auth_context_key")
    origins = {key[0] for key in relevant}
    for earlier in history:
        data = _snapshot(earlier.dast_discovery_json)
        if earlier.id not in numbers or is_legacy_active_discovery(earlier, data):
            continue
        same = (context and data.get("auth_context_key") == context
                and saved_auth_kind(earlier) == saved_auth_kind(run) != "unknown")
        for origin in origins:
            for entry in entries_from_discovery(data, origin):
                key = (origin, entry["method"], entry["path"])
                if key not in relevant or entry["source"] not in {"dast", "dast_url"}:
                    continue
                if not seen[key] or seen[key][-1] != earlier.id:
                    seen[key].append(earlier.id)
                    if same:
                        compatible[key].append(earlier.id)
    for key, matches in relevant.items():
        for row in matches:
            row["seen_numbers"] = [numbers[i] for i in seen[key]]
            if row["state"] != "selected" or "source_run_id" in row:
                continue
            # previous_dast_run_id is an aggregate maximum, never a per-row source.
            ids = compatible[key]
            if (len(ids) == 1 and _source_key(row) in candidates and seed.get("version") == 4
                    and seed.get("auth_context_key") == context):
                row["source_labels"] = [name for name in row["source_labels"] if name != "Danh mục DAST"]
                row["source_labels"].append(f"DAST #{numbers[ids[0]]} (đối chiếu)")


def _indexed_active_rows(planned, received):
    # Preserve separate masked paths. Ordinals refer to the same lines as the export.
    rows = []
    for key in dict.fromkeys((*received, *(planned or {}))):
        method, url = key[:2]
        lines = received.get(key, ())
        rows.append({
            "method": method, "url": url, "state": "current" if lines else "missing",
            "context": (None, None), "codes": set(), "rule_ids": set(),
            "plan_line": planned[key][0] if planned and key in planned else None,
            "receipt_lines": lines, "outside": planned is not None and key not in planned,
        })
    return rows


def _active_display_rows(progress, snapshot=None, run=None):
    """Only this run's receipts can supersede an exact pending row."""
    grouped = {}
    receipt = (snapshot or {}).get("active_routes") or {}
    can_expand = (receipt.get("receipt_available") is True and receipt.get("evidence") == "zap_har_after_active_marker"
                  and receipt.get("attempted") and not active_job_omitted(snapshot))

    def add(row, outside=False):
        url = row["url"]
        sent = outside or row.get("active_this_run")
        # Masked labels cannot establish that two original paths were identical.
        context = (row.get("auth_context_key"), row.get("context_key"))
        separate = ("{" in url or "[" in url) and not (sent and can_expand)
        identity = (row["method"], url, context, id(row) if separate else None)
        item = grouped.setdefault(identity, {
            "method": row["method"], "url": url, "state": "missing", "context": context,
            "codes": set(), "rule_ids": set(),
        })
        if sent:
            item["state"] = "current"
            item["codes"].update(map(str, row.get("http_statuses") or ()) if outside
                                 else row.get("active_http_status_labels") or ())
            item["rule_ids"].update(row.get("rule_ids" if outside else "request_rule_ids") or ())

    for row in progress.get("rows", ()):
        if row.get("eligible") or row.get("active_this_run"):
            if receipt and row.get("active_this_run"):
                if "{value}" in row["url"]:
                    continue
                row = dict(row, active_this_run=False)
            add(row)
    if receipt:
        if can_expand and isinstance(receipt["attempted"], list):
            for entry in receipt["attempted"]:
                if not isinstance(entry, Mapping) or not receipt_context_matches(run, snapshot, entry):
                    continue
                pair = active_route_display_key(entry.get("method"), entry.get("url"))
                if pair and entry.get("method"):
                    add(dict(method=pair[0], url=pair[1], rule_ids=_saved_request_rule_ids(entry)), outside=True)
    else:
        for row in progress.get("unmatched_active_requests", ()):
            add(row, outside=True)
    return sorted(grouped.values(), key=lambda row: (row["state"], row["method"], row["url"]))


def _active_receipt_details(run, rows, numbers):
    data = run.dast_discovery or {}
    receipt = data.get("active_routes") or {}
    current = [row for row in rows if row["state"] == "current"]
    for row in rows:
        row["sent_number"] = None
        row["rules"] = []
    if not current:
        return
    # One visible key may represent multiple redacted paths. Keep their
    # response codes and rules together within each individual receipt.
    wanted = {(row["method"], row["url"], row["context"]) for row in current}
    by_line = {line: row for row in current for line in row.get("receipt_lines", ())}
    variants = defaultdict(dict)
    if (receipt.get("receipt_available") and receipt.get("evidence") == "zap_har_after_active_marker"
            and not active_job_omitted(data)):
        entries = receipt.get("attempted") or ()
        indexed = ((n, entries[n - 1]) for n in by_line) if by_line else enumerate(entries, 1)
        for index, item in indexed:
            if not isinstance(item, Mapping) or not receipt_context_matches(run, data, item):
                continue
            pair = active_route_display_key(item.get("method"), item.get("url"))
            if not pair or not item.get("method"):
                continue
            key = (*pair, (None, None))
            if key not in wanted:
                continue
            if by_line:
                key = by_line[index]["receipt_lines"][0]
            # A saved receipt may have several rule IDs and no per-rule HTTP mapping.
            part = variants[key][index] = {"codes": set(), "rule_ids": set(), "responses": {}}
            statuses = item.get("http_statuses")
            if isinstance(statuses, list):
                part["codes"].update(str(v) for v in statuses if type(v) is int and 100 <= v <= 599)
            part["rule_ids"].update(_saved_request_rule_ids(item))
            by_rule = item.get("rule_unparameterized_http_statuses")
            if isinstance(by_rule, dict):
                for rule in part["rule_ids"]:
                    codes = by_rule.get(str(rule))
                    if (isinstance(codes, list) and codes and
                            all(type(code) is int and str(code) in part["codes"] for code in codes)):
                        part["responses"][rule] = sorted(set(codes))
    evidence = active_rule_view(data) or {}
    names = {r["rule_id"]: r["rule_name"] for section in evidence.get("groups", ())
             for r in section["rules"] if r.get("rule_name") and not r.get("catalog_name")}
    for row in current:
        row["sent_number"] = numbers.get(getattr(run, "id", None))
        key = row["receipt_lines"][0] if by_line else (row["method"], row["url"], row["context"])
        parts = list(variants[key].values())
        if not parts:
            parts = [dict(codes=row["codes"], rule_ids=row["rule_ids"])]
        for part in parts:
            part.setdefault("responses", {})
            part["rules"] = [(rid, names.get(rid)) for rid in sorted(part["rule_ids"])]
        # Neither a host completion nor a request supplies the expected inputs for a URL.
        row["extent"] = "Chưa xác định"
        if any(part["rule_ids"] for part in parts):
            row["extent"] += " · có mã quy tắc"
        row["variants"] = parts
        row["rules"] = parts[0]["rules"] if len(parts) == 1 else []
        row["codes"] = parts[0]["codes"] if all(p["codes"] == parts[0]["codes"] for p in parts) else set()
        metadata = data.get("scan_metadata")
        if isinstance(metadata, dict):
            row["zap_version"] = metadata.get("zap_version")


def saved_detail_tables(run, args, *, tab=None, history=(), run_numbers=None):
    saved = run.dast_discovery or {}
    discovery = run.dast_discovery_view or {}
    progress = getattr(run, "dast_route_progress", None) or {}
    comparison = getattr(run, "dast_auth_comparison", None) or {}
    rules = getattr(run, "dast_active_rule_evidence", None) or {}
    changes = getattr(run, "dast_finding_comparison", None) or {}
    seed = saved.get("scan_guidance", saved.get("seed_guidance")) or {}
    api_documents = (seed.get("repository_api_documents") or {}).get("documents") or []
    runtime_documents = saved.get("openapi_sources") or []
    origins = {origin for origin, _ in discovery.get("origins", ())}
    methods = set(discovery.get("methods", ()))
    numbers = run_numbers or {}
    if tab == "active":
        indexes = active_pair_indexes(saved, run)
        planned, received = indexes
        if received is None:
            rows = _active_display_rows(progress, saved, run)
        else:
            rows = _indexed_active_rows(planned, received)
            if planned is None:
                # Older/full-scope runs may have observations but no comparable plan.
                rows.extend(row for row in _active_display_rows(progress, saved, run)
                            if row["state"] == "missing")
        table = _page(args, "active", "discovery-active", rows,
                      lambda row: _text(row, "method", "url"),
                      dast_state=({"current", "missing"}, lambda row, value: row["state"] == value))
        _active_receipt_details(run, table["rows"], numbers)
        counts = active_plan_counts(saved, progress, run, indexes=indexes)
        return {"active": table, "plan_counts": counts,
                "plan_summary": plan_summary(counts) if not active_job_omitted(saved) else ""}
    seeds = []
    if tab in (None, "sources"):
        from scanning.pipeline import normalize_dast_target, ScannerError
        try:
            target = normalize_dast_target(getattr(run, "dast_target_snapshot", None) or "")
        except (ValueError, ScannerError):
            target = None
        seeds = _seed_rows(seed, target)
    search_source = args.get("dast_table") == "seed" and bool((args.get("dast_q") or "").strip())
    if search_source and seeds:
        _source_labels(run, seeds, history, numbers)
    pages = {
        "urls": _page(args, "urls", "discovery-urls", discovery.get("rows", []),
                      lambda row: " ".join([row["url"], *(req["method"] for req in row["requests"])]),
                      dast_state=({"new", "shared"}, lambda row, value: _discovery_state(row) == value),
                      dast_origin=(origins, lambda row, value: row["origin"] == value),
                      dast_method=(methods, lambda row, value: any(req["method"] == value for req in row["requests"]))),
        "comparison": _page(args, "comparison", "discovery-urls", comparison.get("rows", []),
                            lambda row: _text(row, "method", "url")),
        "changes": _page(args, "changes", "discovery-urls",
                         [{"finding": finding, "state": state}
                          for state in ("added", "missing") for finding in changes.get(state, ())],
                         lambda row: f"{row['finding'].title} {row['finding'].rule_id or ''}",
                         dast_state=({"added", "missing"}, lambda row, value: row["state"] == value)),
        "api": _page(args, "api", "discovery-sources", list(api_documents) + list(runtime_documents),
                     lambda row: _text(row, "file", "source_url", "origin", "version")),
        "seed": _page(args, "seed", "discovery-sources", seeds,
                      lambda row: _text(row, "method", "display_url", "sources", "source_labels", "source_files", "file"),
                      dast_state=({"selected", "eligible", "ineligible"}, lambda row, value: row["state"] == value)),
        "active": _page(args, "active", "discovery-active",
                        [row for row in progress.get("rows", []) if row.get("eligible")],
                        lambda row: _text(row, "method", "url"),
                        dast_state=({"current", "missing"}, lambda row, value: _active_state(row) == value)),
        "unmatched": _page(args, "unmatched", "discovery-active", progress.get("unmatched_active_requests", []),
                           lambda row: _text(row, "method", "url")),
        "rules": _page(args, "rules", "discovery-active",
                       [dict(row, host=group.get("host"), scan_id=group.get("scan_id"))
                        for group in rules.get("groups", []) for row in group["rules"]],
                       lambda row: _text(row, "rule_id", "rule_name", "host")),
    }
    if not search_source and seeds:
        _source_labels(run, pages["seed"]["rows"], history, numbers)
    if tab:
        panel = {"urls": "discovery-urls", "sources": "discovery-sources", "active": "discovery-active"}[tab]
        return {name: page for name, page in pages.items() if page["tab"] == panel}
    return pages


