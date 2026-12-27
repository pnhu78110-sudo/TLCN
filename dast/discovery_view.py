"""Presentation of the saved discovery snapshot in scan detail."""

from collections import Counter
from urllib.parse import urlsplit

from dast.dast_coverage import _discovery_url_key, _safe_comparison_display_url
from dast.endpoint_evidence_view import endpoint_contract, endpoint_label
from scanning.pipeline import ScannerError, normalize_dast_target


def discovery_view(run, progress):
    snapshot = run.dast_discovery or {}
    contract = endpoint_contract(snapshot)
    saved_urls = snapshot.get("urls") or []
    progress_rows = {row["url"]: row for row in (progress or {}).get("rows", [])
                     if row["seen_in_current"]}
    rows = {}
    index_keys = {}
    for index, url in enumerate(saved_urls):
        key = _discovery_url_key(url)
        label = _safe_comparison_display_url(url)
        # An already masked path may represent multiple distinct URLs.
        identity = key if key else index
        index_keys[index] = identity
        rows.setdefault(identity, {"url": label, "tree": True, "requests": [],
                                   "progress": progress_rows.get(key), "members": []})

    for group in snapshot.get("url_groups") or []:
        if not isinstance(group, dict) or not isinstance(group.get("indices"), list):
            continue
        indices = list(dict.fromkeys(index for index in group["indices"]
                                     if type(index) is int and index in index_keys))
        if len(indices) < 2:
            continue
        labels = {rows[index_keys[index]]["url"] for index in indices}
        if len(labels) != 1:
            continue
        label = next(iter(labels))
        if "{value}" in label:
            # Only group saved path families for display. Never attach evidence to a family.
            for index in indices:
                url = saved_urls[index]
                if isinstance(url, str) and "?" not in url and "#" not in url:
                    rows[index_keys[index]]["family_index"] = indices[0]
            continue
        if not label.startswith(("http://", "https://")) or urlsplit(label).path != "/":
            continue
        members = []
        for index in indices:
            url = saved_urls[index]
            label = _safe_comparison_display_url(url)
            key = _discovery_url_key(url)
            if key and urlsplit(key).path == "/":
                label += " (có /)" if urlsplit(url).path else " (không có /)"
            members.append(label)
        for index in indices:
            rows[index_keys[index]]["members"] = members

    by_request = {}
    observed = snapshot.get("requests") or {}
    for request in observed.get("items") or []:
        if not isinstance(request, dict) or not request.get("method"):
            continue
        url = request.get("url")
        key = _discovery_url_key(url)
        label = _safe_comparison_display_url(url)
        if not key and not label.startswith(("http://", "https://")):
            continue
        # Keep masked HAR entries separate from site tree and precise URLs.
        identity = key if key else ("request", url)
        rows.setdefault(identity, {"url": label, "tree": False, "requests": [],
                                   "progress": None, "members": []})
        statuses = by_request.setdefault(identity, {}).setdefault(request["method"], set())
        statuses.update(status for status in request.get("http_statuses") or []
                        if type(status) is int and 100 <= status <= 599)
    for identity, methods in by_request.items():
        rows[identity]["requests"] = [
            {"method": method, "statuses": sorted(statuses)}
            for method, statuses in sorted(methods.items())
        ]

    try:
        target = normalize_dast_target(run.dast_target_snapshot or "")
    except (ScannerError, ValueError):
        target = ""
    target_parts = urlsplit(target)
    primary = (target_parts.scheme, target_parts.netloc)
    label_counts = Counter((row["url"], row["tree"]) for row in rows.values())
    label_index = Counter()
    origins = {}
    for row in rows.values():
        parts = urlsplit(row["url"])
        identity = (parts.scheme, parts.netloc)
        row["origin"] = f"{parts.scheme}://{parts.netloc}" if parts.netloc else ""
        if row["origin"]:
            if identity == primary:
                origins[row["origin"]] = "Target / Frontend"
            else:
                origins[row["origin"]] = "Backend / Origin bổ sung" if target else "Origin"
        label_key = (row["url"], row["tree"])
        label_index[label_key] += 1
        row["label_index"] = label_index[label_key] if label_counts[label_key] > 1 else 0
        for request in row["requests"]:
            request["endpoint_label"] = endpoint_label(request["method"], row["url"], request["statuses"], contract)

    methods = sorted({req["method"] for row in rows.values() for req in row["requests"]})
    families = {}
    for row in rows.values():
        if "family_index" in row:
            key = (row["family_index"], row["url"], tuple(r["method"] for r in row["requests"]))
            row["family"] = str(families.setdefault(key, len(families) + 1))
    return {"rows": list(rows.values()), "origins": sorted(origins.items()), "methods": methods}
