"""Classify saved URL evidence for display without changing scan selection."""

from collections import Counter
from urllib.parse import urlsplit

from dast.dast_coverage import (
    _discovery_url_key, active_job_omitted, displayed_active_requests, unmatched_active_requests,
)
from dast.saved_evidence_view import active_pairs


def _origin(url):
    try:
        parts = urlsplit(url or "")
        if parts.scheme in {"http", "https"} and parts.hostname and not (parts.username or parts.password):
            return f"{parts.scheme}://{parts.netloc.lower()}"
    except (TypeError, ValueError, AttributeError):
        pass
    return ""


def _objects(values):
    return (value for value in values if isinstance(value, dict)) if isinstance(values, list) else ()


def endpoint_contract(discovery):
    operations, prefixes = set(), set()
    for route in _objects(discovery.get("openapi_routes")):
        origin = _origin(route.get("origin"))
        path, method = route.get("path"), route.get("method")
        if not origin or not isinstance(path, str) or not path.startswith("/") or not isinstance(method, str):
            continue
        if "?" in path or "#" in path:
            continue
        path = urlsplit(route["origin"]).path.rstrip("/") + path
        operations.add((method.upper(), origin + path))
        segments = path.strip("/").split("/")
        for end in range(1, len(segments)):
            prefix = origin + "/" + "/".join(segments[:end])
            if _discovery_url_key(prefix):
                prefixes.update((prefix, prefix + "/"))
    return operations, prefixes


def endpoint_label(method, url, statuses, contract, *, observed_before=True):
    """A request, a declaration and a response describe different evidence."""
    operations, prefixes = contract
    key = _discovery_url_key(url)
    if key and (method, key) in operations:
        return "Operation khai báo trong OpenAPI"
    if not observed_before:
        return "Chỉ ghi nhận trong yêu cầu Active"
    codes = {value for value in statuses if type(value) is int}
    if any(200 <= status < 300 for status in codes):
        return "Có phản hồi HTTP 2xx"
    if codes and codes <= {404, 410} and key in prefixes:
        return "Tiền tố của operation OpenAPI · chưa xác nhận endpoint"
    return "Chưa xác nhận endpoint"


def active_origin_evidence(discovery, origins, progress):
    receipt = discovery.get("active_routes")
    if not isinstance(receipt, dict):
        return []

    planned = receipt.get("planned")
    plan_known = (receipt.get("mode") == "incremental" and isinstance(planned, list)
                  and receipt.get("planned_total") == len(planned))
    known_receipt = (not active_job_omitted(discovery)
                     and receipt.get("evidence") == "zap_har_after_active_marker" and receipt.get("receipt_available")
                     and isinstance(receipt.get("attempted"), list) and not receipt.get("receipt_truncated"))
    attempted_origins = {_origin(item.get("url")) for item in _objects(receipt.get("attempted"))} if known_receipt else set()
    selected_by_origin = Counter(_origin(item.get("url")) for item in _objects(planned))
    matched_by_origin = Counter(_origin(url) for _, url in active_pairs(discovery))
    unmatched = progress["unmatched_active_requests"] if progress else unmatched_active_requests(discovery)
    unmatched_by_origin = Counter(_origin(item.get("url")) for item in unmatched)
    all_origins = dict(origins)
    for origin in set(selected_by_origin) | attempted_origins:
        if origin:
            all_origins.setdefault(origin, "Origin")
    return [{"origin": origin, "label": label,
             "planned": selected_by_origin[origin] if plan_known else None,
             "sent": origin in attempted_origins if known_receipt else None,
             "matched": matched_by_origin[origin] if known_receipt else None,
             "unmatched": unmatched_by_origin[origin] if known_receipt else None}
            for origin, label in sorted(all_origins.items())]


def label_active_routes(discovery, progress, contract):
    requests = discovery.get("requests")
    before = list(_objects(requests.get("items"))) if isinstance(requests, dict) else []
    urls = discovery.get("urls")
    discovered = {_discovery_url_key(url) for url in urls} if isinstance(urls, list) else set()
    discovered.update(_discovery_url_key(item.get("url")) for item in before)
    statuses = {}
    for item in [*before, *displayed_active_requests(discovery)]:
        key = _discovery_url_key(item.get("url"))
        codes = item.get("http_statuses")
        if key and isinstance(codes, list):
            statuses.setdefault((item.get("method"), key), []).extend(codes)
    for row in progress.get("rows", []):
        method, url = row["method"], row["url"]
        row["endpoint_label"] = endpoint_label(method, url, statuses.get((method, _discovery_url_key(url)), []), contract)
    for row in progress.get("unmatched_active_requests", []):
        key = _discovery_url_key(row["url"])
        known = key is not None and key in discovered
        row["endpoint_label"] = endpoint_label(row["method"], row["url"], row["http_statuses"], contract,
                                               observed_before=known)
