"""Present observed ZAP URLs, passive receipts and changes between saved runs."""

import json
import re
from core.request_memo import request_memo
from urllib.parse import unquote, urlsplit, urlunsplit


_API_PATH_PREFIX = re.compile(r"^/(?:api|graphql|rest|rpc)(?:/|$)|^/v\d+(?:/|$)", re.I)
_DYNAMIC_PATH_PART = re.compile(r"\{[^}/]+\}|\{value\}")


@request_memo(16000)
def _origin_and_path(value):
    """Return a safe origin/path pair for a persisted discovery URL."""
    if not isinstance(value, str):
        return None, None
    try:
        parsed = urlsplit(value)
    except ValueError:
        return None, None
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        return None, None
    return urlunsplit((parsed.scheme.lower(), parsed.netloc.lower(), "", "", "")), parsed.path or "/"


def _route_key(path):
    return _DYNAMIC_PATH_PART.sub("{value}", path.rstrip("/") or "/")


def _is_api_route(path, documented_api_paths):
    return bool(_API_PATH_PREFIX.match(path) or _route_key(path) in documented_api_paths)


@request_memo(16000)
def _discovery_url_key(value):
    if not isinstance(value, str):
        return None
    try:
        parsed = urlsplit(value)
        if (parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc
                or parsed.username or parsed.password or "{" in parsed.path or "}" in parsed.path):
            return None
        return urlunsplit((parsed.scheme.lower(), parsed.netloc.lower(), parsed.path or "/", "", ""))
    except ValueError:
        return None


def summarize_dast_discovery_by_origin(discovery, findings=(), *, evidence_findings=None):
    """Group a DAST run by origin and conservatively identify API paths.

    The summary uses URLs and HAR requests already retained by the scan.  An
    API label is assigned only for well-known API prefixes or operations from
    an imported OpenAPI document; all remaining paths stay in ``web_other``.
    """
    if not isinstance(discovery, dict):
        return []

    documented_api_paths = set()
    documented_api_by_origin = {}
    for route in discovery.get("openapi_routes", []):
        if isinstance(route, dict) and isinstance(route.get("path"), str):
            source_origin = route.get("origin")
            if isinstance(source_origin, str):
                origin, path = _origin_and_path(source_origin.rstrip("/") + route["path"])
                if origin:
                    documented_api_by_origin.setdefault(origin, set()).add(_route_key(path))
            else:
                documented_api_paths.add(_route_key(route["path"]))

    groups = {}

    def group_for(origin):
        if origin not in groups:
            groups[origin] = {
                "origin": origin,
                "url_count": 0,
                "web_other_url_count": 0,
                "api_url_count": 0,
                "request_count": 0,
                "web_other_request_count": 0,
                "api_request_count": 0,
                "finding_count": 0,
                "web_urls": [],
                "api_urls": [],
                "web_requests": [],
                "api_requests": [],
            }
        return groups[origin]

    configured = discovery.get("origins")
    if isinstance(configured, list):
        for item in configured:
            origin, _ = _origin_and_path(item.get("origin")) if isinstance(item, dict) else (None, None)
            if not origin:
                continue
            group = group_for(origin)
            count = item.get("url_count")
            if isinstance(count, int) and count >= 0:
                group["url_count"] = count

    for value in discovery.get("urls", []):
        origin, path = _origin_and_path(value)
        if not origin:
            continue
        group = group_for(origin)
        if _is_api_route(path, documented_api_paths | documented_api_by_origin.get(origin, set())):
            group["api_url_count"] += 1
            group["api_urls"].append(value)
        else:
            group["web_other_url_count"] += 1
            group["web_urls"].append(value)

    requests = discovery.get("requests")
    request_items = requests.get("items", []) if isinstance(requests, dict) else []
    for item in request_items:
        origin, path = _origin_and_path(item.get("url")) if isinstance(item, dict) else (None, None)
        if not origin:
            continue
        group = group_for(origin)
        safe_item = {"method": str(item.get("method") or "").upper(), "url": item.get("url")}
        group["request_count"] += 1
        if _is_api_route(path, documented_api_paths | documented_api_by_origin.get(origin, set())):
            group["api_request_count"] += 1
            group["api_requests"].append(safe_item)
        else:
            group["web_other_request_count"] += 1
            group["web_requests"].append(safe_item)

    request_keys = {_discovery_url_key(item.get("url")) for item in request_items if isinstance(item, dict)}
    request_keys.discard(None)
    alert_by_url = {}
    for finding in (evidence_findings if evidence_findings is not None else findings) or ():
        if getattr(finding, "tool", None) != "zap":
            continue
        try:
            raw = json.loads(finding.raw_output or "{}")
        except (TypeError, ValueError, AttributeError):
            continue
        if not isinstance(raw, dict):
            continue
        instances = raw.get("related_instances")
        instances = list(instances) if isinstance(instances, list) else []
        if isinstance(raw.get("instance"), dict):
            instances.append(raw["instance"])
        for instance in instances:
            key = _discovery_url_key(instance.get("uri") or instance.get("url")) if isinstance(instance, dict) else None
            if key and getattr(finding, "id", None) is not None:
                alert_by_url.setdefault(key, finding.id)

    for finding in findings or ():
        origin, _ = _origin_and_path(getattr(finding, "file_path", None))
        if origin:
            group_for(origin)["finding_count"] += 1

    if evidence_findings is not None:
        receipt = discovery.get("passive_receipt")
        saved_urls = discovery.get("urls")
        passive_urls = set()
        if (isinstance(receipt, dict) and receipt.get("source") == "zap_passive_script_callback"
                and isinstance(receipt.get("url_indexes"), list) and isinstance(saved_urls, list)):
            passive_urls = {saved_urls[index] for index in receipt["url_indexes"]
                            if isinstance(index, int) and not isinstance(index, bool)
                            and 0 <= index < len(saved_urls) and isinstance(saved_urls[index], str)}
        for group in groups.values():
            for category in ("web", "api"):
                group[f"{category}_url_rows"] = [
                    {"url": url, "request_recorded": bool((key := _discovery_url_key(url)) and key in request_keys),
                     "finding_id": alert_by_url.get(key) if key else None,
                     "passive_observed": url in passive_urls}
                    for url in group[f"{category}_urls"]
                ]

    ordered_origins = []
    if isinstance(configured, list):
        for item in configured:
            origin, _ = _origin_and_path(item.get("origin")) if isinstance(item, dict) else (None, None)
            if origin and origin not in ordered_origins:
                ordered_origins.append(origin)
    ordered_origins.extend(origin for origin in sorted(groups) if origin not in ordered_origins)
    return [groups[origin] for origin in ordered_origins]


def passive_receipts_by_url(runs, *, include_active=False):
    """Collect only URL-level passive callbacks from retained Baseline runs."""
    observed = {}
    for run in runs:
        if getattr(run, "scan_profile", None) not in ({"baseline", "active"} if include_active else {"baseline"}):
            continue
        try:
            saved = json.loads(run.dast_discovery_json or "{}")
        except (TypeError, ValueError, AttributeError):
            continue
        if not isinstance(saved, dict):
            continue
        urls, receipt = saved.get("urls"), saved.get("passive_receipt")
        if (not isinstance(urls, list) or not isinstance(receipt, dict)
                or receipt.get("source") != "zap_passive_script_callback"
                or not isinstance(receipt.get("url_indexes"), list)):
            continue
        for index in receipt["url_indexes"]:
            if not isinstance(index, int) or isinstance(index, bool) or not 0 <= index < len(urls):
                continue
            key = _discovery_url_key(urls[index])
            if key:
                observed[key] = {"run_id": run.id, "auth_kind": saved.get("auth_context_kind")}
    return observed


@request_memo(16000)
def _safe_comparison_display_url(value):
    from scanning.pipeline import _active_route_url_key
    normalized = _active_route_url_key("GET", value)
    if not normalized:
        return '[URL không thể hiển thị an toàn]'
    parts = urlsplit(normalized[1])
    segments = []
    for segment in parts.path.split('/'):
        decoded = unquote(segment)
        if (re.search(r'(?i)secret|token|password|credential|api[_-]?key|canary', decoded)
                or re.fullmatch(r'[A-Za-z0-9_-]{16,}', decoded)):
            segment = '{value}'
        segments.append(segment)
    return urlunsplit((parts.scheme, parts.netloc, '/'.join(segments), '', ''))


def _discovery_comparison_sets(run, history):
    def parse(item):
        try:
            value = json.loads(item.dast_discovery_json or "{}")
            return value if isinstance(value, dict) else {}
        except (TypeError, ValueError, AttributeError):
            return {}

    current = parse(run)
    compatible = [(item, parse(item)) for item in history]
    if not compatible or not isinstance(current.get("urls"), list) or current.get("truncated"):
        return None
    previous, saved = compatible[-1]
    if not isinstance(saved.get("urls"), list) or saved.get("truncated"):
        return None
    before = {_discovery_url_key(url) for url in saved["urls"]}
    now = {_discovery_url_key(url) for url in current["urls"]}
    before.discard(None); now.discard(None)
    context = current.get("auth_context_key")
    return previous.id, bool(context and saved.get("auth_context_key") == context), {
        'shared': now & before, 'new': now - before, 'missing': before - now}


def compare_saved_discovery_urls(run, history):
    """Compare complete saved site-tree URLs without merging scan contexts."""
    compared = _discovery_comparison_sets(run, history)
    if not compared:
        return None
    previous_id, same_context, groups = compared
    return {"previous_run_id": previous_id, "same_context": same_context,
            **{key: len(values) for key, values in groups.items()},
            "display_urls": {key: [_safe_comparison_display_url(url) for url in sorted(values)]
                             for key, values in groups.items()}}
