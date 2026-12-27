"""Presentation-only summaries of evidence-backed ZAP findings."""

import hashlib
import json
from collections import Counter
from functools import lru_cache
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit


RISK_SEVERITIES = ("critical", "high", "medium", "low")


@lru_cache(maxsize=1)
def _rule_types():
    catalog = json.loads(Path(__file__).with_name("zap_rule_registry.json").read_text(encoding="utf-8"))
    return {str(rule): kind for kind, rules in catalog["types"].items() for rule in rules}


def zap_rule_type(finding):
    """A catalogue classification, independent of the request history."""
    if finding.tool != "zap":
        return "unknown"
    return _rule_types().get(str(finding.rule_id), "unknown")


def zap_rule_type_counts(findings):
    return Counter(zap_rule_type(finding) for finding in findings)


def _raw(finding):
    try:
        raw = json.loads(finding.raw_output or "{}")
    except (TypeError, ValueError):
        return {}
    return raw if isinstance(raw, dict) else {}


def _member_instances(raw):
    related = raw.get("related_instances")
    if isinstance(related, list) and related:
        return (item for item in related if isinstance(item, dict))
    instance = raw.get("instance")
    return (instance,) if isinstance(instance, dict) else ()


def _http_parts(url):
    if not isinstance(url, str) or not url:
        return None
    try:
        parts = urlsplit(url)
        if (parts.scheme in {"http", "https"} and parts.hostname
                and parts.username is None and parts.password is None):
            return parts
    except ValueError:
        pass
    return None


def warning_url_counts(findings):
    """Count stored representative and member URLs using the same URL identity."""
    representatives = set()
    members = set()
    for finding in findings:
        if finding.tool != "zap":
            continue
        if _http_parts(finding.file_path):
            representatives.add(finding.file_path)
        for item in _member_instances(_raw(finding)):
            if _http_parts(uri := item.get("uri")):
                members.add(uri)
    return {"representative": len(representatives), "members": len(members | representatives)}


def is_dast_informational(finding):
    return finding.tool == "zap" and finding.severity == "informational"


def informational_member_page(finding, page, page_size):
    """Expose URLs and methods from saved instances without request content."""
    if not is_dast_informational(finding):
        return None
    records = list(_member_instances(_raw(finding)))
    if len(records) < 2:
        return None
    pages = (len(records) + page_size - 1) // page_size
    page = min(max(page, 1), pages)
    start = (page - 1) * page_size
    return {
        "total": len(records), "page": page, "pages": pages,
        "rows": [{"number": number, "method": record.get("method"), "url": record.get("uri")}
                 for number, record in enumerate(records[start:start + page_size], start + 1)],
    }


def _finding_position(instance, fallback_url):
    parts = _http_parts(instance.get("uri") or fallback_url)
    if not parts:
        return None
    origin = f"{parts.scheme}://{parts.netloc.lower()}"
    method = str(instance.get("method") or "").upper()
    query_names = tuple(sorted({name for name, _value in parse_qsl(parts.query, keep_blank_values=True)}))
    return origin, method, parts.path or "/", query_names, str(instance.get("param") or "")


def _evidence_signature(instance):
    # Preserve differences in the matched context, even when a rule matched
    # the same word. Text stays in the stored record and out of group labels.
    markers = [instance.get(field) or "" for field in ("evidence", "otherinfo")]
    return [str(value).strip() for value in markers]


def group_informational_findings(findings):
    """Group display rows while keeping each finding and its evidence addressable."""
    groups = {}
    for finding in findings:
        if not is_dast_informational(finding):
            continue
        raw = _raw(finding)
        primary = raw.get("instance")
        primary = primary if isinstance(primary, dict) else {}
        position = _finding_position(primary, finding.file_path)
        origin = position[0] if position else ""
        rule = str(finding.rule_id or "")
        identity = [rule, origin, _evidence_signature(primary)]
        # When scope or rule is missing there is no evidence to group locations.
        if not rule or not origin:
            identity.append(finding.id)
        key = hashlib.sha256(json.dumps(identity, ensure_ascii=False).encode("utf-8")).hexdigest()
        group = groups.setdefault(key, {
            "key": key, "rule_id": rule, "origin": origin, "title": finding.title,
            "findings": [], "positions": set(),
        })
        group["findings"].append(finding)
        for instance in _member_instances(raw):
            if member := _finding_position(instance, finding.file_path):
                group["positions"].add(member)
        if position:
            group["positions"].add(position)
    return sorted(groups.values(), key=lambda group: (
        -len(group["findings"]), group["rule_id"], group["origin"], group["key"]))
