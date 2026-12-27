"""Capture the local ZAP Active Scan views as host-level evidence."""

import json
import re
from collections import Counter
from functools import lru_cache
from itertools import groupby
from pathlib import Path
from urllib.parse import urlsplit


_RECEIPT_FILE = "active-rule-evidence.json"
_SOURCE = "zap_active_scan_views"
_SKIP_REASONS = {
    "dependency skipped": "dependency",
    "reached max alerts per rule": "alert_limit",
    "exceeded max rule time": "rule_timeout",
    "exceeded max scan time": "scan_timeout",
    "no input vectors enabled": "no_input_vectors",
    "no nodes to scan": "no_nodes",
    "scan rule does not target selected technologies": "technologies",
    "by user action": "user_action",
}


def add_active_rule_observer(plan_path, directory):
    """Append read-only jobs after the existing plan, using its policy selection."""
    plan_path = Path(plan_path)
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    active_jobs = [job for job in plan["jobs"] if job.get("type") == "activeScan"]
    if not active_jobs:
        return False

    policies = {job.get("parameters", {}).get("policy") or "" for job in active_jobs}
    observable_policy = len(policies) == 1 and not any(job.get("policyDefinition") for job in active_jobs)
    policy = next(iter(policies)) if observable_policy else None
    name = "SentriAI Active rule evidence"
    plan["jobs"].extend([
        {"type": "script", "parameters": {"action": "add", "type": "standalone",
            "engine": "ECMAScript : Graal.js", "name": name, "source": "/zap/wrk/active-rule-observer.js"}},
        {"type": "script", "parameters": {"action": "run", "type": "standalone", "name": name}},
    ])
    try:
        source = Path(__file__).with_name("active_rule_observer.js").read_text(encoding="utf-8")
        Path(directory, "active-rule-observer.js").write_text(
            source.replace("__POLICY_JSON__", json.dumps(policy)), encoding="utf-8")
        observed_plan = plan_path.with_suffix(".observed.json")
        observed_plan.write_text(json.dumps(plan, ensure_ascii=False), encoding="utf-8")
        observed_plan.replace(plan_path)
    except OSError:
        # Keep the original plan if the optional observer cannot be prepared.
        return False
    return True


def _number(value):
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,19}", value):
        value = int(value)
    return value if type(value) is int and 0 <= value <= 2**63 - 1 else None


def _objects(values):
    return (item for item in values if isinstance(item, dict)) if isinstance(values, list) else ()


def _rule_name(value):
    if isinstance(value, str) and 0 < len(value.strip()) <= 160 and not re.search(r"[\x00-\x1f\x7f]", value):
        return value.strip()
    return None


@lru_cache(maxsize=1)
def _catalog_names():
    try:
        data = json.loads(Path(__file__).with_name("zap_rule_registry.json").read_text(encoding="utf-8"))
        return data["names"]
    except (OSError, ValueError, KeyError):
        return {}


def _host_key(value):
    if not isinstance(value, str) or not value or any(c.isspace() for c in value):
        return None
    try:
        parts = urlsplit(value if "://" in value else "//" + value)
        if (parts.scheme not in {"", "http", "https"} or not parts.hostname
                or parts.username is not None or parts.password is not None or parts.query or parts.fragment):
            return None
        port = parts.port or {"http": 80, "https": 443}.get(parts.scheme)
        return parts.scheme, parts.hostname.casefold(), port
    except ValueError:
        return None


def _progress(item):
    rule_id = _number(item.get("id"))
    if rule_id is None:
        return None
    status = item.get("status")
    reason = None
    if status == "Complete":
        state = "complete"
    elif status == "Pending":
        state = "pending"
    elif isinstance(status, str) and re.fullmatch(r"[0-9]{1,2}%", status):
        state = "running"
    elif isinstance(status, str) and (status == "Skipped" or status.startswith("Skipped, ")):
        state = "skipped"
        reason = _SKIP_REASONS.get(status.removeprefix("Skipped, ").removesuffix("."))
    else:
        state = "unknown"
    return {"rule_id": rule_id, "state": state, "reason": reason,
            "duration_ms": _number(item.get("timeInMs")), "requests": _number(item.get("reqCount")),
            "alerts": _number(item.get("alertCount"))}


def read_active_rule_evidence(directory, target, extra_origin=None):
    """Keep only official fields and host identities in the run's authorized scope."""
    try:
        raw = json.loads(Path(directory, _RECEIPT_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(raw, dict):
        return None

    policy, names = {}, {}
    for item in _objects(raw.get("scanners")):
        rule_id = _number(item.get("id"))
        enabled = item.get("enabled")
        if rule_id is not None and (type(enabled) is bool or enabled in ("true", "false")):
            policy[rule_id] = enabled in (True, "true")
            if name := _rule_name(item.get("name")):
                names[rule_id] = name

    scopes = {key for origin in (target, extra_origin) if (key := _host_key(origin))}
    rows = []
    for scan in _objects(raw.get("scans")):
        if (scan_id := _number(scan.get("id"))) is None:
            continue
        for group in _objects(scan.get("hosts")):
            if not (key := _host_key(group.get("host"))):
                continue
            scheme, host, port = key
            matches = {scope for scope in scopes if scope[1] == host and (not scheme or scheme == scope[0])
                       and (port is None or port == scope[2])}
            if len(matches) != 1:
                continue
            # HostProcess identifies a host, sometimes formatted as an origin by ZAP.
            address = group["host"].rstrip("/")
            if not re.fullmatch(r"(?:https?://)?[a-zA-Z0-9.\-\[\]:]+", address):
                continue
            scope_scheme, scope_host, scope_port = next(iter(matches))
            host_label = f"[{scope_host}]" if ":" in scope_host else scope_host
            scope_origin = (f"{scope_scheme}://{host_label}:{scope_port}"
                            if key != (scope_scheme, scope_host, scope_port) else None)
            for item in _objects(group.get("rules")):
                if (row := _progress(item)) is not None:
                    if scope_origin:
                        row["scope_origin"] = scope_origin
                    rows.append({"scan_id": scan_id, "host": address, **row})
                    if name := _rule_name(item.get("name")):
                        names[row["rule_id"]] = name
    if not policy and not rows:
        return None
    evidence = {"source": _SOURCE, "policy": policy, "progress": rows}
    if names:
        evidence["rule_names"] = names
    return evidence


def active_rule_view(discovery):
    receipt = discovery.get("active_rule_evidence")
    if not isinstance(receipt, dict) or receipt.get("source") != _SOURCE:
        return None
    saved_policy = receipt.get("policy")
    policy = {rule_id: enabled for key, enabled in saved_policy.items()
              if (rule_id := _number(key)) is not None and type(enabled) is bool} if isinstance(saved_policy, dict) else {}
    progress = [row for row in _objects(receipt.get("progress"))
                if type(row.get("rule_id")) is int and type(row.get("scan_id")) is int
                and isinstance(row.get("host"), str) and isinstance(row.get("state"), str)]
    if not policy and not progress:
        return None
    states = Counter(row["state"] for row in progress)
    observed_ids = {row["rule_id"] for row in progress}
    rows = [{**row, "enabled": policy.get(row["rule_id"])} for row in progress]
    rows.extend({"rule_id": rule_id, "enabled": enabled} for rule_id, enabled in policy.items()
                if rule_id not in observed_ids)
    rows.sort(key=lambda row: ("scan_id" not in row, row.get("scan_id", 0), row.get("host", ""), row["rule_id"]))
    saved_names = receipt.get("rule_names")
    saved_names = saved_names if isinstance(saved_names, dict) else {}
    catalog = _catalog_names()
    for row in rows:
        rule = str(row["rule_id"])
        saved_name = _rule_name(saved_names.get(rule, saved_names.get(row["rule_id"])))
        row["rule_name"] = saved_name or catalog.get(rule)
        row["catalog_name"] = saved_name is None and row["rule_name"] is not None
    groups = [{"scan_id": scan_id, "host": host, "rules": list(group)}
              for (scan_id, host), group in groupby(rows, key=lambda row: (row.get("scan_id"), row.get("host")))]
    calls = [_number(row.get("requests")) for row in progress]
    return {"groups": groups, "policy_known": bool(policy), "enabled": sum(policy.values()),
            "disabled": len(policy) - sum(policy.values()), "observations": len(progress), "states": states,
            "completed_without_request": sum(row["state"] == "complete" and count == 0
                                             for row, count in zip(progress, calls)),
            "request_count": sum(calls) if calls and None not in calls else None}
