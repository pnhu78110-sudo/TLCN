"""Read-only comparisons and counts of saved findings and request contexts."""

import json


def observed_auth_contexts(runs):
    """Collect request contexts from stored runs without guessing access requirements."""
    from scanning.pipeline import _active_route_url_key

    contexts = {}
    for run in runs:
        try:
            discovery = json.loads(run.dast_discovery_json or "{}")
            kind = discovery.get("auth_context_kind")
            requests = discovery.get("requests") or {}
            if kind not in {"public", "authenticated"} or not isinstance(requests.get("items"), list):
                continue
            for item in requests["items"]:
                if not isinstance(item, dict) or not isinstance(item.get("method"), str):
                    continue
                key = _active_route_url_key(item["method"], item.get("url"))
                if key:
                    contexts.setdefault(key, set()).add(kind)
        except (TypeError, ValueError, AttributeError):
            continue
    return contexts


def newly_discovered_dast_findings(current_runs, all_target_runs, evidence_filter):
    """Return fingerprint evidence first observed in one of ``current_runs``.

    This is a dashboard discovery metric, deliberately different from the
    same-profile DAST diff. It lets an Active scan contribute a risk that a
    Baseline scan did not previously observe, while the same fingerprint seen
    in either profile is returned only once. The helper is read-only: it never
    changes finding workflow state and must not be used to verify a fix.
    """
    current_ids = {getattr(run, "id", None) for run in current_runs}
    seen_fingerprints = set()
    discovered = []

    def _sort_key(run):
        created = getattr(run, "created_at", None)
        try:
            timestamp = created.timestamp() if created is not None else 0
        except (AttributeError, OSError, OverflowError, ValueError):
            timestamp = 0
        return timestamp, getattr(run, "id", 0) or 0

    for run in sorted(all_target_runs, key=_sort_key):
        for finding in evidence_filter(getattr(run, "findings", []) or []):
            fingerprint = (getattr(finding, "fingerprint", None) or "").strip()
            if not fingerprint:
                continue
            if getattr(run, "id", None) in current_ids and fingerprint not in seen_fingerprints:
                discovered.append(finding)
            seen_fingerprints.add(fingerprint)
    return discovered


def summarize_dast_findings(findings):
    """Separate information from security alerts without concealing unknowns."""
    counts = {"security": 0, "informational": 0, "unknown": 0}
    for finding in findings:
        severity = (finding.severity or "").lower()
        group = ("informational" if severity == "informational" else
                 "security" if severity in {"critical", "high", "medium", "low"} else "unknown")
        counts[group] += 1
    return counts


def _dast_comparison_key(finding):
    fingerprint = getattr(finding, "fingerprint", None)
    if not fingerprint:
        return None
    if (str(getattr(finding, "tool", "") or "").lower() == "zap"
            and str(getattr(finding, "rule_id", "") or "") == "10116"):
        return ("zap-scanner-alert", "10116")
    return ("fingerprint", fingerprint)


def compare_dast_findings(current, previous):
    """Fingerprint differences are observations, not proof of fixes or new flaws."""
    now = {key: f for f in current if (key := _dast_comparison_key(f))}
    before = {key: f for f in previous if (key := _dast_comparison_key(f))}
    added = [now[key] for key in sorted(now.keys() - before.keys())]
    missing = [before[key] for key in sorted(before.keys() - now.keys())]
    return {"shared": len(now.keys() & before.keys()),
            "added": added, "missing": missing,
            "added_total": len(added), "missing_total": len(missing),
            "added_counts": summarize_dast_findings(added),
            "missing_counts": summarize_dast_findings(missing)}


def compare_dast_profiles(baseline_findings, active_findings):
    """Compare two profile result sets without treating either as a fix diff.

    Baseline and Active use intentionally different testing behaviour. The
    result therefore describes where the same normalized fingerprint appeared,
    rather than calling a profile-only result new, fixed, or a coverage rate.
    """
    baseline = {key: finding for finding in baseline_findings if (key := _dast_comparison_key(finding))}
    active = {key: finding for finding in active_findings if (key := _dast_comparison_key(finding))}
    shared = baseline.keys() & active.keys()
    baseline_only = baseline.keys() - active.keys()
    active_only = active.keys() - baseline.keys()
    # Keep the actual representatives as well as the totals.  A profile
    # comparison is only useful when a reviewer can open the records that
    # make up the two "only" counts.
    baseline_only_items = [baseline[key] for key in sorted(baseline_only)]
    active_only_items = [active[key] for key in sorted(active_only)]
    return {
        "shared": len(shared),
        "baseline_only_total": len(baseline_only),
        "active_only_total": len(active_only),
        "baseline_only_counts": summarize_dast_findings(baseline_only_items),
        "active_only_counts": summarize_dast_findings(active_only_items),
        "baseline_only_findings": baseline_only_items,
        "active_only_findings": active_only_items,
        "baseline_without_fingerprint": sum(not finding.fingerprint for finding in baseline_findings),
        "active_without_fingerprint": sum(not finding.fingerprint for finding in active_findings),
    }


def compare_discovered_requests(current, previous):
    def pairs(discovery):
        if not isinstance(discovery, dict):
            return None
        request_observations = discovery.get("requests")
        if not isinstance(request_observations, dict) or request_observations.get("truncated"):
            return None
        items = request_observations.get("items")
        if not isinstance(items, list):
            return None
        result = set()
        for item in items:
            if isinstance(item, dict) and isinstance(item.get("method"), str) and isinstance(item.get("url"), str):
                result.add((item["method"], item["url"]))
        return result

    now, before = pairs(current), pairs(previous)
    if now is None or before is None:
        return None
    added, missing = sorted(now - before), sorted(before - now)
    return {"added": added, "missing": missing,
            "added_total": len(added), "missing_total": len(missing)}
