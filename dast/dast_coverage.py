"""Comparison of sanitized ZAP discovery summaries; not a coverage guarantee."""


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


def compare_dast_findings(current, previous):
    """Fingerprint differences are observations, not proof of fixes or new flaws."""
    now = {f.fingerprint: f for f in current if f.fingerprint}
    before = {f.fingerprint: f for f in previous if f.fingerprint}
    added = [now[key] for key in sorted(now.keys() - before.keys())]
    missing = [before[key] for key in sorted(before.keys() - now.keys())]
    return {"shared": len(now.keys() & before.keys()),
            "added": added[:20], "missing": missing[:20],
            "added_total": len(added), "missing_total": len(missing),
            "added_counts": summarize_dast_findings(added),
            "missing_counts": summarize_dast_findings(missing)}


def compare_discovered_requests(current, previous):
    def pairs(discovery):
        if not isinstance(discovery, dict):
            return None
        requests = discovery.get("requests")
        if not isinstance(requests, dict) or requests.get("truncated"):
            return None
        items = requests.get("items")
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
    return {"added": added[:50], "missing": missing[:50],
            "added_total": len(added), "missing_total": len(missing)}
