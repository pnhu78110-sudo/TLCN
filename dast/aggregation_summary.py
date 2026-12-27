"""Summarize grouping information already stored with one ZAP scan."""

import json


def summarize_saved_groups(findings, summary_count):
    counts = {"origin_configuration": 0, "semantic_alert": 0, "other": 0}
    grouped = 0
    for finding in findings:
        if getattr(finding, "tool", None) != "zap":
            continue
        try:
            raw = json.loads(finding.raw_output or "{}")
            count = raw.get("related_instance_count", 1)
            if isinstance(count, bool) or not isinstance(count, int) or count < 2:
                continue
            aggregation = raw.get("aggregation") or {}
            kind = aggregation.get("kind") if isinstance(aggregation, dict) else None
            counts[kind if kind in counts else "other"] += 1
            grouped += 1
        except (TypeError, ValueError, AttributeError):
            continue
    return {
        "origin_configuration": counts["origin_configuration"],
        "semantic_alert": counts["semantic_alert"],
        "other": counts["other"],
        "recorded_grouped": grouped,
        "summary_merged": max(0, len(findings) - summary_count),
    }
