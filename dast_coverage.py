"""Comparison of sanitized ZAP discovery summaries; not a coverage guarantee."""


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
