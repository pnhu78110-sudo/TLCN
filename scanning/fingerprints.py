"""Stable scanner identities used for comparison between Code Scan runs."""

from __future__ import annotations

import hashlib
import json
import re


def _compact(value) -> str:
    if isinstance(value, (dict, list)):
        value = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    text = str(value or "")
    return re.sub(r"\s+", " ", text).strip()[:4096]


def _sast_marker(tool: str, raw: dict, title: str, *, legacy_bandit: bool = False) -> str:
    if tool == "semgrep":
        extra = raw.get("extra") if isinstance(raw.get("extra"), dict) else {}
        return _compact(extra.get("lines") or extra.get("metavars") or title)
    if tool == "bandit":
        code = raw.get("code")
        if not legacy_bandit and isinstance(code, str) and type(raw.get("line_number")) is int:
            lines = code.splitlines()
            numbered = [re.fullmatch(r"[ \t]*(\d+)[ \t](.*)", line) for line in lines]
            if numbered and all(numbered):
                numbers = [int(match[1]) for match in numbered]
                if (raw["line_number"] in numbers
                        and numbers == list(range(numbers[0], numbers[0] + len(numbers)))):
                    code = "\n".join(match[2] for match in numbered)
        return _compact(code or raw.get("issue_text") or title)
    if tool == "osv-scanner":
        package = raw.get("package") if isinstance(raw.get("package"), dict) else {}
        return _compact({
            "package": package,
            "groups": raw.get("groups") if isinstance(raw.get("groups"), list) else [],
            "vulnerabilities": raw.get("vulnerabilities") if isinstance(raw.get("vulnerabilities"), list) else [],
        })
    return _compact(title)


def sast_fingerprint(item: dict, *, legacy_bandit: bool = False) -> str:
    """Return a content-aware SAST/SCA identity without a source line number."""
    tool = str(item.get("tool") or "")
    raw = item.get("raw") if isinstance(item.get("raw"), dict) else {}
    payload = [
        "sast-v2",
        tool,
        str(item.get("file_path") or ""),
        str(item.get("rule_id") or ""),
        _sast_marker(tool, raw, str(item.get("title") or ""), legacy_bandit=legacy_bandit),
    ]
    source = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(source.encode("utf-8")).hexdigest()


def sast_occurrence_fingerprints(items: list[dict]) -> list[str]:
    """Distinguish repeated locations without changing ordinary SAST identities."""
    groups = {}
    fingerprints = [sast_fingerprint(item) for item in items]
    for index, (item, base) in enumerate(zip(items, fingerprints)):
        if item.get("tool") not in {"bandit", "semgrep"}:
            continue
        raw = item.get("raw") if isinstance(item.get("raw"), dict) else {}
        start = raw.get("start") if isinstance(raw.get("start"), dict) else {}
        end = raw.get("end") if isinstance(raw.get("end"), dict) else {}
        position = (start.get("line") or item.get("line_number") or 0,
                    start.get("col") or 0, end.get("line") or 0, end.get("col") or 0)
        position = tuple(value if isinstance(value, int) else 0 for value in position)
        groups.setdefault(base, {}).setdefault(position, []).append(index)
    for base, positions in groups.items():
        if len(positions) < 2:
            continue
        for rank, position in enumerate(sorted(positions)):
            fingerprint = base if rank == 0 else hashlib.sha256(
                f"sast-occurrence-v1:{base}:{rank}".encode("utf-8")
            ).hexdigest()
            for index in positions[position]:
                fingerprints[index] = fingerprint
    return fingerprints


def stored_sast_fingerprint(row, *, legacy_bandit: bool = False) -> str | None:
    """Derive the current identity for a stored Code Scan record when possible."""
    tool = getattr(row, "tool", None)
    if tool not in {"bandit", "semgrep", "osv-scanner"}:
        return None
    try:
        raw = json.loads(getattr(row, "raw_output", "") or "{}")
    except (TypeError, ValueError):
        return None
    if not isinstance(raw, dict) or not raw:
        return None
    return sast_fingerprint({
        "tool": tool,
        "file_path": getattr(row, "file_path", None),
        "rule_id": getattr(row, "rule_id", None),
        "title": getattr(row, "title", None),
        "raw": raw,
    }, legacy_bandit=legacy_bandit)
