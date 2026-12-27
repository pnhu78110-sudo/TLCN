"""Safe, presentation-ready file changes from a signed GitHub push payload."""

from __future__ import annotations

import re


MAX_CHANGE_PATHS = 500
_COMMIT_RE = re.compile(r"^[0-9a-f]{40}$", re.I)


def normalize_relative_paths(values, limit: int | None = MAX_CHANGE_PATHS) -> list[str]:
    """Keep only bounded paths that can safely become a Code Scan scope."""
    result: list[str] = []
    seen: set[str] = set()
    for value in values if isinstance(values, (list, tuple)) else []:
        if not isinstance(value, str) or any(ord(char) < 32 for char in value):
            continue
        path = value.strip().replace("\\", "/")
        parts = path.split("/")
        if (not path or len(path) > 500 or path.startswith("/") or ":" in path or ".." in parts):
            continue
        path = "/".join(part for part in parts if part not in {"", "."})
        if not path or path in seen:
            continue
        seen.add(path)
        result.append(path)
        if limit is not None and len(result) >= limit:
            break
    return result


def parse_selected_paths(value: str, limit: int = MAX_CHANGE_PATHS) -> list[str]:
    """Parse an editable comma/newline scope submitted by a project member."""
    return normalize_relative_paths(re.split(r"[,\r\n]+", value or ""), limit=limit)


def summarize_push_payload(payload: dict) -> dict:
    """Extract added/modified/removed paths without treating payload data as code."""
    commits = payload.get("commits") if isinstance(payload, dict) else []
    commits = commits if isinstance(commits, list) else []
    states: dict[str, str] = {}
    for commit in commits:
        if not isinstance(commit, dict):
            continue
        for kind in ("added", "modified", "removed"):
            for path in normalize_relative_paths(commit.get(kind), limit=None):
                previous = states.get(path)
                if kind == "removed":
                    states[path] = "cancelled" if previous == "added" else "removed"
                elif kind == "added":
                    states[path] = "modified" if previous == "removed" else "added"
                elif previous not in {"added", "removed"}:
                    states[path] = "modified"

    added_all = [path for path, state in states.items() if state == "added"]
    modified_all = [path for path, state in states.items() if state == "modified"]
    removed_all = [path for path, state in states.items() if state == "removed"]
    added_paths = added_all[:MAX_CHANGE_PATHS]
    modified_paths = modified_all[:MAX_CHANGE_PATHS]
    removed_paths = removed_all[:MAX_CHANGE_PATHS]
    reported_count = payload.get("size") if isinstance(payload, dict) else None
    try:
        incomplete = int(reported_count) > len(commits)
    except (TypeError, ValueError):
        incomplete = False
    return {
        "added": added_paths,
        "modified": modified_paths,
        "removed": removed_paths,
        "default_selection": (added_paths + modified_paths)[:MAX_CHANGE_PATHS],
        "payload_incomplete": incomplete or any(len(paths) > MAX_CHANGE_PATHS for paths in
                                                (added_all, modified_all, removed_all)) or
                              len(added_all) + len(modified_all) > MAX_CHANGE_PATHS,
        "delivered_commit_count": len(commits),
    }


def valid_commit_hash(value: str | None) -> str:
    """Return one exact Git SHA or an empty string; never persist malformed input."""
    candidate = str(value or "").strip().lower()
    return candidate if _COMMIT_RE.fullmatch(candidate) else ""
