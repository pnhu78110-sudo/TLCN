"""Safe, presentation-ready file changes from a signed GitHub push payload."""

from __future__ import annotations

import re


MAX_CHANGE_PATHS = 500
_COMMIT_RE = re.compile(r"^[0-9a-f]{40}$", re.I)


def normalize_relative_paths(values, limit: int = MAX_CHANGE_PATHS) -> list[str]:
    """Keep only bounded paths that can safely become a Code Scan scope."""
    result: list[str] = []
    seen: set[str] = set()
    for value in values if isinstance(values, (list, tuple)) else []:
        path = str(value or "").strip().replace("\\", "/")
        if (not path or len(path) > 500 or path.startswith("/") or "\x00" in path or
                re.match(r"^[A-Za-z]:/", path) or
                path == ".." or path.startswith("../") or "/../" in path):
            continue
        # Do not use lstrip("./"): it would turn .env.example into env.example.
        while path.startswith("./"):
            path = path[2:]
        if not path or path in seen:
            continue
        seen.add(path)
        result.append(path)
        if len(result) >= limit:
            break
    return result


def parse_selected_paths(value: str, limit: int = MAX_CHANGE_PATHS) -> list[str]:
    """Parse an editable comma/newline scope submitted by a project member."""
    return normalize_relative_paths(re.split(r"[,\r\n]+", value or ""), limit=limit)


def summarize_push_payload(payload: dict) -> dict:
    """Extract added/modified/removed paths without treating payload data as code."""
    commits = payload.get("commits") if isinstance(payload, dict) else []
    commits = commits if isinstance(commits, list) else []
    added: list[str] = []
    modified: list[str] = []
    removed: list[str] = []
    for commit in commits:
        if not isinstance(commit, dict):
            continue
        added.extend(commit.get("added") if isinstance(commit.get("added"), list) else [])
        modified.extend(commit.get("modified") if isinstance(commit.get("modified"), list) else [])
        removed.extend(commit.get("removed") if isinstance(commit.get("removed"), list) else [])

    removed_paths = normalize_relative_paths(removed)
    removed_set = set(removed_paths)
    added_paths = [path for path in normalize_relative_paths(added) if path not in removed_set]
    added_set = set(added_paths)
    modified_paths = [path for path in normalize_relative_paths(modified)
                      if path not in removed_set and path not in added_set]
    reported_count = payload.get("size") if isinstance(payload, dict) else None
    try:
        incomplete = int(reported_count) > len(commits)
    except (TypeError, ValueError):
        incomplete = False
    return {
        "added": added_paths,
        "modified": modified_paths,
        "removed": removed_paths,
        "default_selection": added_paths + modified_paths,
        "payload_incomplete": incomplete,
        "delivered_commit_count": len(commits),
    }


def valid_commit_hash(value: str | None) -> str:
    """Return one exact Git SHA or an empty string; never persist malformed input."""
    candidate = str(value or "").strip().lower()
    return candidate if _COMMIT_RE.fullmatch(candidate) else ""
