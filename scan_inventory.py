"""Bounded, evidence-based file inventory. Unknown is never inferred as scanned."""
import os
from collections import Counter


class ScannerFindings(list):
    evidence = None


def _relative(path, root):
    if not isinstance(path, str) or not path:
        return None
    try:
        absolute = os.path.realpath(path if os.path.isabs(path) else os.path.join(root, path))
        if os.path.commonpath([os.path.realpath(root), absolute]) != os.path.realpath(root):
            return None
        return os.path.relpath(absolute, root).replace("\\", "/")
    except (ValueError, OSError):
        return None


def scanner_evidence(tool, data, root):
    scanned, errors, skipped = set(), set(), {}
    if tool == "bandit":
        for name in data.get("metrics", {}):
            if name != "_totals":
                path = _relative(name, root)
                if path: scanned.add(path)
        for item in data.get("errors", []):
            if isinstance(item, dict):
                path = _relative(item.get("filename"), root)
                if path: errors.add(path)
    elif tool == "semgrep":
        paths = data.get("paths") if isinstance(data.get("paths"), dict) else {}
        for name in paths.get("scanned", []):
            path = _relative(name, root)
            if path: scanned.add(path)
        for item in paths.get("skipped", []):
            if isinstance(item, dict):
                path = _relative(item.get("path"), root)
                if path: skipped[path] = str(item.get("reason") or "không có lý do")[:120]
        for item in data.get("errors", []):
            if isinstance(item, dict):
                location = item.get("location") if isinstance(item.get("location"), dict) else {}
                path = _relative(location.get("path") or item.get("path"), root)
                if path: errors.add(path)
    elif tool == "osv-scanner":
        # OSV output lists sources with results; absence is not proof of no scan.
        for item in data.get("results", []):
            if isinstance(item, dict) and isinstance(item.get("source"), dict):
                path = _relative(item["source"].get("path"), root)
                if path: scanned.add(path)
    return {"scanned": sorted(scanned), "errors": sorted(errors), "skipped": skipped}


def build_inventory(root, tool_data, scope_targets, excludes, limit=3000, max_files=50000):
    """Walk checked-out files, not a claim of every git or excluded file.

    .git metadata and symlinks are omitted. Tool evidence is scoped per file;
    excludes are shown as configured, not inferred from a guessed matcher.
    """
    files, total, truncated = [], 0, False
    root = os.path.realpath(root)
    targets = [os.path.realpath(path) for path in scope_targets]
    tool_data = {tool: {**data, "scanned": set(data.get("scanned", [])),
                        "errors": set(data.get("errors", []))}
                 for tool, data in tool_data.items() if data}
    for directory, names, filenames in os.walk(root, followlinks=False):
        names[:] = sorted(name for name in names if name != ".git" and not os.path.islink(os.path.join(directory, name)))
        for name in sorted(filenames):
            full = os.path.join(directory, name)
            if os.path.islink(full):
                continue
            total += 1
            if total > max_files:
                truncated = True
                break
            relative = _relative(full, root)
            if not relative:
                continue
            in_scope = any(full == target or full.startswith(target + os.sep) for target in targets)
            statuses = {}
            for tool in ("bandit", "semgrep", "osv-scanner"):
                evidence = tool_data.get(tool)
                if not evidence:
                    statuses[tool] = "chưa xác định (thiếu dữ liệu tool)"
                elif relative in evidence.get("errors", []):
                    statuses[tool] = "lỗi phân tích/đọc"
                elif relative in evidence.get("skipped", {}):
                    statuses[tool] = "tool bỏ qua: " + evidence["skipped"][relative]
                elif relative in evidence.get("scanned", []):
                    statuses[tool] = "nguồn có finding được OSV ghi nhận" if tool == "osv-scanner" else "tool ghi nhận file"
                elif tool != "osv-scanner" and not in_scope:
                    statuses[tool] = "ngoài phạm vi SAST đã chọn"
                else:
                    statuses[tool] = "chưa xác định"
            files.append({"path": relative, "status": statuses})
        if truncated: break
    counts = {tool: dict(Counter(row["status"][tool] for row in files)) for tool in ("bandit", "semgrep", "osv-scanner")}
    return {"total": len(files), "files": files[:limit], "truncated": truncated or len(files) > limit,
            "counts": counts, "excludes": excludes, "scope": "file thực có trong bản clone; không gồm .git và symlink"}
