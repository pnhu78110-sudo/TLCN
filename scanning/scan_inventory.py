"""Bounded, evidence-based file inventory. Unknown is never inferred as scanned."""
import os
import re
from collections import Counter

from services.ai_service import redact_sensitive_text
from .code_scope import matching_exclusion, test_source_reason


class ScannerFindings(list):
    """Normalised findings plus bounded evidence about one scanner run.

    ``not_applicable`` is deliberately different from an empty result: it
    means SentriAI did not invoke (or could not meaningfully use) this scanner
    for the repository's available source type.  Keeping it on the result
    lets the orchestration layer finish the other tools while the UI explains
    why this one has no findings.
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.evidence = None
        self.not_applicable = False
        self.note = None


# Default SAST directory exclusions.
_DEFAULT_SAST_EXCLUDED_DIRS = frozenset({"node_modules", "dist", "build", "coverage", ".venv", "venv"})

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


def _error_message(item, tool):
    """Keep a bounded, redacted tool diagnostic, never a guessed explanation."""
    fields = ("reason", "message", "short_msg", "long_msg") if tool == "bandit" else (
        "message", "short_msg", "long_msg", "reason")
    message = next((item[key].strip() for key in fields
                    if isinstance(item.get(key), str) and item[key].strip()), "")
    if not message:
        return None
    # Redact diagnostics before storage.
    message = re.sub(r'''(?i)(\b(?:password|passwd|secret|token|api[_-]?key)\b["']?\s*[:=]\s*)(["'])([^\r\n]*?)\2''',
                     r"\1\2[REDACTED]\2", message)
    message = redact_sensitive_text(message, max_length=10000)
    message = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", message).strip()
    return message[:500] + ("…" if len(message) > 500 else "")


def scanner_evidence(tool, data, root, *, all_packages=False):
    scanned, errors, skipped, error_details, checked_sources = set(), set(), {}, {}, set()

    def record_error(path, item):
        if not path:
            return
        errors.add(path)
        message = _error_message(item, tool)
        if message:
            details = error_details.setdefault(path, [])
            if message not in details and len(details) < 3:
                details.append(message)

    if tool == "bandit":
        for name in data.get("metrics", {}):
            if name != "_totals":
                path = _relative(name, root)
                if path: scanned.add(path)
        for item in data.get("errors", []):
            if isinstance(item, dict):
                path = _relative(item.get("filename"), root)
                record_error(path, item)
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
                record_error(path, item)
    elif tool == "osv-scanner":
        for item in data.get("results", []):
            if isinstance(item, dict) and isinstance(item.get("source"), dict):
                path = _relative(item["source"].get("path"), root)
                packages = item.get("packages")
                if not path or not isinstance(packages, list):
                    continue
                if all_packages and any(isinstance(pkg, dict) and isinstance(pkg.get("package"), dict)
                                        and pkg["package"].get("name") and pkg["package"].get("version")
                                        for pkg in packages):
                    checked_sources.add(path)
                if any(isinstance(pkg, dict) and (pkg.get("vulnerabilities") or pkg.get("groups"))
                       for pkg in packages):
                    scanned.add(path)
    return {"scanned": sorted(scanned), "errors": sorted(errors), "skipped": skipped,
            "error_details": error_details, "checked_sources": sorted(checked_sources)}


def initial_repository_count(root, max_files=None):
    """Count checkout files before scanners run, without entering .git or links."""
    count, errors, limited = 0, [], False
    for directory, names, filenames in os.walk(root, followlinks=False, onerror=errors.append):
        names[:] = sorted(name for name in names if name != ".git" and not os.path.islink(os.path.join(directory, name)))
        for name in filenames:
            if os.path.islink(os.path.join(directory, name)):
                continue
            if max_files is not None and count >= max_files:
                limited = True
                break
            count += 1
        if limited:
            break
    return {"total": count, "incomplete": limited or bool(errors), "walk_error_count": len(errors)}


def build_inventory(root, tool_data, scope_targets, excludes, limit=None, max_files=None, *, include_tests=None):
    """Walk checked-out files, not a claim of every git or excluded file.

    .git metadata and symlinks are omitted. A separate SAST scope summary
    identifies configured default directory names, not tool execution proof.
    """
    files, total, truncated, walk_errors = [], 0, False, []
    root = os.path.realpath(root)
    targets = [os.path.realpath(path) for path in scope_targets]
    default_dirs = _DEFAULT_SAST_EXCLUDED_DIRS.intersection(excludes or [])
    scope_counts = Counter()
    tool_data = {tool: {**data, "scanned": set(data.get("scanned", [])),
                        "errors": set(data.get("errors", []))}
                 for tool, data in tool_data.items() if data}
    for directory, names, filenames in os.walk(root, followlinks=False, onerror=walk_errors.append):
        names[:] = sorted(name for name in names if name != ".git" and not os.path.islink(os.path.join(directory, name)))
        for name in sorted(filenames):
            full = os.path.join(directory, name)
            if os.path.islink(full):
                continue
            total += 1
            if max_files is not None and total > max_files:
                truncated = True
                break
            relative = _relative(full, root)
            if not relative:
                continue
            in_scope = any(full == target or full.startswith(target + os.sep) for target in targets)
            matched_dirs = [part for part in relative.split('/')[:-1] if part in default_dirs]
            exclusion = matched_dirs[0] if matched_dirs else None
            scope_group = "default_excluded" if exclusion else "eligible" if in_scope else "outside_scope"
            scope_reason = None
            if include_tests is not None and scope_group == "eligible":
                matched_pattern = matching_exclusion(relative, excludes)
                if matched_pattern:
                    scope_group, scope_reason = "configured_excluded", f"Mẫu loại trừ · {matched_pattern}"
                elif not include_tests and (scope_reason := test_source_reason(relative)):
                    scope_group = "test_excluded"
            scope_counts[scope_group] += 1
            statuses, error_details = {}, {}
            for tool in ("bandit", "semgrep", "osv-scanner"):
                evidence = tool_data.get(tool)
                if include_tests is not None and tool != "osv-scanner" and scope_group != "eligible":
                    statuses[tool] = "ngoài phạm vi SAST đã chọn"
                elif not evidence:
                    statuses[tool] = "chưa xác định (thiếu dữ liệu tool)"
                elif evidence.get("not_applicable"):
                    # Do not mark a file unscanned when a tool is inapplicable.
                    statuses[tool] = "không áp dụng: " + str(evidence.get("reason") or "không có nguồn phù hợp")[:180]
                elif relative in evidence.get("errors", []):
                    statuses[tool] = "lỗi phân tích/đọc"
                    details = evidence.get("error_details", {}).get(relative, [])
                    if details:
                        error_details[tool] = details
                elif relative in evidence.get("skipped", {}):
                    statuses[tool] = "tool bỏ qua: " + evidence["skipped"][relative]
                elif relative in evidence.get("scanned", []):
                    statuses[tool] = "nguồn có finding được OSV ghi nhận" if tool == "osv-scanner" else "tool ghi nhận file"
                elif tool != "osv-scanner" and not in_scope:
                    statuses[tool] = "ngoài phạm vi SAST đã chọn"
                else:
                    statuses[tool] = "chưa xác định"
            row = {"path": relative, "status": statuses, "error_details": error_details,
                   "sast_scope_group": scope_group, "sast_excluded_dir": exclusion}
            if scope_reason:
                row["sast_scope_reason"] = scope_reason
            files.append(row)
        if truncated: break
    counts = {tool: dict(Counter(row["status"][tool] for row in files)) for tool in ("bandit", "semgrep", "osv-scanner")}
    tool_summaries = {
        tool: {
            "not_applicable": bool(evidence.get("not_applicable")),
            "reason": str(evidence.get("reason") or "")[:300],
            **({"checked_sources": sorted(evidence.get("checked_sources", []))}
               if tool == "osv-scanner" else {}),
        }
        for tool, evidence in tool_data.items()
    }
    summary = {"default_excluded": scope_counts["default_excluded"],
               "outside_scope": scope_counts["outside_scope"], "eligible": scope_counts["eligible"],
               "walk_incomplete": truncated or bool(walk_errors), "walk_error_count": len(walk_errors),
               "default_excluded_dirs": sorted(default_dirs)}
    if include_tests is not None:
        recorded = sum(any(row["status"][tool] == "tool ghi nhận file" for tool in ("bandit", "semgrep"))
                       for row in files)
        summary.update(
            include_tests=include_tests,
            sast_recorded=recorded,
            excluded=len(files) - scope_counts["eligible"],
            configured_excluded=scope_counts["configured_excluded"],
            test_excluded=scope_counts["test_excluded"],
        )
    return {"total": len(files), "files": files[:limit], "truncated": truncated or (limit is not None and len(files) > limit) or bool(walk_errors),
            "sast_scope_summary": summary, "counts": counts, "excludes": excludes,
            "tool_summaries": tool_summaries,
            "scope": "file thực có trong bản clone; không gồm .git và symlink"}
