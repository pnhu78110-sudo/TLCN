"""Static Code Scan adapters for Bandit, Semgrep and OSV-Scanner."""

import os
import re
from pathlib import Path

from .code_scope import (
    DEFAULT_CODE_SCAN_EXCLUDES,
    SEMGREP_NON_TEST_IGNORES,
    sast_path_exclusion,
    scanner_test_excludes,
    split_scan_paths as _split_scan_paths,
)
from .scan_errors import ScannerError
from .scan_inventory import ScannerFindings, scanner_evidence
from .severity_evidence import normalized_scanner_severity


def _scanner_result_list(data, tool_name):
    """Require the list structure that the individual scanner promises.

    A syntactically valid JSON document is not enough evidence to publish
    findings. If its result list is malformed, fail that tool instead of
    constructing a partial, guessed result for the HTML dashboard.
    """
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise ScannerError(f"{tool_name} trả JSON không có danh sách results hợp lệ")
    if any(not isinstance(item, dict) for item in data["results"]):
        raise ScannerError(f"{tool_name} trả một phần tử results không hợp lệ")
    return data["results"]



# Use conservative file hints before invoking scanners.
_PYTHON_SOURCE_EXTENSIONS = frozenset({".py", ".pyi", ".pyw"})
_SEMGREP_SOURCE_EXTENSIONS = frozenset({
    ".py", ".pyi", ".pyw", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".vue", ".svelte",
    ".php", ".phtml", ".java", ".kt", ".kts", ".go", ".rb", ".rs", ".c", ".h", ".cc", ".cpp",
    ".cxx", ".cs", ".fs", ".fsx", ".vb", ".swift", ".scala", ".sc", ".lua", ".r", ".dart",
    ".ex", ".exs", ".erl", ".hrl", ".pl", ".pm", ".sh", ".bash", ".zsh", ".fish", ".sql",
    ".html", ".htm", ".xml", ".yaml", ".yml", ".json", ".toml", ".tf", ".tfvars",
})
_SEMGREP_SOURCE_FILENAMES = frozenset({"dockerfile", "makefile", "gemfile", "rakefile", "procfile"})


def _has_scannable_source(repo_path: str, scan_targets: list[str] | None, extensions: frozenset[str],
                          exclude_patterns: list[str] | None = None, filenames: frozenset[str] = frozenset(),
                          *, include_tests: bool | None = None) -> bool:
    """Return whether selected, non-excluded text-like source is available.

    This is intentionally a bounded capability check, not a claim a scanner
    successfully parsed the source. Parse failures are still reported by the
    scanner as real per-file errors.
    """
    root = os.path.realpath(repo_path)
    targets = scan_targets or [root]
    for target in targets:
        target_path = os.path.realpath(target)
        if not os.path.exists(target_path):
            continue
        paths = [target_path] if os.path.isfile(target_path) else (
            os.path.join(directory, filename)
            for directory, directories, filenames_in_directory in os.walk(target_path, followlinks=False)
            for filename in filenames_in_directory
            if not os.path.islink(os.path.join(directory, filename))
        )
        for path in paths:
            try:
                relative = os.path.relpath(path, root).replace("\\", "/")
            except ValueError:
                continue
            if relative == ".." or relative.startswith("../") or sast_path_exclusion(relative, exclude_patterns, include_tests):
                continue
            basename = os.path.basename(relative).lower()
            if os.path.splitext(basename)[1] in extensions or basename in filenames:
                return True
    return False


def _not_applicable(reason: str) -> ScannerFindings:
    """Create an explicit, non-failing scanner outcome with no invented data."""
    findings = ScannerFindings()
    findings.not_applicable = True
    findings.note = reason
    findings.evidence = {
        "scanned": [], "errors": [], "skipped": {}, "error_details": {},
        "not_applicable": True, "reason": reason,
    }
    return findings


def resolve_code_scan_scope(repo_path: str, include_value: str | None, exclude_value: str | None,
                            *, changed: bool = False) -> tuple[list[str], list[str]]:
    """Resolve Owner-configured, relative scope without allowing path traversal."""
    includes = _split_scan_paths(include_value)
    if changed:
        from repository.push_changes import normalize_relative_paths

        normalized = normalize_relative_paths(includes, limit=None)
        if not normalized or len(normalized) != len(includes):
            raise ScannerError("Changed Code Scan cần danh sách tệp hoặc thư mục hợp lệ trong commit được chọn.")
        includes = normalized
    includes = includes or ["."]
    excludes = _split_scan_paths(exclude_value or DEFAULT_CODE_SCAN_EXCLUDES)
    resolved = []
    root = os.path.realpath(repo_path)
    for relative in includes:
        if os.path.isabs(relative) or relative == ".." or relative.startswith("../"):
            raise ScannerError("Thư mục Code Scan phải là đường dẫn tương đối bên trong repository.")
        candidate = os.path.realpath(os.path.join(root, relative))
        if (os.path.commonpath([root, candidate]) != root or not os.path.exists(candidate)
                or (changed and candidate == root)):
            raise ScannerError(f"Không tìm thấy thư mục/file cần quét: {relative}")
        resolved.append(candidate)
    return resolved, excludes


def _sast_targets(repo_path, selected_paths, excludes, include_tests):
    targets = []
    for target in selected_paths or [repo_path]:
        relative = os.path.relpath(target, repo_path).replace("\\", "/")
        if os.path.isdir(target):
            relative += "/"
        if not sast_path_exclusion(relative, excludes, include_tests):
            targets.append(target)
    return targets


def run_bandit(repo_path: str, scan_targets: list[str] | None = None,
               exclude_patterns: list[str] | None = None, include_tests: bool | None = None, *, run_json_command) -> list[dict]:
    targets = _sast_targets(repo_path, scan_targets, exclude_patterns, include_tests)
    if not targets or not _has_scannable_source(repo_path, targets, _PYTHON_SOURCE_EXTENSIONS, exclude_patterns,
                                 include_tests=include_tests):
        return _not_applicable(
            "Không có file Python trong phạm vi Code Scan đã chọn sau khi loại trừ. Bandit chỉ phân tích mã Python."
        )
    try:
        command = ["bandit", "-r", *targets, "-f", "json"]
        patterns = list(exclude_patterns or ())
        if include_tests is False:
            patterns.extend(scanner_test_excludes("bandit"))
        if patterns:
            command.extend(["-x", ",".join(patterns)])
        data = run_json_command(command, "Bandit", 600)
        # Bandit trả exit code khác 0 khi CÓ finding - vẫn phải đọc stdout
    except ScannerError:
        raise

    results = _scanner_result_list(data, "Bandit")
    findings = ScannerFindings()
    findings.evidence = scanner_evidence("bandit", data, repo_path)
    for item in results:
        if not isinstance(item.get("filename"), str):
            raise ScannerError("Bandit trả finding không có filename hợp lệ")
        rel_path = os.path.relpath(item["filename"], repo_path)
        if not _source_is_within_scan_targets(rel_path, repo_path, targets):
            continue
        if sast_path_exclusion(rel_path, exclude_patterns, include_tests):
            continue
        findings.append({
            "tool": "bandit",
            "severity": normalized_scanner_severity("bandit", item) or "unknown",
            "title": item.get("issue_text", "Bandit finding"),
            "file_path": rel_path,
            "line_number": item.get("line_number"),
            "rule_id": item.get("test_id"),
            "raw": item,
        })
    return findings


def run_semgrep(repo_path: str, scan_targets: list[str] | None = None,
                exclude_patterns: list[str] | None = None, include_tests: bool | None = None, *, run_json_command) -> list[dict]:
    targets = _sast_targets(repo_path, scan_targets, exclude_patterns, include_tests)
    if not targets or not _has_scannable_source(repo_path, targets, _SEMGREP_SOURCE_EXTENSIONS,
                                 exclude_patterns, _SEMGREP_SOURCE_FILENAMES, include_tests=include_tests):
        return _not_applicable(
            "Không có file mã nguồn hoặc cấu hình thuộc nhóm SentriAI cấu hình cho Semgrep trong phạm vi Code Scan đã chọn."
        )
    # Semgrep's automatic ruleset selection requires metrics. Use the public
    # default ruleset when the deployment explicitly opts out of metrics.
    metrics_off = os.environ.get("SEMGREP_SEND_METRICS", "").strip().casefold() == "off"
    command = ["semgrep", "--config=p/default" if metrics_off else "--config=auto", "--json"]
    if metrics_off:
        command.append("--metrics=off")
    patterns = list(exclude_patterns or ())
    if include_tests is False:
        patterns.extend(scanner_test_excludes("semgrep"))
    command.extend(f"--exclude={pattern}" for pattern in patterns)
    command.extend(targets)
    local_ignore = Path(repo_path) / ".semgrepignore"
    temporary_ignore = False
    try:
        if include_tests is True:
            try:
                with local_ignore.open("x", encoding="utf-8") as handle:
                    temporary_ignore = True
                    handle.write(SEMGREP_NON_TEST_IGNORES)
            except FileExistsError:
                pass
            except OSError as error:
                raise ScannerError("Không thể chuẩn bị cấu hình phạm vi Semgrep cho mã kiểm thử.") from error
        data = run_json_command(command, "Semgrep", 900)
    finally:
        if temporary_ignore:
            local_ignore.unlink(missing_ok=True)

    # Semgrep severity is not CVSS.
    results = _scanner_result_list(data, "Semgrep")
    findings = ScannerFindings()
    findings.evidence = scanner_evidence("semgrep", data, repo_path)
    for item in results:
        if not isinstance(item.get("path"), str) or not isinstance(item.get("extra"), dict):
            raise ScannerError("Semgrep trả finding thiếu path hoặc extra hợp lệ")
        rel_path = os.path.relpath(item["path"], repo_path)
        if not _source_is_within_scan_targets(rel_path, repo_path, targets):
            continue
        if sast_path_exclusion(rel_path, exclude_patterns, include_tests):
            continue
        findings.append({
            "tool": "semgrep",
            "severity": normalized_scanner_severity("semgrep", item) or "unknown",
            "title": item.get("extra", {}).get("message", "Semgrep finding")[:200],
            "file_path": rel_path,
            "line_number": item.get("start", {}).get("line"),
            "rule_id": item.get("check_id"),
            "raw": item,
        })
    return findings


def _find_dependency_line(source_file: str, package_name: str, package_version: str) -> int | None:
    """Best-effort location for an OSV dependency in a manifest/lockfile.

    OSV reports a dependency graph node rather than an editor location. For
    common npm/yarn/pip files we can still point to the package/version line.
    """
    try:
        with open(source_file, "r", encoding="utf-8", errors="replace") as handle:
            lines = handle.readlines()
    except OSError:
        return None
    package_key = re.compile(rf'"(?:node_modules/)?{re.escape(package_name)}"\s*:')
    version_value = re.compile(rf'"version"\s*:\s*"{re.escape(package_version)}"')
    direct_dependency = re.compile(rf'{re.escape(package_name)}\s*(?:==|:|@)\s*["\']?{re.escape(package_version)}')
    for index, line in enumerate(lines):
        if package_key.search(line) or direct_dependency.search(line):
            for candidate in range(index, min(index + 18, len(lines))):
                if version_value.search(lines[candidate]) or package_version in lines[candidate]:
                    return candidate + 1
            return index + 1
    for index, line in enumerate(lines):
        if package_name in line and package_version in line:
            return index + 1
    return None


def _source_is_within_scan_targets(source_path: str, repo_path: str,
                                   scan_targets: list[str] | None) -> bool:
    """Check scanner evidence against the selected paths inside the checkout."""
    if not scan_targets:
        return True
    if not isinstance(source_path, str) or not source_path:
        return False
    try:
        root = os.path.realpath(repo_path)
        source = os.path.realpath(
            source_path if os.path.isabs(source_path) else os.path.join(root, source_path)
        )
        if os.path.commonpath([root, source]) != root:
            return False
        for target in scan_targets:
            resolved_target = os.path.realpath(target)
            if source == resolved_target or source.startswith(resolved_target + os.sep):
                return True
    except (OSError, ValueError):
        return False
    return False


_DEPENDENCY_LOCKFILES = {
    "Cargo.toml": ("Cargo.lock",),
    "composer.json": ("composer.lock",),
    "Gemfile": ("Gemfile.lock",),
    "package.json": ("package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock"),
    "Pipfile": ("Pipfile.lock",),
    "pyproject.toml": ("poetry.lock", "uv.lock", "pdm.lock"),
    "go.mod": ("go.sum",),
}


def run_osv_scanner(repo_path: str, scan_targets: list[str] | None = None, *, run_json_command) -> list[dict]:
    """Scan dependency sources, optionally retaining only a changed-file scope.

    OSV itself discovers manifests from the checkout.  For an incremental Code
    Scan, only results whose manifest/lockfile is inside the confirmed changed
    scope are persisted, so a report about a pushed change cannot include an
    unrelated dependency finding from elsewhere in the repository.
    """
    # Run OSV from the clone to avoid Windows path issues.
    all_packages = True
    try:
        try:
            data = run_json_command(["osv-scanner", "--format", "json", "--all-packages", "-r", "."],
                                     "OSV-Scanner", 600, cwd=repo_path)
        except ScannerError as error:
            message = str(error).lower()
            if ('all-packages' not in message or not any(term in message for term in
                    ('unknown flag', 'unknown option', 'flag provided but not defined', 'unrecognized option'))):
                raise
            all_packages = False
            data = run_json_command(["osv-scanner", "--format", "json", "-r", "."],
                                     "OSV-Scanner", 600, cwd=repo_path)
    except ScannerError as error:
        if "no package sources found" not in str(error).lower():
            raise
        return _not_applicable(
            "Không tìm thấy manifest hoặc lockfile dependency mà OSV-Scanner hỗ trợ; không thể kết luận thư viện an toàn."
        )

    results = _scanner_result_list(data, "OSV-Scanner")
    if scan_targets:
        dependency_targets = list(scan_targets)
        for target in scan_targets:
            manifest = Path(target)
            if manifest.is_file():
                dependency_targets.extend(
                    str(lockfile) for name in _DEPENDENCY_LOCKFILES.get(manifest.name, ())
                    if (lockfile := manifest.with_name(name)).is_file()
                    and lockfile.resolve().parent == manifest.resolve().parent
                )
        results = [
            item for item in results
            if isinstance(item, dict) and isinstance(item.get("source"), dict)
            and _source_is_within_scan_targets(item["source"].get("path"), repo_path, dependency_targets)
        ]
        if not results:
            # A clean OSV result does not enumerate every inspected manifest,
            # so do not incorrectly call the tool unsupported here.  Keep a
            # completed zero-finding result rather than importing repo-wide
            # dependency findings into this narrow report.
            findings = ScannerFindings()
            findings.evidence = scanner_evidence("osv-scanner", {**data, "results": []}, repo_path, all_packages=all_packages)
            return findings
        # Keep the file inventory aligned with the persisted OSV findings.
        data = {**data, "results": results}

    findings = ScannerFindings()
    findings.evidence = scanner_evidence("osv-scanner", data, repo_path, all_packages=all_packages)
    for source_entry in results:
        source = source_entry.get("source")
        packages = source_entry.get("packages")
        if not isinstance(source, dict) or not isinstance(source.get("path"), str) or not isinstance(packages, list):
            raise ScannerError("OSV-Scanner trả result thiếu source.path hoặc packages hợp lệ")
        source_file = source["path"]
        source_file = os.path.realpath(source_file if os.path.isabs(source_file)
                                      else os.path.join(repo_path, source_file))
        try:
            if os.path.commonpath([os.path.realpath(repo_path), source_file]) != os.path.realpath(repo_path):
                raise ScannerError("OSV-Scanner trả đường dẫn nguồn ngoài repository")
        except ValueError as error:
            raise ScannerError("OSV-Scanner trả đường dẫn nguồn ngoài repository") from error
        source_path = os.path.relpath(source_file, repo_path)
        for pkg in packages:
            package = pkg.get("package") if isinstance(pkg, dict) else None
            if not isinstance(package, dict) or not isinstance(package.get("name"), str) or not isinstance(package.get("version"), str):
                raise ScannerError("OSV-Scanner trả package không hợp lệ")
            pkg_name = package["name"]
            pkg_version = package["version"]

            if not pkg.get("vulnerabilities") and not pkg.get("groups"):
                continue

            # Lấy CVSS cao nhất trong các group để quyết định severity
            severity = normalized_scanner_severity("osv-scanner", pkg) or "unknown"

            vuln_ids = [v.get("id", "") for v in pkg.get("vulnerabilities", [])][:3]
            findings.append({
                "tool": "osv-scanner",
                "severity": severity,
                "title": f"{pkg_name}=={pkg_version} dính lỗ hổng {', '.join(vuln_ids)}",
                "file_path": source_path,
                "line_number": _find_dependency_line(source_file, pkg_name, pkg_version),
                "rule_id": vuln_ids[0] if vuln_ids else None,
                "raw": pkg,
            })
    return findings
