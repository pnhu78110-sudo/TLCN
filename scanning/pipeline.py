import json
import os
import shutil
import subprocess
import tempfile
import hashlib
import fnmatch
import ipaddress
import socket
import re
import shlex
import time
import signal
import uuid
from contextvars import ContextVar
import xml.etree.ElementTree as ET
import requests
from urllib.parse import quote_plus, urlparse, urlsplit, urlunsplit, parse_qsl, unquote
from datetime import datetime, timezone, timedelta

from models import ScanRun, ScanToolRun, Finding, FindingStatusLog, Notification, DastEndpointInventory
from repository.code_context import extract_snippet
from core.secrets_store import decrypt_secret
from dast.dast_preflight import probe_docker_urls, probe_openapi_spec
from dast.dast_config import zap_docker_image
from repository.route_inventory import collect_route_candidates
from repository.architecture_analysis import analyze_web_architecture
from repository.runtime_readiness import analyze_runtime_readiness
from dast.dast_runtime import docker_runtime_status, ensure_zap_image_available
from dast.dast_endpoint_inventory import (
    endpoint_inventory_summary, entries_from_discovery, openapi_route_metadata, replace_code_route_entries,
    prune_repeated_scope_base_observations, scope_key as dast_inventory_scope_key,
    refresh_endpoint_seed_safety, upsert_endpoint_entries,
)
from .severity_evidence import normalized_scanner_severity, scanner_evidence_state
from .scan_inventory import ScannerFindings, scanner_evidence, build_inventory, initial_repository_count


# Repository clone
def clone_repo(repo_url: str, token: str = None, commit_hash: str | None = None) -> str:
    """
    Clone the latest branch state or the exact requested Git commit.

    Nếu có token (PAT), chèn vào URL theo chuẩn Git để clone repo private:
        https://<token>@github.com/user/repo.git
    """
    requested_commit = (commit_hash or "").strip().lower()
    if requested_commit and not re.fullmatch(r"[0-9a-f]{40}", requested_commit):
        raise RuntimeError("Commit hash từ webhook không hợp lệ.")
    tmp_dir = tempfile.mkdtemp(prefix="secpipe_scan_")

    clone_url = repo_url
    if token and repo_url.startswith("https://"):
        clone_url = repo_url.replace("https://", f"https://{token}@", 1)

    result = subprocess.run(
        ["git", "clone", "--depth", "1", clone_url, tmp_dir],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120,
    )
    if result.returncode != 0:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        # Không in stderr trực tiếp vì có thể chứa token trong URL lỗi
        raise RuntimeError("Không clone được repo - kiểm tra lại repo_url/token")

    if requested_commit:
        head = subprocess.run(
            ["git", "-C", tmp_dir, "rev-parse", "HEAD"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
        )
        checked_out_commit = head.stdout.strip().lower() if head.returncode == 0 else ""
        if checked_out_commit != requested_commit:
            fetched = subprocess.run(
                ["git", "-C", tmp_dir, "fetch", "--depth", "1", "origin", requested_commit],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120,
            )
            checked_out = subprocess.run(
                ["git", "-C", tmp_dir, "checkout", "--detach", "FETCH_HEAD"],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
            ) if fetched.returncode == 0 else None
            verified = subprocess.run(
                ["git", "-C", tmp_dir, "rev-parse", "HEAD"],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
            ) if checked_out and checked_out.returncode == 0 else None
            checked_out_commit = verified.stdout.strip().lower() if verified and verified.returncode == 0 else ""
        if checked_out_commit != requested_commit:
            shutil.rmtree(tmp_dir, ignore_errors=True)
            raise RuntimeError("Không tải được đúng commit từ webhook; lượt quét không được dùng code mới hơn.")

    return tmp_dir


def cleanup_repo(repo_path: str):
    """Xoá thư mục tạm sau khi quét xong - không giữ code người dùng lâu dài."""
    shutil.rmtree(repo_path, ignore_errors=True)


# Scanner adapters return normalized findings.
class ScannerError(RuntimeError):
    """A scanner could not produce trustworthy JSON output."""


class ScanStopped(Exception):
    """The user requested a stop; the current tool did not produce a report."""


class ScanStopUnconfirmed(ScannerError):
    """The scanner or its process tree could not be confirmed stopped."""


_scan_stop_check = ContextVar("sentriai_scan_stop_check", default=None)


def _run_interruptible(command, *, timeout, env=None, on_stop=None, cwd=None):
    """Run a scanner with cooperative DB-backed stop checks.

    Without a stop context retain subprocess.run compatibility for direct callers.
    on_stop must only return true after the owned Docker container has stopped.
    """
    check = _scan_stop_check.get()
    if check is None:
        return subprocess.run(command, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=timeout, env=env, cwd=cwd), False
    if check():
        raise ScanStopped()
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               text=True, encoding="utf-8", errors="replace", env=env,
                               cwd=cwd, start_new_session=(os.name != "nt"))
    job = _windows_scanner_job(process) if os.name == "nt" and not on_stop else None
    deadline = time.monotonic() + timeout
    stop_attempted = False
    try:
        while True:
            try:
                stdout, stderr = process.communicate(timeout=min(0.75, max(0.01, deadline - time.monotonic())))
                return subprocess.CompletedProcess(command, process.returncode, stdout, stderr), stop_attempted
            except subprocess.TimeoutExpired:
                if time.monotonic() >= deadline:
                    if on_stop:
                        if not on_stop(False):
                            # Do not claim success while the container runs.
                            process.kill()
                            process.communicate()
                            name = command[command.index("--name") + 1] if "--name" in command else "ZAP"
                            raise ScanStopUnconfirmed(
                                f"Docker không xác nhận đã dừng container {name}; container có thể vẫn chạy. "
                                "Kiểm tra Docker Desktop và dừng đúng container này trước khi quét lại.")
                    else:
                        if not _terminate_scanner(process, job):
                            process.kill()
                            process.wait(timeout=5)
                            raise ScanStopUnconfirmed(
                                "Không xác nhận được toàn bộ tiến trình công cụ đã dừng; "
                                "tiến trình con có thể vẫn chạy. Hãy kiểm tra trước khi quét lại.")
                    try:
                        process.communicate(timeout=10)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.communicate()
                    raise subprocess.TimeoutExpired(command, timeout)
                if not stop_attempted and check():
                    if on_stop:
                        # Wait if Docker has not stopped the container.
                        if on_stop(True):
                            stop_attempted = True
                    elif _terminate_scanner(process, job):
                        try:
                            process.communicate(timeout=10)
                        except subprocess.TimeoutExpired:
                            raise ScanStopUnconfirmed(
                                "Không xác nhận được toàn bộ tiến trình công cụ đã dừng; "
                                "tiến trình con có thể vẫn chạy. Hãy kiểm tra trước khi quét lại.")
                        raise ScanStopped()
    finally:
        if process.poll() is None:
            if not on_stop:
                _terminate_scanner(process, job)
            elif on_stop(False):
                try:
                    process.communicate(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.communicate()
            else:
                process.kill()
                process.communicate()
                name = command[command.index("--name") + 1] if "--name" in command else "ZAP"
                raise ScanStopUnconfirmed(
                    f"Docker không xác nhận đã dừng container {name}; container có thể vẫn chạy. "
                    "Kiểm tra Docker Desktop và dừng đúng container này trước khi quét lại.")
        if job is not None:
            import ctypes
            ctypes.windll.kernel32.CloseHandle(ctypes.c_void_p(job))


def _windows_scanner_job(process):
    """Use a Windows job to stop the scanner and its children as one unit."""
    import ctypes
    kernel = ctypes.windll.kernel32
    kernel.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
    kernel.CreateJobObjectW.restype = ctypes.c_void_p
    kernel.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    handle = kernel.CreateJobObjectW(None, None)
    if not handle:
        return None
    if kernel.AssignProcessToJobObject(handle, int(process._handle)):
        return handle
    kernel.CloseHandle(ctypes.c_void_p(handle))
    return None


def _terminate_scanner(process, job=None):
    """Stop only this scanner process tree, never other jobs."""
    try:
        if os.name == "nt":
            if job is not None:
                import ctypes
                if ctypes.windll.kernel32.TerminateJobObject(ctypes.c_void_p(job), 1):
                    return True
            if process.poll() is not None:
                return True
            result = subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"],
                                    capture_output=True, timeout=10)
            return result.returncode == 0
        if process.poll() is not None:
            return True
        os.killpg(process.pid, signal.SIGTERM)
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
        return True
    except (OSError, subprocess.TimeoutExpired):
        return process.poll() is not None


_ZAP_STOP_SNAPSHOT_SCRIPT = r'''import json, sys, urllib.request
key = sys.stdin.read()
base = "http://127.0.0.1:8090"
def call(path):
    request = urllib.request.Request(base + path, headers={"X-ZAP-API-Key": key})
    with urllib.request.urlopen(request, timeout=3) as response:
        return response.read()
for action in ("/JSON/ascan/action/stopAllScans/", "/JSON/spider/action/stopAllScans/",
               "/JSON/ajaxSpider/action/stop/", "/JSON/clientSpider/action/stop/"):
    try:
        call(action)
    except Exception:
        pass
report = json.loads(call("/OTHER/core/other/jsonreport/"))
if not isinstance(report.get("site"), list):
    raise ValueError("ZAP report has no site list")
print(json.dumps(report))
'''


def _stop_zap_container(container_name, api_key, report_path, snapshot=True):
    """Snapshot only our ZAP, then stop only the uniquely named container."""
    if snapshot and api_key:
        try:
            result = subprocess.run(["docker", "exec", "-i", container_name, "python3", "-c", _ZAP_STOP_SNAPSHOT_SCRIPT],
                                    input=api_key, capture_output=True, text=True, encoding="utf-8",
                                    errors="replace", timeout=18)
            if result.returncode == 0:
                report = json.loads(result.stdout)
                if isinstance(report, dict) and isinstance(report.get("site"), list):
                    with open(report_path, "w", encoding="utf-8") as handle:
                        json.dump(report, handle, ensure_ascii=False)
        except (OSError, subprocess.TimeoutExpired, ValueError):
            # Stopping early can leave no report.
            pass
    try:
        result = subprocess.run(["docker", "stop", "--time", "5", container_name],
                                capture_output=True, timeout=15)
        return result.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _bounded_env_int(name: str, default: int, minimum: int, maximum: int) -> int:
    """Read a safe integer tuning value without letting env input break scans."""
    try:
        return max(minimum, min(maximum, int(os.environ.get(name, str(default)))))
    except ValueError:
        return default


def ensure_docker_available() -> None:
    """Prepare Docker Desktop and the pinned ZAP image before DAST work.

    The first run may need to download ZAP. Do that before short HTTP
    preflight jobs so Docker's implicit pull cannot consume their timeout.
    """
    status = docker_runtime_status(force=True, timeout=20)
    if status["state"] != "ready":
        raise ScannerError(status["message"])
    try:
        ensure_zap_image_available(
            zap_docker_image(), timeout=_bounded_env_int("ZAP_IMAGE_PULL_TIMEOUT", 480, 60, 900),
        )
    except RuntimeError as error:
        raise ScannerError(str(error)) from error


def _run_json_command(command: list[str], tool_name: str, timeout: int, *, cwd: str | None = None) -> dict:
    try:
        result, _ = _run_interruptible(command, timeout=timeout, cwd=cwd)
    except FileNotFoundError as error:
        raise ScannerError(f"{tool_name} chưa được cài đặt") from error
    except subprocess.TimeoutExpired as error:
        raise ScannerError(f"{tool_name} timeout sau {timeout} giây") from error

    output = (result.stdout or "").strip()
    if not output:
        diagnostic = _scanner_json_diagnostic(result.stdout, result.stderr)
        code = f" (exit code {result.returncode})" if result.returncode else ""
        suffix = f": {diagnostic}" if diagnostic else ""
        raise ScannerError(f"{tool_name} không tạo dữ liệu JSON{code}{suffix}")

    try:
        return json.loads(output)
    except json.JSONDecodeError as original_error:
        # Accept valid JSON after a harmless tool warning.
        decoder = json.JSONDecoder()
        parsed = None
        for marker in ("{", "["):
            start = output.find(marker)
            if start < 0:
                continue
            try:
                candidate, _ = decoder.raw_decode(output[start:])
            except json.JSONDecodeError:
                continue
            if isinstance(candidate, dict):
                parsed = candidate
                break
        if parsed is not None:
            return parsed

        diagnostic = _scanner_json_diagnostic(result.stdout, result.stderr)
        code = f" (exit code {result.returncode})" if result.returncode else ""
        suffix = f": {diagnostic}" if diagnostic else ""
        raise ScannerError(f"{tool_name} không trả JSON hợp lệ{code}{suffix}") from original_error


def _scanner_json_diagnostic(stdout: str | None, stderr: str | None) -> str:
    """Return a bounded and redacted scanner diagnostic safe enough for the UI.

    JSON parse failures used to discard both streams and left the user with a
    generic message.  Scanner stderr normally identifies the broken file,
    Python syntax error, or incompatible scanner version needed to fix it.
    """
    combined = "\n".join(part for part in (stderr, stdout) if part).strip()
    if not combined:
        return ""
    useful = [
        line.strip() for line in combined.splitlines()
        if any(word in line.lower() for word in (
            "error", "exception", "traceback", "syntax", "invalid", "failed", "warning"))
    ]
    source = " ".join(useful[-8:] or combined.splitlines()[-8:])
    return _redact_scan_diagnostic(source)[:900]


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


DEFAULT_CODE_SCAN_EXCLUDES = "node_modules,dist,build,.git,coverage,.venv,venv"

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


def _split_scan_paths(value: str | None) -> list[str]:
    return [item.strip().replace("\\", "/") for item in re.split(r"[,\n\r]+", value or "") if item.strip()]


def _relative_path_is_excluded(relative_path: str, patterns: list[str] | None) -> bool:
    """Apply a small, transparent subset of configured exclusion semantics.

    The scanners remain authoritative about their own exclusions. This helper
    only prevents a preflight applicability check from treating an explicitly
    excluded source file as evidence that a tool should have run.
    """
    path = relative_path.replace("\\", "/").lstrip("./")
    parts = path.split("/")
    for raw_pattern in patterns or []:
        pattern = str(raw_pattern).replace("\\", "/").strip().strip("/")
        if not pattern:
            continue
        if pattern in parts or fnmatch.fnmatch(path, pattern) or fnmatch.fnmatch(os.path.basename(path), pattern):
            return True
    return False


def _has_scannable_source(repo_path: str, scan_targets: list[str] | None, extensions: frozenset[str],
                          exclude_patterns: list[str] | None = None, filenames: frozenset[str] = frozenset()) -> bool:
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
            if relative == ".." or relative.startswith("../") or _relative_path_is_excluded(relative, exclude_patterns):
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


def resolve_code_scan_scope(repo_path: str, include_value: str | None, exclude_value: str | None) -> tuple[list[str], list[str]]:
    """Resolve Owner-configured, relative scope without allowing path traversal."""
    includes = _split_scan_paths(include_value) or ["."]
    excludes = _split_scan_paths(exclude_value or DEFAULT_CODE_SCAN_EXCLUDES)
    resolved = []
    root = os.path.realpath(repo_path)
    for relative in includes:
        if os.path.isabs(relative) or relative == ".." or relative.startswith("../"):
            raise ScannerError("Thư mục Code Scan phải là đường dẫn tương đối bên trong repository.")
        candidate = os.path.realpath(os.path.join(root, relative))
        if os.path.commonpath([root, candidate]) != root or not os.path.exists(candidate):
            raise ScannerError(f"Không tìm thấy thư mục/file cần quét: {relative}")
        resolved.append(candidate)
    return resolved, excludes


def run_bandit(repo_path: str, scan_targets: list[str] | None = None,
               exclude_patterns: list[str] | None = None) -> list[dict]:
    if not _has_scannable_source(repo_path, scan_targets, _PYTHON_SOURCE_EXTENSIONS, exclude_patterns):
        return _not_applicable(
            "Không có file Python trong phạm vi Code Scan đã chọn sau khi loại trừ. Bandit chỉ phân tích mã Python."
        )
    try:
        command = ["bandit", "-r", *(scan_targets or [repo_path]), "-f", "json"]
        if exclude_patterns:
            command.extend(["-x", ",".join(exclude_patterns)])
        data = _run_json_command(command, "Bandit", 300)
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
                exclude_patterns: list[str] | None = None) -> list[dict]:
    if not _has_scannable_source(repo_path, scan_targets, _SEMGREP_SOURCE_EXTENSIONS,
                                 exclude_patterns, _SEMGREP_SOURCE_FILENAMES):
        return _not_applicable(
            "Không có file mã nguồn hoặc cấu hình thuộc nhóm SentriAI cấu hình cho Semgrep trong phạm vi Code Scan đã chọn."
        )
    command = ["semgrep", "--config=auto", "--json"]
    for pattern in exclude_patterns or []:
        command.append(f"--exclude={pattern}")
    command.extend(scan_targets or [repo_path])
    data = _run_json_command(command, "Semgrep", 300)

    # Semgrep severity is not CVSS.
    results = _scanner_result_list(data, "Semgrep")
    findings = ScannerFindings()
    findings.evidence = scanner_evidence("semgrep", data, repo_path)
    for item in results:
        if not isinstance(item.get("path"), str) or not isinstance(item.get("extra"), dict):
            raise ScannerError("Semgrep trả finding thiếu path hoặc extra hợp lệ")
        rel_path = os.path.relpath(item["path"], repo_path)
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
    """Return whether an OSV manifest belongs to the selected code scope."""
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


def run_osv_scanner(repo_path: str, scan_targets: list[str] | None = None) -> list[dict]:
    """Scan dependency sources, optionally retaining only a changed-file scope.

    OSV itself discovers manifests from the checkout.  For an incremental Code
    Scan, only results whose manifest/lockfile is inside the confirmed changed
    scope are persisted, so a report about a pushed change cannot include an
    unrelated dependency finding from elsewhere in the repository.
    """
    # Run OSV from the clone to avoid Windows path issues.
    try:
        data = _run_json_command(["osv-scanner", "--format", "json", "-r", "."],
                                 "OSV-Scanner", 180, cwd=repo_path)
    except ScannerError as error:
        if "no package sources found" not in str(error).lower():
            raise
        return _not_applicable(
            "Không tìm thấy manifest hoặc lockfile dependency mà OSV-Scanner hỗ trợ; không thể kết luận thư viện an toàn."
        )

    results = _scanner_result_list(data, "OSV-Scanner")
    if scan_targets:
        results = [
            item for item in results
            if isinstance(item, dict) and isinstance(item.get("source"), dict)
            and _source_is_within_scan_targets(item["source"].get("path"), repo_path, scan_targets)
        ]
        if not results:
            # A clean OSV result does not enumerate every inspected manifest,
            # so do not incorrectly call the tool unsupported here.  Keep a
            # completed zero-finding result rather than importing repo-wide
            # dependency findings into this narrow report.
            findings = ScannerFindings()
            findings.evidence = scanner_evidence("osv-scanner", {**data, "results": []}, repo_path)
            return findings
        # Keep the file inventory aligned with the persisted OSV findings.
        data = {**data, "results": results}

    findings = ScannerFindings()
    findings.evidence = scanner_evidence("osv-scanner", data, repo_path)
    for source_entry in results:
        source = source_entry.get("source")
        packages = source_entry.get("packages")
        if not isinstance(source, dict) or not isinstance(source.get("path"), str) or not isinstance(packages, list):
            raise ScannerError("OSV-Scanner trả result thiếu source.path hoặc packages hợp lệ")
        source_file = source["path"]
        source_path = os.path.relpath(source_file, repo_path)
        for pkg in packages:
            package = pkg.get("package") if isinstance(pkg, dict) else None
            if not isinstance(package, dict) or not isinstance(package.get("name"), str) or not isinstance(package.get("version"), str):
                raise ScannerError("OSV-Scanner trả package không hợp lệ")
            pkg_name = package["name"]
            pkg_version = package["version"]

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


def normalize_dast_target(url: str) -> str:
    url = url.strip()
    parsed = urlparse(url)
    try:
        port = parsed.port
    except ValueError as error:
        raise ScannerError("Cổng trong URL DAST không hợp lệ") from error
    if parsed.scheme not in {"http", "https"} or not parsed.netloc or not parsed.hostname or parsed.username or parsed.password:
        raise ScannerError("DAST Target URL phải là http:// hoặc https:// hợp lệ")
    # Map host-only addresses for Docker Desktop.
    if parsed.hostname in {"localhost", "127.0.0.1", "::1", "0.0.0.0"}:
        host = "host.docker.internal" + (f":{port}" if port is not None else "")
        return urlunsplit((parsed.scheme, host, parsed.path, parsed.query, parsed.fragment))
    return url


def validate_dast_target(url: str) -> str:
    """Reject unsafe infrastructure targets unless a local demo explicitly allows them.

    Localhost is intentionally supported for the documented Docker demo.  A
    production deployment should set ``DAST_ALLOW_PRIVATE_TARGETS=0`` so a
    project owner cannot use ZAP as an internal-network scanner.
    """
    normalized = normalize_dast_target(url)
    parsed = urlparse(url.strip())
    hostname = parsed.hostname or ""
    allow_private = os.environ.get("DAST_ALLOW_PRIVATE_TARGETS", "1") == "1"
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        address = None
    if address is None:
        if not allow_private:
            try:
                resolved = {
                    ipaddress.ip_address(item[4][0])
                    for item in socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
                }
            except (OSError, ValueError) as error:
                raise ScannerError("Không phân giải được hostname Target DAST để kiểm tra phạm vi an toàn") from error
            if not resolved or any(not candidate.is_global for candidate in resolved):
                raise ScannerError("Target DAST phân giải tới địa chỉ nội bộ hoặc không định tuyến được; môi trường này chỉ cho phép public target")
        return normalized
    if (address.is_loopback or hostname == "0.0.0.0") and allow_private:
        return normalized
    if address.is_link_local or address.is_multicast or address.is_unspecified or address.is_reserved:
        raise ScannerError("Địa chỉ DAST không hợp lệ hoặc thuộc dải hạ tầng bị chặn")
    if (address.is_private or address.is_loopback or address.is_link_local or
            address.is_multicast or address.is_unspecified or address.is_reserved):
        if not allow_private:
            raise ScannerError("Target DAST nội bộ bị chặn trên môi trường này")
    return normalized


def validate_dast_extra_origin(value):
    """An extra target is explicitly an entire origin, not an arbitrary URL."""
    if not value:
        return None
    parsed = urlsplit(value.strip())
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ScannerError("Origin bổ sung chỉ gồm giao thức, hostname và cổng; không nhập đường dẫn hoặc tham số.")
    return validate_dast_target(value.strip()).rstrip("/")


def _in_any_dast_scope(url, targets):
    return any(_is_dast_url_in_scope(url, target) for target in targets if target)


_DAST_SEED_LIMIT = 80
_DAST_SEED_DANGEROUS_PATH = re.compile(
    r"(?:^|/)(?:logout|log-out|signout|sign-out|delete|remove|reset|disable)(?:[._-][^/]*|/|$)", re.I)
_DAST_SEED_STATIC_PATH = re.compile(
    r"(?:^|/)(?:_+next(?:js)?(?:[._/-]|$)|assets?(?:/|$)|static(?:/|$)|build(?:/|$)|dist(?:/|$))|\.(?:css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot)$",
    re.I,
)


def _safe_dast_seed_url(value, targets):
    """Return a safe, in-scope GET seed URL or ``None``.

    Seeds are only navigation hints from previous observations or static route
    metadata. They deliberately carry no query string, body, header, token or
    write method from an old scan.
    """
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = urlsplit(value)
        if (parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc or
                parsed.username or parsed.password):
            return None
    except ValueError:
        return None
    path = parsed.path or "/"
    # Dynamic route templates are display-only, never seeds.
    decoded_path = unquote(path)
    if any(marker in decoded_path for marker in ("{", "}", "<", ">")):
        return None
    if _DAST_SEED_DANGEROUS_PATH.search(path) or _DAST_SEED_STATIC_PATH.search(decoded_path):
        return None
    normalized = urlunsplit((parsed.scheme.lower(), parsed.netloc, path, "", ""))
    return normalized if _in_any_dast_scope(normalized, targets) else None


def _dast_seed_url_from_inventory_path(origin, stored_path, targets):
    """Build a seed from persisted metadata without duplicating a target base path.

    ZAP discovery stores an absolute HTTP path. With an application mounted at
    ``/Project-Taaza/``, an observed page is therefore stored as
    ``/Project-Taaza/about.php``. Concatenating both values on the next scan
    would wrongly make ``/Project-Taaza/Project-Taaza/about.php``.

    A static route such as ``/api/health`` can still be application-relative,
    so it is placed under the configured base only when it does not already
    begin with that base. Historic duplicate-base artefacts are never replayed.
    """
    if not isinstance(origin, str) or not isinstance(stored_path, str):
        return None
    try:
        origin_parts = urlsplit(origin)
    except ValueError:
        return None
    if (origin_parts.scheme.lower() not in {"http", "https"} or not origin_parts.netloc or
            origin_parts.username or origin_parts.password or not stored_path.startswith("/")):
        return None
    base_path = origin_parts.path.rstrip("/")
    if base_path and (stored_path == base_path + base_path or
                      stored_path.startswith(base_path + base_path + "/")):
        return None
    if base_path and (stored_path == base_path or stored_path.startswith(base_path + "/")):
        resolved_path = stored_path
    else:
        resolved_path = f"{base_path}{stored_path}" if base_path else stored_path
    candidate = urlunsplit((origin_parts.scheme.lower(), origin_parts.netloc, resolved_path, "", ""))
    return _safe_dast_seed_url(candidate, targets)


def _bootstrap_dast_endpoint_inventory(session, project_id, target, extra_origin=None,
                                       repository_generation=1):
    """Import compatible historic evidence once, for projects created pre-inventory.

    This is a bounded migration at first use. Data recorded for another target
    is never imported. Later DAST scans write directly to the inventory; each
    Code Scan replaces static code candidates with its current route list.
    """
    # Repair derived inventory state before use.
    prune_repeated_scope_base_observations(
        session, project_id, target, extra_origin, repository_generation,
    )
    refresh_endpoint_seed_safety(session, project_id, repository_generation)
    has_inventory = bool(
        session.query(DastEndpointInventory.id)
        .filter_by(project_id=project_id, repository_generation=repository_generation).first()
    )
    # Import historic ZAP once; always sync current Code Scan routes.
    if not has_inventory:
        historical = (session.query(ScanRun)
                      .filter(ScanRun.project_id == project_id,
                              ScanRun.repository_generation == repository_generation,
                              ScanRun.scan_scope == "dast",
                              ScanRun.status.in_(["completed", "partial", "stopped"]))
                      .order_by(ScanRun.created_at.asc()).limit(30).all())
        for run in historical:
            try:
                historic_target = validate_dast_target(run.dast_target_snapshot or "")
                compatible = (_is_dast_url_in_scope(historic_target, target) and
                              _is_dast_url_in_scope(target, historic_target))
                discovery = json.loads(run.dast_discovery_json or "{}")
            except (ScannerError, TypeError, ValueError):
                continue
            if compatible:
                upsert_endpoint_entries(
                    session, project_id, entries_from_discovery(discovery, target, extra_origin), run.id,
                    repository_generation)

    code_run = (session.query(ScanRun)
                .filter(ScanRun.project_id == project_id,
                        ScanRun.repository_generation == repository_generation,
                        ScanRun.scan_scope == "code",
                        ScanRun.scan_mode == "full",
                        ScanRun.status.in_(["completed", "partial", "stopped"]))
                .order_by(ScanRun.created_at.desc()).first())
    if code_run:
        try:
            coverage = json.loads(code_run.code_coverage_json or "{}")
            replace_code_route_entries(session, project_id, coverage.get("routes", {}), code_run.id,
                                       repository_generation)
        except (TypeError, ValueError, AttributeError):
            pass
    session.flush()


def _dast_seed_guidance(session, project_id, target, extra_origin=None, repository_generation=1):
    """Build bounded GET seeds from a safe, project-level endpoint inventory.

    Inventory records are hints, not a ZAP session resume or proof of Active
    Scan. Every run still creates a fresh ZAP session, authenticates again and
    performs a crawler pass to discover new URLs.
    """
    _bootstrap_dast_endpoint_inventory(session, project_id, target, extra_origin, repository_generation)
    discarded_malformed = prune_repeated_scope_base_observations(
        session, project_id, target, extra_origin, repository_generation,
    )
    metadata = {
        "version": 3, "limit": _DAST_SEED_LIMIT, "previous_dast_run_id": None,
        "code_run_id": None, "from_previous_dast": 0, "from_code_routes": 0,
        "from_previous_discovered_urls": 0, "from_sast_priority_routes": 0,
        "from_unobserved_catalogue": 0, "from_observed_inventory": 0,
        "skipped_dynamic_code_routes": 0, "from_endpoint_inventory": 0,
        "discarded_malformed_inventory_paths": discarded_malformed,
        "inventory_total": 0, "inventory_observed_by_zap": 0,
        "inventory_code_routes": 0, "inventory_not_observed_before": 0,
        "inventory_needs_manual_input_before": 0, "architecture_classification": None,
        "architecture_confidence": None, "architecture_client_spider_hint": False,
        # Safe, path-only snapshot of the exact routes used for this run.
        "seed_routes": [],
        "note": "Chỉ dùng GET không query/body từ endpoint inventory; không khôi phục phiên hoặc token ZAP cũ.",
    }
    latest_code = (session.query(ScanRun)
                   .filter(ScanRun.project_id == project_id,
                           ScanRun.repository_generation == repository_generation,
                           ScanRun.scan_scope == "code",
                           ScanRun.scan_mode == "full",
                           ScanRun.status.in_(["completed", "partial", "stopped"]))
                   .order_by(ScanRun.created_at.desc()).first())
    priority_routes = set()
    if latest_code:
        try:
            coverage = json.loads(latest_code.code_coverage_json or "{}")
            route_catalog = coverage.get("routes", {})
            routes = route_catalog.get("items", []) if isinstance(route_catalog, dict) else []
            architecture = coverage.get("architecture", {})
            metadata["code_run_id"] = latest_code.id
            if isinstance(architecture, dict) and architecture.get("classification") in {
                "traditional_mpa", "spa", "full_stack_hybrid", "spa_separate_backend",
                "api_service_or_unknown", "unknown",
            }:
                metadata["architecture_classification"] = architecture["classification"]
                metadata["architecture_confidence"] = architecture.get("confidence")
                metadata["architecture_client_spider_hint"] = bool(architecture.get("client_spider_hint"))
            finding_files = {finding.file_path.replace("\\", "/") for finding in latest_code.findings
                             if scanner_evidence_state(finding)["severity_consistent"]
                             if finding.file_path and finding.tool in {"bandit", "semgrep"}}
            for route in routes if isinstance(routes, list) else []:
                if not isinstance(route, dict):
                    continue
                method, path = str(route.get("method") or "").upper(), route.get("path")
                if isinstance(path, str) and route.get("file") in finding_files:
                    priority_routes.add((method, path))
                if re.search(r"[:{}<>*]", str(path or "")):
                    metadata["skipped_dynamic_code_routes"] += 1
        except (TypeError, ValueError, AttributeError):
            pass

    target_key, extra_key = dast_inventory_scope_key(target), dast_inventory_scope_key(extra_origin)
    records = (session.query(DastEndpointInventory)
               .filter_by(project_id=project_id, repository_generation=repository_generation).all())
    applicable = []
    for record in records:
        origin = None
        if record.origin_scope == "target" and record.target_key == target_key:
            origin = target
        elif record.origin_scope == "extra" and extra_origin and record.target_key == extra_key:
            origin = extra_origin
        elif record.origin_scope == "auto":
            origin = extra_origin if extra_origin and re.match(r"^/api(?:/|$)", record.path, re.I) else target
        if origin and record.method == "GET" and record.seed_eligible:
            applicable.append((record, origin))

    def _seed_priority(item):
        record, _origin = item
        # Prefer unseen safe GET routes before prior observations.
        unseen_catalogue = bool(
            (record.source_code or record.source_openapi) and not record.observed_by_zap
        )
        return (
            0 if unseen_catalogue else 1,
            0 if (record.method, record.path) in priority_routes else 1,
            0 if record.source_dast else 1,
            record.path, record.method,
        )

    applicable.sort(key=_seed_priority)
    ordered, added_urls = [], set()
    for record, origin in applicable:
        if len(ordered) >= _DAST_SEED_LIMIT:
            break
        safe = _dast_seed_url_from_inventory_path(origin, record.path, (target, extra_origin))
        if not safe or safe in added_urls:
            continue
        ordered.append(safe)
        added_urls.add(safe)
        metadata["from_endpoint_inventory"] += 1
        if (record.source_code or record.source_openapi) and not record.observed_by_zap:
            metadata["from_unobserved_catalogue"] += 1
        elif record.observed_by_zap:
            metadata["from_observed_inventory"] += 1
        if record.source_dast:
            if record.source_site_tree:
                metadata["from_previous_discovered_urls"] += 1
            else:
                metadata["from_previous_dast"] += 1
            metadata["previous_dast_run_id"] = max(
                metadata["previous_dast_run_id"] or 0, record.last_seen_run_id or 0) or None
        if record.source_code:
            metadata["from_code_routes"] += 1
            if (record.method, record.path) in priority_routes:
                metadata["from_sast_priority_routes"] += 1
        sources = []
        if record.source_code:
            sources.append("Route Code Scan")
        if record.source_openapi:
            sources.append("OpenAPI")
        if record.source_dast:
            sources.append("DAST trước")
        metadata["seed_routes"].append({
            "method": record.method,
            "path": record.path,
            "origin_scope": record.origin_scope,
            "sources": sources or ["Inventory"],
            "sast_priority": (record.method, record.path) in priority_routes,
            "observed_by_zap": bool(record.observed_by_zap),
        })

    summary = endpoint_inventory_summary(session, project_id, repository_generation)
    metadata["inventory_total"] = summary["total"]
    metadata["inventory_observed_by_zap"] = summary["observed_by_zap"]
    metadata["inventory_code_routes"] = summary["from_code"]
    metadata["inventory_not_observed_before"] = summary["not_observed"]
    metadata["inventory_needs_manual_input_before"] = summary["needs_manual_input"]
    metadata["total"] = len(ordered)
    return {"urls": ordered, "metadata": metadata}


def run_dast_preflight(target_url, api_definition_url=None, auth=None, extra_origin=None):
    """Check explicitly supplied URLs only; do not guess paths or follow redirects."""
    ensure_docker_available()
    urls = {"target": validate_dast_target(target_url)}
    extra = validate_dast_extra_origin(extra_origin)
    if extra:
        urls["extra_origin"] = extra
    if api_definition_url:
        urls["openapi"] = validate_dast_target(api_definition_url)
        if not _is_dast_url_in_scope(urls["openapi"], urls["target"]):
            raise ScannerError("URL OpenAPI phải nằm trong phạm vi target DAST.")
    if auth and auth.get("login_url"):
        urls["login"] = validate_dast_target(auth["login_url"])
    if auth and auth.get("verify_url"):
        verify_url = validate_dast_target(auth["verify_url"])
        if not _in_any_dast_scope(verify_url, (urls["target"], extra)):
            raise ScannerError("URL kiểm tra đăng nhập phải cùng phạm vi target DAST.")
        urls["auth_check"] = verify_url
    try:
        checks = probe_docker_urls(urls)
    except (RuntimeError, subprocess.TimeoutExpired, OSError) as error:
        detail = str(error).strip()
        message = "Không thể kiểm tra kết nối trong Docker/ZAP. Kiểm tra ứng dụng và mạng Docker."
        raise ScannerError(f"{message} {detail}" if detail else message) from error
    # Reaching the login page does not prove authentication.
    auth_check_parts = urlsplit(urls.get("auth_check", ""))
    auth_check_snapshot = (urlunsplit((auth_check_parts.scheme, auth_check_parts.netloc,
                                      auth_check_parts.path, "", "")) if urls.get("auth_check") else None)
    result = {"checks": checks, "auth_status": "unverified" if auth else "not_configured",
              "auth_mode": auth.get("mode") if auth else "none",
              "auth_verify_url": auth_check_snapshot}
    check = checks.get("auth_check", {})
    if auth and (check.get("http_status") in (401, 403) or check.get("redirect_to_login")):
        login = checks.get("login", {})
        if checks["target"].get("reachable") and login.get("reachable"):
            verifier = {"browser": _verify_browser_login, "form": _verify_form_login,
                        "api_jwt": _verify_api_login,
                        "oauth2_password": _verify_api_login}.get(auth.get("mode"))
            verify_auth = dict(auth, extra_origin=extra)
            verification = verifier(urls["target"], urls["login"], urls["auth_check"], verify_auth) if verifier else False
            verified = verification.get("verified", False) if isinstance(verification, dict) else bool(verification)
            if isinstance(verification, dict):
                result["auth_diagnostic"] = verification
            elif not verified:
                result["auth_diagnostic"] = {"reason": "verification_unavailable"}
            if verified:
                result["auth_status"] = "preflight_verified"
        else:
            result["auth_diagnostic"] = {"reason": "target_or_login_unreachable"}
    elif auth:
        if not check.get("reachable"):
            reason = "anonymous_check_unreachable"
        elif isinstance(check.get("http_status"), int) and 200 <= check["http_status"] < 300:
            reason = "anonymous_check_not_protected"
        else:
            reason = "anonymous_check_unexpected"
        result["auth_diagnostic"] = {"reason": reason}
    return result


# Fast scans may reuse a recent compatible preflight.
_FAST_PREFLIGHT_REUSE_SECONDS = 30 * 60


def _reusable_fast_preflight(session, project_id, target_url, api_definition_url, auth, extra_origin):
    """Return a compatible recent, successful preflight and source run id.

    This is a performance cache, not an authentication cache. It accepts no
    failed/unverified preflight and only applies to the same target, optional
    API URL, login mode/verify URL and authorized extra origin. The new ZAP
    session still logs in and performs its own verify request before Active.
    """
    try:
        target = validate_dast_target(target_url)
        api_url = validate_dast_target(api_definition_url) if api_definition_url else None
        extra = validate_dast_extra_origin(extra_origin)
        auth_mode = auth.get("mode") if auth else "none"
        verify_url = validate_dast_target(auth["verify_url"]) if auth and auth.get("verify_url") else None
    except (ScannerError, KeyError, TypeError):
        return None

    required_checks = ["target"]
    if extra:
        required_checks.append("extra_origin")
    if api_url:
        required_checks.append("openapi")
    if auth and auth.get("login_url"):
        required_checks.append("login")
    if verify_url:
        required_checks.append("auth_check")

    now = datetime.now(timezone.utc)
    # Compare Docker-reachable forms of stored targets.
    candidates = (session.query(ScanRun)
                  .filter(ScanRun.project_id == project_id, ScanRun.scan_scope == "dast",
                          ScanRun.status == "completed")
                  .order_by(ScanRun.finished_at.desc()).limit(12).all())
    for candidate in candidates:
        finished = candidate.finished_at
        if not finished:
            continue
        if finished.tzinfo is None:
            finished = finished.replace(tzinfo=timezone.utc)
        age = (now - finished).total_seconds()
        if age < 0 or age > _FAST_PREFLIGHT_REUSE_SECONDS:
            continue
        try:
            candidate_target = validate_dast_target(candidate.dast_target_snapshot or "")
            candidate_api_url = (validate_dast_target(candidate.dast_api_definition_url)
                                 if candidate.dast_api_definition_url else None)
        except ScannerError:
            continue
        if candidate_target != target or candidate_api_url != api_url:
            continue
        try:
            preflight = json.loads(candidate.dast_preflight_json or "{}")
            discovery = json.loads(candidate.dast_discovery_json or "{}")
        except (TypeError, ValueError):
            continue
        if not isinstance(preflight, dict) or preflight.get("auth_mode") != auth_mode:
            continue
        if preflight.get("auth_verify_url") != verify_url:
            continue
        checks = preflight.get("checks")
        if not isinstance(checks, dict) or any(not checks.get(name, {}).get("reachable") for name in required_checks):
            continue
        if auth and preflight.get("auth_status") != "preflight_verified":
            continue
        if extra:
            origins = discovery.get("origins") if isinstance(discovery, dict) else None
            seen_origins = {item.get("origin") for item in origins if isinstance(item, dict)} if isinstance(origins, list) else set()
            extra_parts = urlsplit(extra)
            extra_normalized = urlunsplit((extra_parts.scheme, extra_parts.netloc, "", "", ""))
            if extra_normalized not in seen_origins:
                continue
        return preflight, candidate.id
    return None


def _dast_scope_regex(target_url: str) -> str:
    """Return a strict ZAP include regex for the configured web target.

    A web page frequently references Google, social-login, payment, CDN and
    analytics URLs.  They are not part of the project owner’s authorization,
    so a Web DAST scan must stay on the exact scheme/host/port and optional
    base path selected by the owner.
    """
    parsed = urlparse(target_url)
    base_path = parsed.path.rstrip("/")
    origin_and_path = f"{parsed.scheme}://{parsed.netloc}{base_path}"
    return rf"^{re.escape(origin_and_path)}(?:/.*|\?.*)?$"


def _is_dast_url_in_scope(url: str, target_url: str) -> bool:
    """Defence-in-depth filter for Web findings returned by ZAP reports."""
    candidate = urlparse(url)
    target = urlparse(target_url)
    if candidate.scheme.lower() != target.scheme.lower():
        return False
    if (candidate.hostname or "").lower() != (target.hostname or "").lower():
        return False

    def effective_port(parsed):
        if parsed.port:
            return parsed.port
        return 443 if parsed.scheme.lower() == "https" else 80

    if effective_port(candidate) != effective_port(target):
        return False
    target_path = target.path.rstrip("/")
    candidate_path = candidate.path or "/"
    return (not target_path or candidate_path == target_path or
            candidate_path.startswith(f"{target_path}/"))


def _prepare_form_auth_for_zap(target_url: str, auth: dict) -> dict:
    """Validate and normalize a form-login URL for the ZAP Docker container.

    SentriAI itself runs on the host machine while ZAP runs in Docker.  Thus a
    user-friendly ``http://localhost:8001/...`` login URL must be rewritten to
    ``host.docker.internal`` before it is placed in the temporary ZAP context.
    Limiting it to the scan target's origin also prevents a saved test account
    from being posted to an unrelated URL by mistake.
    """
    login_url = auth.get("login_url")
    if not isinstance(login_url, str) or not login_url.strip():
        raise ScannerError("Form POST cần Login URL")
    normalized_login = validate_dast_target(login_url)
    if not _is_dast_url_in_scope(normalized_login, target_url):
        raise ScannerError(
            "Login URL Form POST phải cùng domain, port và phạm vi với Target DAST"
        )
    prepared = dict(auth)
    prepared["login_url"] = normalized_login
    return prepared


_DAST_FORM_FIELD_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\-\[\]]{0,99}$")
_DAST_FORM_EXTRA_FIELDS_MAX = 12
_DAST_FORM_EXTRA_VALUE_MAX = 512


def parse_dast_form_extra_fields(raw: str | None) -> list[tuple[str, str]]:
    """Parse bounded ``name=value`` lines for a conventional HTML form.

    Some server-rendered applications gate a login handler on a named submit
    button (for example PHP ``isset($_POST['login'])``).  ZAP does not click
    that button, so the form body needs a literal additional parameter.  This
    parser is deliberately data-only: no template expansion, shell syntax or
    URL is accepted.  Values must not be credentials or other secrets.
    """
    if raw is None or raw == "":
        return []
    if not isinstance(raw, str) or len(raw) > 4096:
        raise ScannerError("Form fields phụ quá dài hoặc không hợp lệ.")
    fields: list[tuple[str, str]] = []
    seen: set[str] = set()
    for line_number, line in enumerate(raw.splitlines(), start=1):
        if not line.strip():
            continue
        if "=" not in line:
            raise ScannerError(f"Form field phụ dòng {line_number} phải theo dạng tên=giá trị.")
        name, value = line.split("=", 1)
        name = name.strip()
        if not _DAST_FORM_FIELD_NAME.fullmatch(name):
            raise ScannerError(f"Tên Form field phụ ở dòng {line_number} không hợp lệ.")
        if name in seen:
            raise ScannerError(f"Form field phụ '{name}' bị lặp.")
        if len(value) > _DAST_FORM_EXTRA_VALUE_MAX or "\x00" in value:
            raise ScannerError(f"Giá trị Form field phụ ở dòng {line_number} không hợp lệ.")
        seen.add(name)
        fields.append((name, value))
        if len(fields) > _DAST_FORM_EXTRA_FIELDS_MAX:
            raise ScannerError(f"Chỉ cho phép tối đa {_DAST_FORM_EXTRA_FIELDS_MAX} Form field phụ.")
    return fields


def _dast_form_login_body(auth: dict, *, context_style: bool) -> str:
    """Build the short-lived ZAP body without retaining account material."""
    user_field = (auth.get("username_field") or "email").strip()
    password_field = (auth.get("password_field") or "password").strip()
    csrf_field = (auth.get("csrf_field") or "").strip()
    if not _DAST_FORM_FIELD_NAME.fullmatch(user_field) or not _DAST_FORM_FIELD_NAME.fullmatch(password_field):
        raise ScannerError("Tên username/password field Form POST không hợp lệ.")
    if csrf_field and not _DAST_FORM_FIELD_NAME.fullmatch(csrf_field):
        raise ScannerError("Tên CSRF field Form POST không hợp lệ.")
    extras = parse_dast_form_extra_fields(auth.get("extra_fields"))
    reserved = {user_field, password_field}
    if csrf_field:
        reserved.add(csrf_field)
    duplicate = next((name for name, _value in extras if name in reserved), None)
    if duplicate:
        raise ScannerError(f"Form field phụ '{duplicate}' trùng với field đăng nhập hoặc CSRF.")
    user_value = "%7B%25username%25%7D" if context_style else "{%username%}"
    password_value = "%7B%25password%25%7D" if context_style else "{%password%}"
    body = f"{quote_plus(user_field)}={user_value}&{quote_plus(password_field)}={password_value}"
    if csrf_field:
        body += f"&{quote_plus(csrf_field)}=sentriai-csrf-placeholder"
    for name, value in extras:
        body += f"&{quote_plus(name)}={quote_plus(value)}"
    return body


def _write_zap_scope_context(directory: str, target_url: str) -> str:
    """Create a temporary, strict same-origin ZAP context for a Web scan."""
    root = ET.Element("configuration")
    context = ET.SubElement(root, "context")
    ET.SubElement(context, "name").text = "SentriAI Web scope"
    ET.SubElement(context, "desc").text = "Temporary same-origin scope generated by SentriAI"
    ET.SubElement(context, "inscope").text = "true"
    ET.SubElement(context, "incregexes").text = _dast_scope_regex(target_url)
    context_path = os.path.join(directory, "scope.context")
    ET.ElementTree(root).write(context_path, encoding="utf-8", xml_declaration=True)
    return context_path


def _write_zap_form_auth_context(directory: str, target_url: str, auth: dict) -> str:
    """Create a minimal ZAP context for a conventional form-login test account.

    Credentials only exist in this temporary file mounted into the ZAP
    container and are removed when the scan ends.  This intentionally supports
    form authentication only; OAuth/SSO and custom multi-step logins need a
    dedicated automation plan rather than guessed requests.
    """
    login_url = auth["login_url"]
    # Include CSRF and safe literal form fields for ZAP.
    request_data = _dast_form_login_body(auth, context_style=True)
    root = ET.Element("context")
    ET.SubElement(root, "name").text = "SentriAI authenticated DAST"
    ET.SubElement(root, "desc").text = "Temporary context generated by SentriAI"
    ET.SubElement(root, "inscope").text = "true"
    include = ET.SubElement(root, "includeRegexs")
    ET.SubElement(include, "regex").text = _dast_scope_regex(target_url)
    ET.SubElement(root, "excludeRegexs")
    authentication = ET.SubElement(root, "authentication")
    ET.SubElement(authentication, "method").text = "formBasedAuthentication"
    parameters = ET.SubElement(authentication, "parameters")
    ET.SubElement(parameters, "param").text = (
        f"loginPageUrl={login_url}&loginRequestUrl={login_url}&loginRequestData={request_data}"
    )
    ET.SubElement(authentication, "verificationMethod").text = "response"
    verification = ET.SubElement(authentication, "verificationRegex")
    verification.text = ".*"
    users = ET.SubElement(root, "users")
    user = ET.SubElement(users, "user")
    ET.SubElement(user, "name").text = "sentriai-test-user"
    ET.SubElement(user, "enabled").text = "true"
    credentials = ET.SubElement(user, "credentials")
    ET.SubElement(credentials, "cred").text = (
        f"username={auth['username']}&password={auth['password']}"
    )
    context_path = os.path.join(directory, "auth.context")
    ET.ElementTree(root).write(context_path, encoding="utf-8", xml_declaration=True)
    return context_path


def _json_value_at_path(payload: object, path: str) -> str:
    """Read a token from a dotted JSON path without exposing response data."""
    current = payload
    for part in path.split("."):
        if not part or not isinstance(current, dict) or part not in current:
            raise ScannerError("API login khÃ´ng tráº£ vá» token theo Token JSON path Ä‘Ã£ cáº¥u hÃ¬nh")
        current = current[part]
    if not isinstance(current, str) or not current.strip():
        raise ScannerError("Token tá»« API login khÃ´ng há»£p lá»‡")
    return current.strip()


def _get_api_auth_header(auth: dict) -> tuple[str, str]:
    """Authenticate with a token API and return a header for ZAP's replacer.

    The credential values are intentionally never persisted or written to scan
    diagnostics.  The request occurs in the worker process, then the token is
    only passed to the short-lived ZAP container command.

    ``api_jwt`` posts JSON credentials. ``oauth2_password`` implements only
    the OAuth 2.0 Resource Owner Password Credentials token exchange: it posts
    ``application/x-www-form-urlencoded`` with ``grant_type=password`` and
    reads a token from JSON. Redirect OAuth, SSO, MFA and external identity
    providers intentionally remain outside this automatic flow.
    """
    mode = auth.get("mode", "api_jwt")
    credentials = {
        auth["username_field"]: auth["username"],
        auth["password_field"]: auth["password"],
    }
    request_kwargs = {"timeout": 20, "allow_redirects": False}
    if mode == "oauth2_password":
        request_kwargs["data"] = {"grant_type": "password", **credentials}
        request_kwargs["headers"] = {"Accept": "application/json"}
    else:
        request_kwargs["json"] = credentials
    try:
        response = requests.post(auth["login_url"], **request_kwargs)
    except requests.RequestException as error:
        raise ScannerError("Không kết nối được Login API; kiểm tra URL, ứng dụng đích và mạng") from error
    if response.status_code in {401, 403}:
        raise ScannerError(
            f"Login API từ chối test account (HTTP {response.status_code}); "
            "hãy kiểm tra hoặc tạo lại email/mật khẩu test account"
        )
    try:
        response.raise_for_status()
    except requests.RequestException as error:
        raise ScannerError(f"Login API trả lỗi HTTP {response.status_code}; kiểm tra endpoint hoặc payload") from error
    try:
        payload = response.json()
    except ValueError as error:
        raise ScannerError("Login API không trả JSON; kiểm tra lại API endpoint thay vì URL trang đăng nhập") from error
    token = _json_value_at_path(payload, auth["token_path"])
    return auth["header_name"], f"{auth['header_prefix']}{token}"


def _zap_header_replacer_config(header_name: str, header_value: str, target_url: str) -> list[str]:
    """Build ZAP Replacer settings to inject an API/JWT header into requests."""
    # ZAP receives these options through one argv value.
    return [
        "-config replacer.full_list(0).description=SentriAI_API_Auth",
        "-config replacer.full_list(0).enabled=true",
        f"-config replacer.full_list(0).url={_dast_scope_regex(target_url)}",
        "-config replacer.full_list(0).matchtype=REQ_HEADER",
        f"-config replacer.full_list(0).matchstr={header_name}",
        "-config replacer.full_list(0).regex=false",
        f"-config replacer.full_list(0).replacement={header_value}",
    ]


def _write_zap_replacer_config(directory: str, header_name: str, header_value: str, target_url: str) -> str:
    """Keep the token out of Docker/ZAP command arguments in a temporary file."""
    path = os.path.join(directory, "auth-replacer.properties")
    lines = []
    for item in _zap_header_replacer_config(header_name, header_value, target_url):
        key, value = item.removeprefix("-config ").split("=", 1)
        # Encode unsafe Java-property characters.
        value = value.replace("\\", "\\\\").replace("\r", "\\r").replace("\n", "\\n")
        lines.append(f"{key}={value}")
    with open(path, "w", encoding="utf-8") as config_file:
        config_file.write("\n".join(lines) + "\n")
    return path


def _redact_scan_diagnostic(value: str) -> str:
    """Remove JWT-shaped values before a scanner diagnostic reaches SQLite/UI."""
    value = re.sub(r"eyJ[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+){2}", "[REDACTED_JWT]", value)
    # Never retain tokens, cookies, or header values.
    value = re.sub(r"(?im)^(\s*(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key)\s*:)\s*[^\r\n]*",
                   r"\1 [REDACTED]", value)
    value = re.sub(r"(?i)([?&](?:token|access_token|refresh_token|api_key|apikey|password)=)[^&\s\"'<>]*",
                   r"\1[REDACTED]", value)
    value = re.sub(r'(?i)("(?:token|access_?token|refresh_?token|password|api_?key)"\s*:\s*")'
                   r'(?:[^"\\]|\\.)*(")', r'\1[REDACTED]\2', value)
    return value


def summarize_dast_failure(error) -> str:
    """Turn unstable ZAP/Docker output into one stable, actionable category.

    The full Automation Framework output is noisy and can include environment
    details. The UI stores this bounded explanation instead; detailed scan
    evidence remains separate from an execution failure.
    """
    detail = _redact_scan_diagnostic(str(error or ""))
    normalized = " ".join(detail.casefold().split())
    if any(marker in normalized for marker in (
        "docker desktop", "docker engine", "docker daemon", "docker cli", "linux containers",
        "zap image", "image pull", "could not find docker",
    )):
        return "Docker chưa sẵn sàng — mở Docker Desktop ở Linux containers, kiểm tra ZAP image rồi bấm Kiểm tra sẵn sàng DAST."
    if any(marker in normalized for marker in (
        "chưa xác minh được đăng nhập", "đăng nhập", "login", "auth_check", "authentication",
        "token json", "url kiểm tra",
    )):
        return "Chưa xác minh được đăng nhập/URL kiểm tra — kiểm tra Login URL, URL GET bảo vệ và test account rồi chạy Kiểm tra sẵn sàng DAST."
    if any(marker in normalized for marker in (
        "openapi", "swagger", "api definition", "api file", "unsupported_version",
    )):
        return "OpenAPI không hợp lệ hoặc chưa hỗ trợ — dùng JSON Swagger 2.0 hoặc OpenAPI 3.0.x/3.1.x trong cùng phạm vi target."
    if any(marker in normalized for marker in (
        "timeout", "timed out", "hết thời gian", "time limit",
    )):
        return "ZAP hết thời gian hoặc target phản hồi quá chậm — giảm phạm vi/chọn chế độ ngắn hơn, hoặc kiểm tra lại ứng dụng."
    if any(marker in normalized for marker in (
        "stopped", "dừng", "cancelled", "cancelling", "hủy",
    )):
        return "Lượt ZAP đã bị dừng hoặc hủy — kết quả chỉ phản ánh phần đã hoàn tất; hãy quét lại nếu cần kết quả đầy đủ."
    if any(marker in normalized for marker in (
        "automation", "client spider", "ajax spider", "json report", "report.json", "doctype", "xml",
    )):
        return "ZAP Client Spider/Automation không hoàn tất — xem lại Target trả HTTP 200, cấu hình crawler và ZAP image rồi kiểm tra sẵn sàng lại."
    if any(marker in normalized for marker in (
        "không kết nối", "connection refused", "error accessing url", "status code returned",
        "name or service not known", "no route to host", "target",
    )):
        return "Docker/ZAP không kết nối được target — kiểm tra ứng dụng đang chạy, đúng cổng/URL và dùng Kiểm tra sẵn sàng DAST từ Docker."
    return "ZAP không hoàn tất — chạy Kiểm tra sẵn sàng DAST để phân loại Docker, target, đăng nhập hoặc OpenAPI trước khi quét lại."


def _redact_dast_payload(value, secrets):
    """Redact string values before JSON encoding, without corrupting JSON."""
    if isinstance(value, dict):
        sensitive_keys = {"authorization", "proxy-authorization", "cookie", "set-cookie",
                          "x-api-key", "access_token", "accesstoken", "refresh_token",
                          "refreshtoken", "token", "api_key", "apikey", "password", "passwd"}
        return {key: ("[REDACTED]" if str(key).lower() in sensitive_keys else
                      _redact_dast_payload(item, secrets)) for key, item in value.items()}
    if isinstance(value, list):
        return [_redact_dast_payload(item, secrets) for item in value]
    if isinstance(value, str):
        value = _redact_scan_diagnostic(value)
        for secret in secrets:
            if secret:
                value = value.replace(secret, "[REDACTED]")
    return value


DAST_ACTIVE_PRESETS = {
    # Budgets bound scan phases, not total wall time.
    "demo": {"spider_minutes": 1, "active_minutes": 1, "ajax": False},
    "fast": {"spider_minutes": 1, "active_minutes": 2, "ajax": False},
    "balanced": {"spider_minutes": 1, "active_minutes": 4, "ajax": False},
    "deep": {"spider_minutes": 3, "active_minutes": 8, "ajax": True},
}


def _write_client_spider_plan(directory: str, target: str, spider_minutes: int,
                               active_minutes: int, browser_login_url: str | None = None,
                               extra_origin: str | None = None) -> str:
    """Create a JSON-formatted YAML Automation Framework plan.

    JSON is valid YAML, avoids an extra PyYAML dependency, and lets ZAP's
    Client Spider discover JavaScript routes before the bounded Active Scan.
    """
    plan = {
        "env": {
            "contexts": [{"name": "SentriAI", "urls": [target],
                          "includePaths": [_dast_scope_regex(target)],
                          # Block unsafe browser navigation defensively.
                          "excludePaths": [r"(?i).*/(?:logout|log-out|signout|sign-out|delete|remove|reset|disable)(?:/.*|[._-][^/?#]*|[?#].*)?$"]}],
            "parameters": {"failOnError": True, "failOnWarning": False,
                           "progressToStdout": True},
        },
        "jobs": [
            {"type": "spider", "parameters": {"context": "SentriAI", "url": target,
                                                  "maxDuration": spider_minutes}},
            {"type": "spiderClient", "parameters": {"context": "SentriAI", "url": target,
                                                        "maxDuration": spider_minutes,
                                                        "maxCrawlDepth": 5, "maxChildren": 20,
                                                        "browserId": "firefox-headless",
                                                        "numberOfBrowsers": 1}},
            # Capture observed request URLs before Active Scan adds payloads.
            {"type": "export", "parameters": {"context": "SentriAI", "type": "url",
                                                 "source": "all", "fileName": "/zap/wrk/discovered-urls.txt"}},
            # Persist only sanitized HAR method/path summaries.
            {"type": "export", "parameters": {"context": "SentriAI", "type": "har",
                                                 "source": "all", "fileName": "/zap/wrk/discovered-messages.har"}},
            {"type": "passiveScan-wait", "parameters": {}},
            {"type": "activeScan", "parameters": {"context": "SentriAI", "url": target,
                                                       "maxRuleDurationInMins": 1,
                                                       "maxScanDurationInMins": active_minutes,
                                                       "defaultStrength": "Medium",
                                                       "defaultThreshold": "Medium"}},
            {"type": "report", "parameters": {"template": "traditional-json",
                                                   "reportDir": "/zap/wrk", "reportFile": "report.json",
                                                   "displayReport": False}},
        ],
    }
    if extra_origin:
        context = plan["env"]["contexts"][0]
        # Include extra API origin without spidering its root.
        context["includePaths"].append(_dast_scope_regex(extra_origin))
        # One context has one shared time budget.
        next(job for job in plan["jobs"] if job["type"] == "activeScan")["parameters"].pop("url", None)
    if browser_login_url:
        context = plan["env"]["contexts"][0]
        context["authentication"] = {"method": "browser", "parameters": {
            "loginPageUrl": browser_login_url, "browserId": "firefox-headless"},
            "verification": {"method": "autodetect"}}
        context["sessionManagement"] = {"method": "autodetect"}
        context["users"] = [{"name": "sentriai-test-user", "credentials": {
            "username": "${SENTRIAI_DAST_USERNAME}", "password": "${SENTRIAI_DAST_PASSWORD}"}}]
        for job in plan["jobs"]:
            if job["type"] in {"spider", "spiderClient", "activeScan"}:
                job["parameters"]["user"] = "sentriai-test-user"
    plan_path = os.path.join(directory, "automation-plan.json")
    with open(plan_path, "w", encoding="utf-8") as plan_file:
        json.dump(plan, plan_file, ensure_ascii=False, indent=2)
    return plan_path


def _restrict_browser_authorization_to_verify_origin(plan, target, extra_origin, verify_url):
    """Prevent ZAP's auto-detected header session leaking to other origins.

    This deliberately limits Authorization to the verification URL's origin.
    Cookie and unusual auth schemes still
    need app-specific evaluation; never treat this as universal isolation.
    """
    if not extra_origin or not verify_url or not _in_any_dast_scope(verify_url, (target, extra_origin)):
        return
    parts = urlsplit(verify_url)
    verify_origin = urlunsplit((parts.scheme, parts.netloc, "", "", ""))
    allowed = _dast_scope_regex(verify_origin)
    plan["jobs"].insert(0, {"type": "replacer", "rules": [{
        "description": "SentriAI remove Authorization outside verification origin",
        "url": f"^(?!{allowed}).*", "matchType": "req_header", "matchString": "Authorization",
        "matchRegex": False, "replacementString": ""}]})


def _ensure_zap_ajax_spider(image):
    """Fail closed: ZAP otherwise silently substitutes Client Spider for AJAX."""
    try:
        result = subprocess.run(["docker", "run", "--rm", image, "zap.sh", "-cmd", "-addonlist"],
                                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=90)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ScannerError("Không kiểm tra được add-on AJAX Spider của ZAP; đã dừng quét để tránh dùng crawler khác.") from error
    if result.returncode or not re.search(r"(?im)^.*\tspiderAjax\t", result.stdout):
        raise ScannerError("ZAP image chưa có AJAX Spider; đã dừng quét vì không thể bảo đảm cấu hình chỉ nhấp liên kết.")


def _write_auto_dast_plan(directory, target, spider_minutes, active_minutes, profile,
                          auth=None, openapi_document=None, client_hint=False, extra_origin=None,
                          seed_urls=None, guided_fast=False):
    """One ZAP session: traditional spider, optional modern spider and scan."""
    path = _write_client_spider_plan(directory, target, spider_minutes, active_minutes,
                                     auth.get("login_url") if auth and auth.get("mode") == "browser" else None,
                                     extra_origin)
    with open(path, encoding="utf-8") as handle:
        plan = json.load(handle)
    context = plan["env"]["contexts"][0]
    if auth and auth.get("mode") == "browser":
        _restrict_browser_authorization_to_verify_origin(plan, target, extra_origin, auth.get("verify_url"))
    if auth and auth.get("mode") == "form":
        _configure_form_plan(plan, auth["login_url"], auth)
        for job in plan["jobs"]:
            if job["type"] in {"spider", "spiderClient", "activeScan"}:
                job["parameters"]["user"] = "sentriai-test-user"
    # ZAP's Modern Web App rule is a heuristic, not proof of SPA or coverage.
    client = next(job for job in plan["jobs"] if job["type"] == "spiderClient")
    # Decide crawler mode before writing the ZAP plan.
    if not (client_hint or (auth and auth.get("mode") == "browser")):
        plan["jobs"] = [job for job in plan["jobs"] if job is not client]
    if auth and auth.get("mode") == "browser":
        # Browser auth uses the browser crawler directly.
        plan["jobs"] = [job for job in plan["jobs"] if job["type"] != "spider"]
        # AJAX Spider limits interaction to safe elements.
        index = next(i for i, job in enumerate(plan["jobs"]) if job["type"] == "spiderClient")
        plan["jobs"][index] = {"type": "spiderAjax", "parameters": {
            "context": "SentriAI", "user": "sentriai-test-user", "url": target,
            "maxDuration": spider_minutes, "maxCrawlDepth": 5, "numberOfBrowsers": 1,
            "browserId": "firefox-headless", "scopeCheck": "Strict", "inScopeOnly": True,
            "clickDefaultElems": False, "elements": ["a"], "randomInputs": False,
            "logoutAvoidance": True}}
        if guided_fast:
            # Bound Fast browser crawl while preserving fresh discovery.
            ajax = plan["jobs"][index]["parameters"]
            ajax.update({"maxCrawlDepth": 3, "maxCrawlStates": 4,
                         "eventWait": 250, "reloadWait": 250})
        # Request the landing page for passive evidence.
        plan["jobs"].insert(index, {"type": "requestor", "parameters": {},
                                    "requests": [{"url": target, "method": "GET"}]})
        plan["env"]["parameters"]["failOnWarning"] = True
    else:
        plan["jobs"].insert(1, {"type": "passiveScan-wait", "parameters": {}})
    if profile == "baseline":
        plan["jobs"] = [job for job in plan["jobs"] if job["type"] != "activeScan"]
    elif openapi_document:
        # Import can send requests, so it is not included in passive mode.
        spec_path = os.path.join(directory, "openapi.json")
        with open(spec_path, "w", encoding="utf-8") as handle:
            json.dump(openapi_document, handle)
        parts = urlsplit(target)
        origin = urlunsplit((parts.scheme, parts.netloc, "", "", ""))
        export_index = next(i for i, job in enumerate(plan["jobs"]) if job["type"] == "export")
        plan["jobs"].insert(export_index, {"type": "openapi", "parameters": {
            "apiFile": "/zap/wrk/openapi.json", "targetUrl": origin,
            "context": "SentriAI", "maxMessages": 200}})
    # Verify the ZAP user before Active Scan.
    if profile == "active" and auth and auth.get("mode") == "browser" and auth.get("verify_url"):
        plan["env"]["parameters"]["failOnWarning"] = True
        active_index = next(i for i, job in enumerate(plan["jobs"]) if job["type"] == "activeScan")
        plan["jobs"].insert(active_index, {"type": "requestor", "parameters": {"user": "sentriai-test-user"},
            "requests": [{"url": auth["verify_url"], "method": "GET", "responseCode": 200}]})
        if extra_origin:
            # Avoid leaking Authorization across context origins.
            next(job for job in plan["jobs"] if job["type"] == "activeScan")["parameters"].pop("user", None)
    if seed_urls:
        # Requestor seeds only safe GET paths.
        seed_urls = [safe for value in seed_urls
                     if (safe := _safe_dast_seed_url(value, (target, extra_origin)))][: _DAST_SEED_LIMIT]
        requestor = {"type": "requestor", "parameters": {},
                     "requests": [{"url": url, "method": "GET"} for url in seed_urls]}
        if seed_urls and auth and auth.get("mode") in {"form", "browser"}:
            requestor["parameters"]["user"] = "sentriai-test-user"
        if seed_urls:
            seed_index = next((index for index, job in enumerate(plan["jobs"])
                               if job["type"] in {"spider", "spiderClient", "spiderAjax"}), 0)
            plan["jobs"].insert(seed_index, requestor)
    if guided_fast:
        # Guided Fast uses one crawler; wider presets use both.
        crawler_to_keep = "spiderClient" if client_hint else "spider"
        plan["jobs"] = [job for job in plan["jobs"]
                        if job["type"] != ("spider" if crawler_to_keep == "spiderClient" else "spiderClient")]
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(plan, handle, ensure_ascii=False, indent=2)
    return path


def _request_observation_from_plan(plan: dict) -> dict | None:
    """Describe the safe discovery jobs included before the HAR export.

    The HAR export is deliberately placed before Active Scan. Persisting this
    small receipt lets the UI explain its method/path count without retaining
    request headers, bodies, or URLs with query values.
    """
    steps = []
    for job in plan.get("jobs", []):
        if not isinstance(job, dict):
            continue
        kind = job.get("type")
        parameters = job.get("parameters") if isinstance(job.get("parameters"), dict) else {}
        if kind == "export" and parameters.get("type") == "har":
            return {
                "format": "har",
                "captured_before": "active_scan",
                "steps": steps,
            }
        if kind in {"requestor", "spider", "spiderClient", "spiderAjax", "openapi"} and kind not in steps:
            steps.append(kind)
    return None


def _browser_auth_diagnostic(result, verify_url):
    """Keep fixed classifications only; never return ZAP output or request data."""
    output = (result.stdout or "") + "\n" + (result.stderr or "")
    mismatch = re.search(
        r"Difference in response code values for message GET " + re.escape(verify_url)
        + r" Expected\s*:\s*200\s+Received\s*:\s*([1-5]\d\d)(?:\D|$)", output)
    if mismatch:
        return {"verified": False, "reason": "authenticated_http_status", "http_status": int(mismatch.group(1))}
    if "Error sending message sentriai-auth-verify in job requestor" in output:
        return {"verified": False, "reason": "verify_request_failed"}
    if result.returncode in (125, 126, 127):
        return {"verified": False, "reason": "docker_runner_failed"}
    if result.returncode != 0:
        return {"verified": False, "reason": "zap_plan_failed", "exit_code": int(result.returncode)}
    if "requestor" not in output.lower():
        return {"verified": False, "reason": "verify_result_unavailable"}
    return {"verified": True, "reason": "verified", "http_status": 200}


def _verify_browser_login(target, login_url, verify_url, auth):
    """Compare an anonymous 401/403 with a separate ZAP authenticated GET.

    Success verifies this probe only, not the subsequent spider session.
    Never expose credentials, response bodies, or scanner output.
    """
    try:
        _prepare_form_auth_for_zap(target, {"login_url": login_url})
        with tempfile.TemporaryDirectory(prefix="secpipe_zap_auth_check_") as directory:
            path = _write_client_spider_plan(directory, target, 1, 2, login_url, auth.get("extra_origin"))
            with open(path, encoding="utf-8") as handle:
                plan = json.load(handle)
            plan["env"]["parameters"]["failOnWarning"] = True
            plan["jobs"] = []
            _restrict_browser_authorization_to_verify_origin(plan, target, auth.get("extra_origin"), verify_url)
            plan["jobs"].append({"type": "requestor", "parameters": {"user": "sentriai-test-user"},
                                 "requests": [{"url": verify_url, "name": "sentriai-auth-verify", "method": "GET", "responseCode": 200}]})
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(plan, handle)
            env = os.environ.copy()
            env.update({"SENTRIAI_DAST_USERNAME": auth["username"],
                        "SENTRIAI_DAST_PASSWORD": auth["password"]})
            image = zap_docker_image()
            result = subprocess.run(["docker", "run", "--rm", "-e", "SENTRIAI_DAST_USERNAME",
                                     "-e", "SENTRIAI_DAST_PASSWORD", "-v", f"{directory}:/zap/wrk:rw",
                                     image, "zap.sh", "-cmd", "-autorun", "/zap/wrk/automation-plan.json"],
                                    env=env, capture_output=True, text=True, encoding="utf-8",
                                    errors="replace", timeout=120)
            return _browser_auth_diagnostic(result, verify_url)
    except subprocess.TimeoutExpired:
        return {"verified": False, "reason": "zap_timeout"}
    except OSError:
        return {"verified": False, "reason": "docker_start_failed"}
    except (ScannerError, KeyError, ValueError):
        return {"verified": False, "reason": "verification_setup_failed"}


def _configure_form_plan(plan, login_url, auth):
    context = plan["env"]["contexts"][0]
    body = _dast_form_login_body(auth, context_style=False)
    context["authentication"] = {"method": "form", "parameters": {
        "loginPageUrl": login_url, "loginRequestUrl": login_url, "loginRequestBody": body},
        "verification": {"method": "response"}}
    context["sessionManagement"] = {"method": "cookie"}
    context["users"] = [{"name": "sentriai-test-user", "credentials": {
        "username": "${SENTRIAI_DAST_USERNAME}", "password": "${SENTRIAI_DAST_PASSWORD}"}}]


def _verify_form_login(target, login_url, verify_url, auth):
    """Test form authentication using a separate short-lived ZAP user session."""
    try:
        _prepare_form_auth_for_zap(target, {"login_url": login_url})
        with tempfile.TemporaryDirectory(prefix="secpipe_zap_form_check_") as directory:
            path = _write_client_spider_plan(directory, target, 1, 2)
            with open(path, encoding="utf-8") as handle:
                plan = json.load(handle)
            _configure_form_plan(plan, login_url, auth)
            plan["env"]["parameters"]["failOnWarning"] = True
            plan["jobs"] = [{"type": "requestor", "parameters": {"user": "sentriai-test-user"},
                             "requests": [{"url": verify_url, "method": "GET", "responseCode": 200}]}]
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(plan, handle)
            env = os.environ.copy()
            env.update({"SENTRIAI_DAST_USERNAME": auth["username"], "SENTRIAI_DAST_PASSWORD": auth["password"]})
            image = zap_docker_image()
            result = subprocess.run(["docker", "run", "--rm", "-e", "SENTRIAI_DAST_USERNAME",
                "-e", "SENTRIAI_DAST_PASSWORD", "-v", f"{directory}:/zap/wrk:rw", image,
                "zap.sh", "-cmd", "-autorun", "/zap/wrk/automation-plan.json"],
                env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
            return result.returncode == 0 and "requestor" in (result.stdout + result.stderr).lower()
    except (ScannerError, OSError, subprocess.TimeoutExpired, KeyError, ValueError):
        return False


def _verify_api_login(target, login_url, verify_url, auth):
    """Compare against anonymous access using the same scoped ZAP header as scanning."""
    try:
        header_name, header_value = _get_api_auth_header(auth)
        with tempfile.TemporaryDirectory(prefix="secpipe_zap_api_check_") as directory:
            _write_zap_replacer_config(directory, header_name, header_value, target)
            path = _write_client_spider_plan(directory, target, 1, 2)
            with open(path, encoding="utf-8") as handle:
                plan = json.load(handle)
            plan["env"]["parameters"]["failOnWarning"] = True
            plan["jobs"] = [{"type": "requestor", "parameters": {}, "requests": [
                {"url": verify_url, "method": "GET", "responseCode": 200}]}]
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(plan, handle)
            image = zap_docker_image()
            result = subprocess.run(["docker", "run", "--rm", "-v", f"{directory}:/zap/wrk:rw",
                image, "zap.sh", "-cmd", "-autorun", "/zap/wrk/automation-plan.json",
                "-configfile", "/zap/wrk/auth-replacer.properties"], capture_output=True, text=True,
                encoding="utf-8", errors="replace", timeout=120)
            return result.returncode == 0 and "requestor" in (result.stdout + result.stderr).lower()
    except (ScannerError, OSError, subprocess.TimeoutExpired, KeyError, ValueError):
        return False


class ZapFindings(list):
    """List-compatible results with optional discovery metadata."""
    discovery = None


def _recoverable_zap_xml_prolog_warning(output: str) -> int:
    """Count a very narrow, non-fatal Client Spider parser warning.

    Some development servers expose JSON or JavaScript under a resource path
    that ZAP's browser-side XML parser tries to read as XML. ZAP still emits a
    complete report and marks every crawler job finished, but Automation exits
    with code 2 when ``failOnError`` is enabled. Treat only that exact output
    as recoverable; connectivity, authentication, scanner and other job
    errors remain fatal.
    """
    if not isinstance(output, str):
        return 0
    fatal = [line.strip() for line in output.splitlines() if "[Fatal Error]" in line]
    exact = re.compile(
        r"^\[Fatal Error\]\s+(?::\d+:\d+|[^:\s]+:\d+:\d+):\s*Content is not allowed in prolog\.$"
    )
    if not fatal or not all(exact.fullmatch(line) for line in fatal):
        return 0
    if not re.search(r"(?m)^Job report finished, time taken:", output):
        return 0
    for job in set(re.findall(r"(?m)^Job ([\w-]+) started\s*$", output)):
        if job in {"spider", "spiderClient", "spiderAjax", "activeScan", "requestor"} and not re.search(
                rf"(?m)^Job {re.escape(job)} finished, time taken:", output):
            return 0
    return len(fatal)


def _zap_phase_durations(output):
    """Extract only ZAP's reported job durations, never arbitrary log text."""
    allowed = {"spider", "spiderClient", "spiderAjax", "requestor", "activeScan", "report", "passiveScan-wait"}
    durations = {}
    for match in re.finditer(r"(?m)^Job ([\w-]+) finished, time taken:\s*(\d+):(\d{2}):(\d{2})\s*$", output):
        name = match.group(1)
        if name not in allowed:
            continue
        hours, minutes, seconds = (int(part) for part in match.groups()[1:])
        durations[name] = durations.get(name, 0) + hours * 3600 + minutes * 60 + seconds
    return durations


def _zap_openapi_import_summary(output):
    """Read only fixed ZAP job markers; unknown is not successful import."""
    finished = bool(re.search(r"(?m)^Job openapi finished, time taken:\s*\d+:\d{2}:\d{2}\s*$", output))
    match = re.search(r"(?m)^Job openapi added (\d{1,8}) URLs?\s*$", output)
    return {"job_finished": finished, "reported_url_count": int(match.group(1)) if match else None}


def _read_discovered_urls(path: str, target: str, limit: int = 500, extra_origin: str | None = None) -> dict | None:
    """Read scoped ZAP URL export, stripping query/fragment and user info.

    These are observed HTTP URLs, not a full client-side route or coverage map.
    A missing export is unknown, not zero. Do not persist query secrets.
    """
    if not os.path.isfile(path):
        return None
    urls = set()
    with open(path, encoding="utf-8", errors="replace") as source:
        for line in source:
            value = line.strip()
            try:
                in_scope = bool(value) and _in_any_dast_scope(value, (target, extra_origin))
            except ValueError:
                in_scope = False
            if not in_scope:
                continue
            parts = urlsplit(value)
            if parts.username or parts.password:
                continue
            urls.add(urlunsplit((parts.scheme, parts.netloc, parts.path, "", "")))
    origins = []
    for scope in (target, extra_origin):
        if not scope:
            continue
        parts = urlsplit(scope)
        origin = urlunsplit((parts.scheme, parts.netloc, "", "", ""))
        if not any(item["origin"] == origin for item in origins):
            origins.append({"origin": origin, "url_count": sum(_is_dast_url_in_scope(url, origin) for url in urls)})
    return {"urls": sorted(urls)[:limit], "total": len(urls),
            "origins": origins,
            "truncated": len(urls) > limit, "source": "zap_http_before_active"}


def _read_discovered_requests(path: str, target: str, extra_origin: str | None = None,
                              limit: int = 500, max_bytes: int = 10 * 1024 * 1024) -> dict | None:
    """Summarize observed HAR requests without retaining headers, query or bodies.

    A request seen during discovery is not proof of authenticated or active
    scanning. Bound processing and redact likely identifiers in path segments.
    """
    try:
        if not os.path.isfile(path) or os.path.getsize(path) > max_bytes:
            return None
        with open(path, encoding="utf-8") as stream:
            archive = json.load(stream)
        entries = archive.get("log", {}).get("entries", [])
        if not isinstance(entries, list):
            return None
        requests_seen = set()
        for entry in entries[:50000]:
            request = entry.get("request", {}) if isinstance(entry, dict) else {}
            method, value = str(request.get("method", "")).upper(), request.get("url", "")
            if method not in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"} or not isinstance(value, str):
                continue
            try:
                if not _in_any_dast_scope(value, (target, extra_origin)):
                    continue
                parts = urlsplit(value)
                if parts.username or parts.password:
                    continue
                segments = []
                prior_sensitive = False
                for segment in parts.path.split("/"):
                    decoded = unquote(segment)
                    if (prior_sensitive or "@" in decoded or len(decoded) > 24 or decoded.isdigit()
                            or re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,}", decoded)
                            or not re.fullmatch(r"[a-zA-Z0-9._~-]*", decoded)):
                        segment = "{value}"
                    segments.append(segment)
                    prior_sensitive = bool(re.search(r"(?i)(?:token|secret|password|reset|verification|activate|invite)", decoded))
                clean = urlunsplit((parts.scheme, parts.netloc, "/".join(segments), "", ""))
            except ValueError:
                continue
            requests_seen.add((method, clean))
        ordered = sorted(requests_seen)
        return {"items": [{"method": method, "url": url} for method, url in ordered[:limit]],
                "total": len(ordered), "truncated": len(ordered) > limit or len(entries) > 50000,
                "source": "zap_har_before_active"}
    except (OSError, ValueError, TypeError, AttributeError):
        return None


_ZAP_ORIGIN_CONFIGURATION_ALERTS = frozenset({
    'server leaks version information via "server" http response header field',
    'server leaks information via "x-powered-by" http response header field(s)',
    "x-content-type-options header missing",
    "content security policy (csp) header not set",
    "missing anti-clickjacking header",
    "strict-transport-security header not set",
    "permissions policy header not set",
})

# Group systemic ZAP alerts only when a safe marker matches.
_ZAP_SEMANTIC_RULE_KINDS = {
    "10010": "cookie_attribute",          # Cookie No HttpOnly Flag
    "10054": "cookie_attribute",          # Cookie without SameSite Attribute
    "10017": "external_script",           # Cross-Domain JavaScript Source File Inclusion
    "10112": "session_response",          # Session Management Response Identified
    "10109": "modern_web",                # Modern Web Application (informational)
    "90022": "error_disclosure",          # Application Error Disclosure
}


def _zap_origin(url):
    """Return a normalized HTTP origin, never a path/query/body value."""
    try:
        parts = urlsplit(str(url or ""))
    except ValueError:
        return None
    if parts.scheme.lower() not in {"http", "https"} or not parts.netloc:
        return None
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), "", "", ""))


def _safe_zap_marker(value):
    """Accept only a short identifier such as a cookie name, never a value."""
    marker = str(value or "").strip()
    if re.fullmatch(r"[A-Za-z0-9_.:-]{1,120}", marker):
        return marker.casefold()
    return None


def _external_script_origin(instance):
    """Get only the public origin of a script source from a ZAP instance."""
    if not isinstance(instance, dict):
        return None
    for field in ("evidence", "attack", "param"):
        value = str(instance.get(field) or "")
        match = re.search(r"https?://[^\s\"'<>]+", value, flags=re.IGNORECASE)
        if not match:
            continue
        origin = _zap_origin(match.group(0))
        if origin:
            return origin
    return None


def zap_semantic_alert_key(title, url, rule_id=None, instance=None):
    """Return a narrow, non-sensitive key for repeat ZAP evidence.

    ``None`` deliberately means keep the conventional method/path/parameter
    fingerprint.  The allow-list below is limited to cases where the same
    remediation can be established from an origin plus a safe identifier (or
    from the exact same evidence text hashed locally).  It must not turn
    distinct CSRF forms, redirects, directories, or injection locations into
    one apparent finding.
    """
    origin_configuration = zap_origin_configuration_key(title, url, rule_id)
    if origin_configuration is not None:
        return ("origin_configuration", *origin_configuration)
    semantic_kind = _ZAP_SEMANTIC_RULE_KINDS.get(str(rule_id or ""))
    if semantic_kind is None:
        return None
    origin = _zap_origin(url)
    if origin is None:
        return None
    safe_instance = instance if isinstance(instance, dict) else {}
    base = (str(rule_id or ""), origin)
    if semantic_kind in {"cookie_attribute", "session_response"}:
        # Use only the cookie name, never its value.
        marker = _safe_zap_marker(safe_instance.get("param"))
        return ("origin_cookie", *base, marker) if marker else None
    if semantic_kind == "external_script":
        external_origin = _external_script_origin(safe_instance)
        return ("external_script", *base, external_origin) if external_origin else None
    if semantic_kind == "modern_web":
        # Keep this architecture hint per origin.
        return ("modern_web", *base)
    if semantic_kind == "error_disclosure":
        evidence = safe_instance.get("evidence")
        if not isinstance(evidence, str) or not evidence or len(evidence) > 16000:
            return None
        # Fingerprint a digest, never raw server error text.
        return ("error_signature", *base,
                hashlib.sha256(evidence.encode("utf-8", "ignore")).hexdigest())
    return None


def zap_origin_configuration_key(title, url, rule_id=None):
    """Return a safe semantic key for one origin-level ZAP configuration alert.

    ZAP emits these rules once per response even though the remediation is an
    HTTP/server configuration change. The key is deliberately limited to
    rule/title and origin; it retains no query, header, body or credential.
    ``None`` means the alert remains location-specific.
    """
    normalized_title = str(title or "").strip().casefold()
    if normalized_title not in _ZAP_ORIGIN_CONFIGURATION_ALERTS:
        return None
    origin = _zap_origin(url)
    if origin is None:
        return None
    return (str(rule_id or ""), normalized_title, origin)


def _is_origin_configuration_alert(item):
    """Whether one ZAP rule reports the same HTTP configuration per URL.

    These are response-header/site-policy findings.  Keeping one database row
    per URI turns a single Apache/PHP configuration problem into hundreds of
    dashboard findings.  Other rules retain their method/path/parameter
    fingerprint because their affected location matters for triage.
    """
    if item.get("tool") != "zap":
        return False
    return zap_origin_configuration_key(item.get("title"), item.get("file_path"),
                                        item.get("rule_id")) is not None


def _finding_fingerprint(item):
    if item.get("tool") != "zap":
        source = f"{item['tool']}:{item['file_path']}:{item['line_number']}:{item['rule_id']}"
    else:
        instance = item.get("raw", {}).get("instance", {})
        parts = urlsplit(item.get("file_path") or "")
        # Values and fragments change between scans and can contain secrets.
        keys = sorted({key for key, _ in parse_qsl(parts.query, keep_blank_values=True)})
        origin_path = urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path, "", ""))
        configuration_key = zap_origin_configuration_key(
            item.get("title"), item.get("file_path"), item.get("rule_id"),
        )
        semantic_key = zap_semantic_alert_key(
            item.get("title"), item.get("file_path"), item.get("rule_id"), instance,
        )
        if configuration_key is not None:
            # Group origin-level configuration while preserving evidence.
            source = json.dumps(["zap-origin-configuration-v1", *configuration_key],
                ensure_ascii=False, separators=(",", ":"))
        elif semantic_key is not None:
            # Group only alerts with an additional safe marker.
            source = json.dumps(["zap-semantic-aggregation-v1", *semantic_key],
                ensure_ascii=False, separators=(",", ":"))
        else:
            source = json.dumps(["zap-v2", str(item.get("rule_id") or ""),
                (instance.get("method") or "GET").upper(), origin_path,
                keys, instance.get("param") or ""], ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(source.encode("utf-8")).hexdigest()


def run_zap_scan(target_url: str, profile: str = "baseline", auth: dict | None = None,
                 scan_preset: str = "balanced", target_type: str = "auto",
                 api_definition_url: str | None = None,
                 web_discovery: str = "traditional", client_hint: bool = False,
                 extra_origin: str | None = None, seed_urls=None,
                 seed_guidance=None) -> list[dict]:
    """Run a passive baseline or an explicitly authorized active ZAP scan."""
    if profile not in {"baseline", "active"}:
        raise ScannerError("DAST profile không hợp lệ")
    if scan_preset not in DAST_ACTIVE_PRESETS:
        raise ScannerError("Chế độ thời gian DAST không hợp lệ")
    if target_type not in {"web", "openapi", "auto"}:
        raise ScannerError("Loại target DAST không hợp lệ")
    if web_discovery not in {"traditional", "client"}:
        raise ScannerError("Chế độ khám phá web DAST không hợp lệ")
    if target_type == "openapi" and (profile != "active" or not api_definition_url):
        raise ScannerError("API Scan yêu cầu Active profile và URL OpenAPI/Swagger")
    if target_type == "web" and web_discovery == "client" and profile != "active":
        raise ScannerError("Client Spider yêu cầu Active Scan")
    if target_type == "web" and web_discovery == "client" and auth and auth.get("mode") == "form":
        raise ScannerError("Client Spider hiện hỗ trợ không đăng nhập hoặc token API; Form POST dùng Traditional")
    if auth and auth.get("mode") == "browser" and target_type != "auto" and not (target_type == "web" and web_discovery == "client"):
        raise ScannerError("Đăng nhập trình duyệt chỉ hỗ trợ Web SPA · Client Spider")
    ensure_docker_available()
    target = validate_dast_target(target_url)
    extra = validate_dast_extra_origin(extra_origin)
    safe_seed_urls = []
    for candidate in seed_urls or []:
        safe = _safe_dast_seed_url(candidate, (target, extra))
        if safe and safe not in safe_seed_urls:
            safe_seed_urls.append(safe)
        if len(safe_seed_urls) >= _DAST_SEED_LIMIT:
            break
    # OpenAPI import is the API endpoint seed.
    if target_type == "openapi":
        safe_seed_urls = []
    # Guided Fast still crawls for fresh discovery.
    guided_fast = bool(
        profile == "active" and scan_preset in {"demo", "fast"} and safe_seed_urls
        and target_type != "openapi"
    )
    # Keep only the known, numeric facts generated by _dast_seed_guidance.
    guidance = {key: value for key, value in (seed_guidance or {}).items()
                if key in {"version", "limit", "previous_dast_run_id", "code_run_id",
                           "from_previous_dast", "from_previous_discovered_urls",
                           "from_code_routes", "from_sast_priority_routes",
                           "from_unobserved_catalogue", "from_observed_inventory",
                           "skipped_dynamic_code_routes", "from_endpoint_inventory",
                           "discarded_malformed_inventory_paths",
                           "inventory_total", "inventory_observed_by_zap", "inventory_code_routes",
                           "inventory_not_observed_before", "inventory_needs_manual_input_before",
                           "inventory_observed_by_zap_after", "inventory_not_observed_after",
                           "inventory_needs_manual_input_after",
                           "architecture_classification",
                           "architecture_confidence", "architecture_client_spider_hint",
                           "total", "note"}
                and isinstance(value, (int, str, type(None)))}
    raw_seed_routes = (seed_guidance or {}).get("seed_routes")
    if isinstance(raw_seed_routes, list):
        safe_route_snapshot = []
        for item in raw_seed_routes[:_DAST_SEED_LIMIT]:
            if not isinstance(item, dict):
                continue
            path = item.get("path")
            origin_scope = item.get("origin_scope")
            sources = item.get("sources")
            if (item.get("method") != "GET" or not isinstance(path, str) or not path.startswith("/")
                    or "?" in path or "#" in path or origin_scope not in {"target", "extra", "auto"}
                    or not isinstance(sources, list)):
                continue
            source_labels = [str(source)[:40] for source in sources if isinstance(source, str)][:3]
            safe_route_snapshot.append({
                "method": "GET", "path": path[:500], "origin_scope": origin_scope,
                "sources": source_labels or ["Inventory"],
                "sast_priority": bool(item.get("sast_priority")),
                "observed_by_zap": bool(item.get("observed_by_zap")),
            })
        guidance["seed_routes"] = safe_route_snapshot
    if guidance:
        guidance["total"] = len(safe_seed_urls)
        if target_type == "openapi":
            # OpenAPI uses its dedicated import job.
            guidance["from_unobserved_catalogue"] = 0
            guidance["from_observed_inventory"] = 0
        guidance["guided_fast"] = guided_fast
        guidance["crawler_strategy"] = (
            "one_matching_crawler" if guided_fast else "full_discovery"
        )
    if extra and (target_type != "auto" or (auth and auth.get("mode") != "browser")):
        raise ScannerError("Origin bổ sung hiện chỉ hỗ trợ luồng tự động không đăng nhập hoặc đăng nhập trình duyệt.")
    if auth and auth.get("verify_url"):
        verify = validate_dast_target(auth["verify_url"])
        if not _in_any_dast_scope(verify, (target, extra)):
            raise ScannerError("URL kiểm tra đăng nhập phải nằm trong phạm vi được ủy quyền.")
    api_definition = validate_dast_target(api_definition_url) if api_definition_url else None
    parsed_api_target = urlparse(target)
    if target_type == "openapi" and (parsed_api_target.path not in {"", "/"} or parsed_api_target.query):
        raise ScannerError("API Scan cần target là URL gốc gồm scheme, host và port; chọn riêng URL OpenAPI ở ô tài liệu.")
    # Keep the documented ZAP image configurable.
    zap_image = zap_docker_image()
    # Browser auth uses the AJAX Spider in this scan.
    scan_script = ("zap-api-scan.py" if target_type == "openapi"
                   else ("zap-full-scan.py" if profile == "active" else "zap-baseline.py"))
    # Cap Active Scan and each rule.
    zap_config = []
    if profile == "active":
        # Use traditional crawl by default for bounded Active scans.
        preset = DAST_ACTIVE_PRESETS[scan_preset]
        # Environment limits cap the selected preset.
        spider_minutes = _bounded_env_int("DAST_ACTIVE_SPIDER_MINUTES", preset["spider_minutes"], 1, 5)
        active_minutes = _bounded_env_int("DAST_ACTIVE_SCAN_MINUTES", preset["active_minutes"], 1, 15)
        # OpenAPI scans do not need web crawling.
        scan_options = ["-T", "5"] if target_type == "openapi" else ["-m", str(spider_minutes), "-T", "5"]
        # Use supported ZAP scanner configuration keys.
        zap_config.extend([
            f"-config scanner.maxScanDurationInMins={active_minutes}",
            "-config scanner.maxRuleDurationInMins=1",
        ])
        ajax_setting = os.environ.get("DAST_ACTIVE_AJAX_SPIDER")
        ajax_enabled = preset["ajax"] if ajax_setting is None else ajax_setting == "1"
        if ajax_enabled and target_type == "web":
            scan_options.insert(2, "-j")
        # Process timeout covers crawling and Active Scan.
        crawl_seconds = spider_minutes * 120 if target_type == "auto" else (spider_minutes * 60 if ajax_enabled and target_type == "web" else 0)
        minimum_timeout = active_minutes * 60 + crawl_seconds + 180
        requested_timeout = _bounded_env_int(
            "DAST_ACTIVE_TIMEOUT_SECONDS", minimum_timeout, 300, 1800,
        )
        timeout = max(requested_timeout, minimum_timeout)
    else:
        scan_options = ["-m", "1"]
        timeout = 300 if target_type == "auto" else 180
        spider_minutes = 1
        active_minutes = 1
    # Store only authorized OpenAPI operation metadata.
    openapi_routes = []
    if target_type == "openapi":
        explicit_spec = probe_openapi_spec(target, api_definition)
        if explicit_spec and isinstance(explicit_spec.get("document"), dict):
            openapi_routes = openapi_route_metadata(explicit_spec["document"])

    with tempfile.TemporaryDirectory(prefix="secpipe_zap_") as report_dir:
        report_path = os.path.join(report_dir, "report.json")
        stopped_report_path = os.path.join(report_dir, "stopped-report.json")
        cancellable = _scan_stop_check.get() is not None
        container_name = "sentriai-zap-" + uuid.uuid4().hex if cancellable else None
        api_key = uuid.uuid4().hex if cancellable else None
        container_options = ["--name", container_name] if container_name else []
        auth_options = []
        browser_login_url = None
        form_login = None
        zap_auth_config = None
        docker_env_options = []
        docker_env = os.environ.copy()
        if auth:
            if auth.get("mode") in {"api_jwt", "oauth2_password"}:
                header_name, header_value = _get_api_auth_header(auth)
                _write_zap_replacer_config(report_dir, header_name, header_value, target)
                zap_auth_config = "/zap/wrk/auth-replacer.properties"
            elif auth.get("mode") == "browser":
                browser_login_url = _prepare_form_auth_for_zap(target, auth)["login_url"]
                docker_env.update({"SENTRIAI_DAST_USERNAME": auth["username"],
                                   "SENTRIAI_DAST_PASSWORD": auth["password"]})
                docker_env_options = ["-e", "SENTRIAI_DAST_USERNAME", "-e", "SENTRIAI_DAST_PASSWORD"]
            else:
                form_auth = _prepare_form_auth_for_zap(target, auth)
                form_login = form_auth["login_url"]
                docker_env.update({"SENTRIAI_DAST_USERNAME": auth["username"],
                                   "SENTRIAI_DAST_PASSWORD": auth["password"]})
                docker_env_options = ["-e", "SENTRIAI_DAST_USERNAME", "-e", "SENTRIAI_DAST_PASSWORD"]
        # Scope traditional scans to the authorized origin.
        if target_type == "web" and web_discovery == "traditional" and not form_login:
            _write_zap_scope_context(report_dir, target)
            auth_options = ["-n", "/zap/wrk/scope.context"]
        config_tokens = [token for config in zap_config for token in ("-config", config.removeprefix("-config "))]
        if zap_auth_config:
            config_tokens.extend(["-configfile", zap_auth_config])
        zap_options = ["-z", shlex.join(config_tokens)] if config_tokens else []
        try:
            use_automation = (target_type == "auto" or bool(safe_seed_urls) or
                              (target_type == "web" and (web_discovery == "client" or bool(form_login))))
            if use_automation:
                spec = None
                if target_type == "auto" or safe_seed_urls:
                    # Skip specs whose path scope is narrower than target.
                    spec = (probe_openapi_spec(target, api_definition)
                            if target_type == "auto" and profile == "active" and urlsplit(target).path in {"", "/"} else None)
                    if spec and isinstance(spec.get("document"), dict):
                        openapi_routes = openapi_route_metadata(spec["document"])
                    prepared_auth = dict(auth) if auth else None
                    if prepared_auth and form_login:
                        prepared_auth["login_url"] = form_login
                    if prepared_auth and browser_login_url:
                        prepared_auth["login_url"] = browser_login_url
                        if prepared_auth.get("verify_url"):
                            prepared_auth["verify_url"] = validate_dast_target(prepared_auth["verify_url"])
                    plan_path = _write_auto_dast_plan(report_dir, target, spider_minutes, active_minutes,
                                                       profile, prepared_auth, spec.get("document") if spec else None,
                                                       client_hint=client_hint or web_discovery == "client", extra_origin=extra,
                                                       seed_urls=safe_seed_urls, guided_fast=guided_fast)
                else:
                    plan_path = _write_client_spider_plan(report_dir, target, spider_minutes, active_minutes, browser_login_url)
                if form_login and target_type != "auto":
                    with open(plan_path, encoding="utf-8") as handle:
                        plan = json.load(handle)
                    _configure_form_plan(plan, form_login, auth)
                    plan["jobs"] = [job for job in plan["jobs"]
                                    if job["type"] != "spiderClient" and
                                    (profile == "active" or job["type"] != "activeScan")]
                    for job in plan["jobs"]:
                        if job["type"] in {"spider", "activeScan"}:
                            job["parameters"]["user"] = "sentriai-test-user"
                    with open(plan_path, "w", encoding="utf-8") as handle:
                        json.dump(plan, handle, ensure_ascii=False)
                config_args = []
                for config in zap_config:
                    if config.startswith("-config "):
                        config_args.extend(["-config", config.removeprefix("-config ")])
                if zap_auth_config:
                    config_args.extend(["-configfile", zap_auth_config])
                api_options = (["-host", "127.0.0.1", "-port", "8090", "-config", f"api.key={api_key}"]
                               if api_key else [])
                command = ["docker", "run", "--rm", *container_options, *docker_env_options, "-v", f"{report_dir}:/zap/wrk:rw",
                           zap_image, "zap.sh", "-cmd", *api_options, "-autorun", "/zap/wrk/automation-plan.json",
                           *config_args]
            else:
                scan_target = api_definition if target_type != "web" else target
                # Force OpenAPI operations to the authorized target origin.
                api_format_options = ["-f", target_type, "-O", target.rstrip("/")] if target_type != "web" else []
                command = ["docker", "run", "--rm", *container_options, "-v", f"{report_dir}:/zap/wrk:rw",
                           zap_image, scan_script, "-t", scan_target, *api_format_options,
                            # ZAP expects a path relative to /zap/wrk.
                           "-J", "report.json", "-d", *auth_options, *scan_options, *zap_options]
            stop_hook = (lambda snapshot: _stop_zap_container(container_name,
                api_key if use_automation else None, stopped_report_path, snapshot)) if container_name else None
            result, was_stopped = _run_interruptible(
                command, timeout=timeout, env=docker_env, on_stop=stop_hook
            )
        except subprocess.TimeoutExpired as error:
            raise ScannerError(
                f"ZAP vượt giới hạn {timeout // 60} phút cho toàn bộ tiến trình; "
                "kết quả chưa được lưu. Kiểm tra tài nguyên Docker, kết nối target hoặc thử chế độ ngắn hơn."
            ) from error
        except FileNotFoundError as error:
            raise ScannerError("Không tìm thấy Docker CLI; hãy cài hoặc khởi động Docker Desktop") from error
        # Accept reports only from the temporary work directory.
        if was_stopped and os.path.isfile(stopped_report_path):
            report_path = stopped_report_path
        if not os.path.isfile(report_path):
            nested_reports = []
            for root, _directories, files in os.walk(report_dir):
                if "report.json" in files:
                    nested_reports.append(os.path.join(root, "report.json"))
            if nested_reports:
                report_path = nested_reports[0]
        if not os.path.isfile(report_path):
            if was_stopped:
                raise ScanStopped("ZAP đã dừng trước khi lấy được báo cáo; không có finding tạm để lưu.")
        # Combine ZAP stdout and stderr for diagnostics.
            combined_output = "\n".join(part for part in (result.stdout, result.stderr) if part)
            relevant_lines = [line for line in combined_output.splitlines()
                              if any(marker in line.lower() for marker in
                                     ("error", "exception", "failed", "nosuchfile", "traceback"))]
            diagnostic_source = "\n".join(relevant_lines[-12:]) or combined_output
            diagnostic = _redact_scan_diagnostic(diagnostic_source.strip().replace("\n", " ")[-3500:])
            if api_key:
                diagnostic = diagnostic.replace(api_key, "[REDACTED]")
            if auth:
                for secret in (auth.get("username"), auth.get("password"),
                               locals().get("header_value")):
                    if secret:
                        diagnostic = diagnostic.replace(secret, "[REDACTED]")
            daemon_crashed = any(marker in combined_output.lower() for marker in
                                 ("connection reset by peer", "proxyerror", "maxretryerror"))
            if daemon_crashed:
                raise ScannerError(
                    "ZAP daemon trong Docker đã dừng đột ngột khi Active Scan đang chạy. "
                    "Restart Docker Desktop, bảo đảm Docker có ít nhất 4 GB RAM, rồi thử lại. "
                    "Nếu vẫn lặp lại, cập nhật/pull lại ZAP image."
                )
            if "job spiderclient started" in combined_output.lower() and "job spiderclient finished" not in combined_output.lower():
                raise ScannerError("Client Spider dừng trước khi xuất báo cáo. Kiểm tra RAM Docker, trình duyệt headless và nhật ký ZAP; không thể kết luận đã quét có đăng nhập.")
            message = "ZAP did not create a JSON report"
            if result.returncode:
                message += f" (exit code {result.returncode})"
            if diagnostic:
                message += f": {diagnostic}"
            raise ScannerError(message)
        automation_output = result.stdout + "\n" + result.stderr
        xml_prolog_warnings = _recoverable_zap_xml_prolog_warning(automation_output)
        # Treat plan errors as failures except known completed warnings.
        if use_automation and result.returncode and not was_stopped and not xml_prolog_warnings:
            lines = [line for line in (result.stdout + "\n" + result.stderr).splitlines()
                     if any(mark in line.lower() for mark in ("error", "failed", "exception"))]
            diagnostic = _redact_scan_diagnostic(" ".join(lines[-5:])[-1800:])
            if api_key:
                diagnostic = diagnostic.replace(api_key, "[REDACTED]")
            if auth:
                for secret in (auth.get("username"), auth.get("password"), locals().get("header_value")):
                    if secret:
                        diagnostic = diagnostic.replace(secret, "[REDACTED]")
            raise ScannerError(f"ZAP Automation Plan chưa hoàn thành (exit {result.returncode}): {diagnostic}")
        if browser_login_url and automation_output.strip() and not was_stopped:
            if not re.search(r"(?im)^Job\s+spiderAjax\s+finished,\s+time taken:", automation_output):
                raise ScannerError(
                    "ZAP không xác nhận AJAX Spider đã hoàn thành; đã dừng quét để không thay thế crawler khác hoặc kết luận sai độ phủ."
                )
        discovery = (_read_discovered_urls(os.path.join(report_dir, "discovered-urls.txt"), target, extra_origin=extra)
                     if use_automation else None)
        if discovery is None and target_type == "openapi" and openapi_routes:
            discovery = {
                "total": 0, "urls": [], "truncated": False, "origins": [],
                "requests": {"total": 0, "items": []}, "strategy": "openapi_document",
            }
        if use_automation and discovery is not None:
            discovery["requests"] = _read_discovered_requests(
                os.path.join(report_dir, "discovered-messages.har"), target, extra_origin=extra)
            discovery["strategy"] = "automatic" if target_type == "auto" else "guided_web"
            discovery["phase_seconds"] = _zap_phase_durations(result.stdout + "\n" + result.stderr)
            if xml_prolog_warnings:
                discovery["recoverable_xml_prolog_warnings"] = xml_prolog_warnings
            discovery["client_policy"] = ("browser_auth_or_hint" if browser_login_url or client_hint else "if_modern_detected")
            discovery["crawler_strategy"] = (
                "one_matching_crawler" if guided_fast else "full_discovery"
            )
            discovery["link_only_ajax"] = bool(browser_login_url)
            discovery["ajax_spider_confirmed"] = bool(browser_login_url)
            discovery["openapi_import_attempted"] = bool(target_type == "auto" and profile == "active" and spec and spec.get("document"))
            discovery["openapi_version"] = spec.get("version") if spec else None
            discovery["openapi_probe_status"] = spec.get("status") if spec else None
            if guidance:
                discovery["scan_guidance"] = guidance
            if discovery["openapi_import_attempted"]:
                discovery["openapi_job"] = _zap_openapi_import_summary(result.stdout + "\n" + result.stderr)
            discovery["verify_before_active"] = bool(profile == "active" and browser_login_url and auth.get("verify_url"))
            discovery["active_replay_without_forced_user"] = bool(profile == "active" and browser_login_url and extra)
        # Retain safe OpenAPI metadata for coverage only.
        if discovery is not None and openapi_routes:
            discovery["openapi_routes"] = openapi_routes
        with open(report_path, encoding="utf-8") as report_file:
            report = json.load(report_file)
        if discovery is not None:
            # Runtime facts do not prove per-route coverage.
            version = report.get("@version")
            if not isinstance(version, str) or not re.fullmatch(r"[0-9][0-9A-Za-z.+_-]{0,39}", version):
                version = None
            jobs = []
            active_settings = None
            if use_automation:
                with open(plan_path, encoding="utf-8") as plan_file:
                    saved_plan = json.load(plan_file)
                request_observation = _request_observation_from_plan(saved_plan)
                if isinstance(discovery.get("requests"), dict) and request_observation:
                    discovery["requests"]["observation"] = request_observation
                for job in saved_plan.get("jobs", []):
                    kind = job.get("type")
                    if kind in {"spider", "spiderClient", "spiderAjax", "openapi", "requestor",
                                "export", "passiveScan-wait", "activeScan", "report"}:
                        jobs.append(kind)
                    if kind == "activeScan":
                        params = job.get("parameters", {})
                        active_settings = {key: params[key] for key in
                                           ("maxScanDurationInMins", "maxRuleDurationInMins",
                                            "defaultStrength", "defaultThreshold") if key in params}
            discovery["scan_metadata"] = {
                "zap_version": version,
                "image": _redact_scan_diagnostic(zap_image)[:200],
                "profile": profile,
                "preset": scan_preset,
                "target_type": target_type,
                "auth_mode": auth.get("mode") if auth else "none",
                "spider_budget_minutes": spider_minutes,
                "active_budget_minutes": active_minutes if profile == "active" else None,
                "automation_jobs": jobs if use_automation else None,
                "active_settings": active_settings,
            }
    severity = {"3": "high", "2": "medium", "1": "low", "0": "informational"}
    findings = ZapFindings()
    findings.discovery = discovery
    findings.stopped = was_stopped
    for site in report.get("site", []):
        for alert in site.get("alerts", []):
            for instance in alert.get("instances", []):
                instance_url = instance.get("uri", target_url)
                # Reject off-target alert instances defensively.
                if not _in_any_dast_scope(instance_url, (target, extra)):
                    continue
                findings.append({"tool": "zap", "severity": severity.get(str(alert.get("riskcode")), "unknown"),
                    "title": alert.get("alert", "ZAP alert"), "file_path": _redact_scan_diagnostic(instance_url),
                    "line_number": None, "rule_id": alert.get("pluginid"),
                    "raw": {"alert": {k: v for k, v in alert.items() if k != "instances"},
                            "instance": instance}})
    return findings


def run_zap_baseline(target_url: str) -> list[dict]:
    """Compatibility wrapper for the safe, passive profile."""
    return run_zap_scan(target_url, "baseline")


# Scan pipeline
def run_full_scan(session, project, commit_hash: str = None, trigger: str = "manual",
                  scan_run: ScanRun | None = None, scan_scope: str = "code") -> ScanRun:
    """
    Hàm chính được gọi sau khi người dùng xác nhận Code Scan hoặc bấm "Quét ngay":
      1. Clone repo
      2. Chạy Bandit + Semgrep + OSV-Scanner (ZAP không tự động - xem docstring đầu file)
      3. Với mỗi finding, đọc code_snippet thật quanh dòng lỗi
      4. Tạo 1 ScanRun mới + các Finding tương ứng
      5. Dọn dẹp thư mục tạm

    Raise exception nếu clone thất bại để caller lưu lỗi vào ScanRun - không
    tự nuốt lỗi ở đây.

    QUAN TRỌNG: chỉ tạo ScanRun SAU KHI clone thành công. Nếu tạo ScanRun
    trước rồi mới clone, lúc clone lỗi sẽ để lại 1 ScanRun RỖNG (0 finding)
    trong DB - lần diff kế tiếp sẽ hiểu nhầm toàn bộ finding của lần quét
    trước là "đã fix" (vì không thấy chúng trong lần quét rỗng này), dẫn tới
    báo cáo SAI là mọi thứ đã được fix trong khi thực ra là quét bị lỗi.
    """
    if scan_scope not in {"code", "dast"}:
        raise ScannerError("Scan scope không hợp lệ")
    # Queued jobs retain their requested profile.
    scan_profile = (scan_run.scan_profile
                    if scan_run and scan_scope == "dast" and scan_run.scan_profile != "legacy"
                    else (project.dast_profile if scan_scope == "dast" else "code"))
    repo_path = None
    if scan_run is None:
        # Direct callers create a running record here.
        if scan_scope == "code":
            repo_path = clone_repo(
                project.repo_url,
                token=decrypt_secret(project.github_token_enc) or os.environ.get("GITHUB_TOKEN"),
                commit_hash=commit_hash,
            )
        scan_run = ScanRun(
            project_id=project.id, commit_hash=commit_hash, trigger=trigger,
            created_at=datetime.now(timezone.utc), started_at=datetime.now(timezone.utc), status="running",
            scan_scope=scan_scope, scan_profile=scan_profile,
            repository_generation=project.repository_generation,
            dast_scan_preset=(project.dast_scan_preset if scan_scope == "dast" else None),
            dast_target_snapshot=(project.dast_target_url if scan_scope == "dast" else None),
            dast_target_type=(project.dast_target_type if scan_scope == "dast" else None),
            dast_api_definition_url=(project.dast_api_definition_url if scan_scope == "dast" else None),
            code_scan_include_paths=(project.code_scan_include_paths if scan_scope == "code" else None),
            code_scan_exclude_paths=(project.code_scan_exclude_paths if scan_scope == "code" else None),
        )
        session.add(scan_run)
        session.commit()
    else:
        # Claim only queued work.
        claimed = (session.query(ScanRun).filter(ScanRun.id == scan_run.id, ScanRun.status == "queued")
                   .update({ScanRun.status: "running", ScanRun.started_at: datetime.now(timezone.utc),
                            ScanRun.error_message: None}, synchronize_session=False))
        session.commit()
        session.expire(scan_run)
        if not claimed:
            return scan_run
        if scan_run.repository_generation != project.repository_generation:
            scan_run.status = "failed"
            scan_run.finished_at = datetime.now(timezone.utc)
            scan_run.error_message = "Repository đã thay đổi sau khi đưa lượt quét vào hàng đợi; hãy tạo lượt quét mới."
            session.commit()
            return scan_run
        if scan_scope == "code":
            try:
                repo_path = clone_repo(
                    project.repo_url,
                    token=decrypt_secret(project.github_token_enc) or os.environ.get("GITHUB_TOKEN"),
                    commit_hash=scan_run.commit_hash,
                )
            except Exception as error:
                scan_run.status = "failed"
                scan_run.finished_at = datetime.now(timezone.utc)
                scan_run.error_message = str(error)
                session.commit()
                raise

    try:
        all_raw_findings = []
        def requested_stop_status():
            with session.no_autoflush:
                return session.query(ScanRun.status).filter(ScanRun.id == scan_run.id).scalar()

        def stop_requested():
            return requested_stop_status() in {"stopping", "cancelling"}

        if stop_requested():
            cancelling = requested_stop_status() == "cancelling"
            scan_run.status = "cancelled" if cancelling else "stopped"
            scan_run.finished_at = datetime.now(timezone.utc)
            scan_run.error_message = ("Đã hủy trước khi chạy công cụ; không có kết quả được lưu." if cancelling else
                                      "Đã dừng theo yêu cầu trước khi chạy công cụ; không có finding để lưu.")
            session.commit()
            return scan_run
        if scan_scope == "dast":
            if not project.dast_enabled or not project.dast_target_url:
                raise ScannerError("DAST chưa được bật hoặc chưa có target URL")
            if not project.dast_authorized:
                raise ScannerError("Cần xác nhận quyền kiểm thử trong cấu hình DAST trước khi quét")
            if scan_run.dast_target_snapshot and scan_run.dast_target_snapshot != project.dast_target_url:
                raise ScannerError("Target DAST đã thay đổi sau khi đưa vào hàng đợi; hãy quét lại với cấu hình mới.")
            dast_auth = None
            if project.dast_auth_enabled:
                username = decrypt_secret(project.dast_auth_username_enc)
                password = decrypt_secret(project.dast_auth_password_enc)
                if not username or not password:
                    raise ScannerError("Thiếu test account DAST đã mã hóa; Owner hãy lưu lại cấu hình đăng nhập")
                dast_auth = {
                    "mode": project.dast_auth_mode or "form",
                    "login_url": project.dast_auth_login_url,
                    "verify_url": project.dast_auth_verify_url,
                    "username": username,
                    "password": password,
                    "username_field": project.dast_auth_username_field,
                    "password_field": project.dast_auth_password_field,
                    "csrf_field": project.dast_auth_csrf_field or "",
                    "extra_fields": project.dast_auth_extra_fields or "",
                    "token_path": project.dast_auth_token_path or "token",
                    "header_name": project.dast_auth_header_name or "Authorization",
                    "header_prefix": project.dast_auth_header_prefix or "Bearer ",
                }
            scan_preset = (scan_run.dast_scan_preset or project.dast_scan_preset or "balanced")
            target_type = (scan_run.dast_target_type or project.dast_target_type or "auto")
            api_definition_url = scan_run.dast_api_definition_url or project.dast_api_definition_url
            web_discovery = (scan_run.dast_web_discovery or project.dast_web_discovery or "traditional")
            try:
                dast_seed = _dast_seed_guidance(
                    session, project.id, validate_dast_target(project.dast_target_url),
                    validate_dast_extra_origin(project.dast_extra_origin), project.repository_generation)
            except ScannerError:
                # Historic metadata never blocks a valid new scan.
                dast_seed = {"urls": [], "metadata": {}}
            scanner_runs = (("zap", lambda: run_zap_scan(
                project.dast_target_url, scan_profile, dast_auth, scan_preset,
                target_type, api_definition_url, web_discovery,
                bool(preflight.get("checks", {}).get("target", {}).get("client_spider_hint") or
                     dast_seed["metadata"].get("architecture_client_spider_hint")),
                extra_origin=project.dast_extra_origin, seed_urls=dast_seed["urls"],
                seed_guidance=dast_seed["metadata"])),)
        else:
            scan_targets, exclude_patterns = resolve_code_scan_scope(
                repo_path,
                scan_run.code_scan_include_paths if scan_run.code_scan_include_paths is not None else project.code_scan_include_paths,
                scan_run.code_scan_exclude_paths if scan_run.code_scan_exclude_paths is not None else project.code_scan_exclude_paths,
            )
            initial_file_count = initial_repository_count(repo_path)
            scanner_runs = (
                ("bandit", lambda: run_bandit(repo_path, scan_targets, exclude_patterns)),
                ("semgrep", lambda: run_semgrep(repo_path, scan_targets, exclude_patterns)),
                # Full SCA reads dependency manifests across the clone.
                # An incremental scan must not report vulnerabilities from an
                # unchanged manifest/lockfile elsewhere in the clone.
                ("osv-scanner", lambda: run_osv_scanner(
                    repo_path, scan_targets if scan_run.scan_mode == "changed" else None
                )),
            )
        failures = []
        code_tool_evidence = {}
        code_routes_for_inventory = None
        dast_discovery_for_inventory = None
        preflight_seconds = None
        preflight_reused = False
        preflight_source_run_id = None
        stopped = False
        stop_unconfirmed = False
        for tool_name, scanner in scanner_runs:
            if stop_requested():
                stopped = True
                break
            tool_run = ScanToolRun(scan_run_id=scan_run.id, tool=tool_name, status="running")
            session.add(tool_run)
            session.commit()
            stop_token = None
            try:
                if tool_name == "zap":
                    preflight_started = time.monotonic()
                    reuse = None
                    if (scan_profile == "active" and scan_preset in {"demo", "fast"} and
                            dast_seed.get("urls")):
                        reuse = _reusable_fast_preflight(
                            session, project.id, project.dast_target_url, api_definition_url,
                            dast_auth, project.dast_extra_origin,
                        )
                    if reuse:
                        preflight, preflight_source_run_id = reuse
                        preflight_reused = True
                    else:
                        preflight = run_dast_preflight(project.dast_target_url, api_definition_url, dast_auth,
                                                        extra_origin=project.dast_extra_origin)
                    preflight_seconds = round(time.monotonic() - preflight_started, 2)
                    scan_run.dast_preflight_json = json.dumps(preflight, ensure_ascii=False)
                    session.commit()
                    checks = preflight["checks"]
                    for label, description in (("target", "Target"), ("extra_origin", "Origin bổ sung"), ("openapi", "OpenAPI/Swagger"),
                                               ("login", "URL đăng nhập")):
                        if label in checks and not checks[label].get("reachable"):
                            raise ScannerError(
                                f"Docker/ZAP không kết nối được {description}. Kiểm tra ứng dụng, URL và mạng Docker; "
                                "localhost trong container khác localhost trên máy bạn."
                            )
                    if target_type == "auto" and dast_auth and preflight.get("auth_status") != "preflight_verified":
                        raise ScannerError("Chưa xác minh được đăng nhập. Mở 'Kiểm tra trước khi quét' để xem bước chưa thành công; không thể kết luận chỉ dựa vào thông báo này là sai mật khẩu.")
                if stop_requested():
                    raise ScanStopped()
                stop_token = _scan_stop_check.set(stop_requested)
                scan_started = time.monotonic()
                findings = scanner()
                scan_seconds = round(time.monotonic() - scan_started, 2)
                if tool_name == "zap" and getattr(findings, "discovery", None) is not None:
                    findings.discovery["preflight_wall_seconds"] = preflight_seconds
                    findings.discovery["preflight_reused"] = preflight_reused
                    if preflight_source_run_id is not None:
                        findings.discovery["preflight_source_run_id"] = preflight_source_run_id
                    findings.discovery["scanner_wall_seconds"] = scan_seconds
                    scan_run.dast_discovery_json = json.dumps(findings.discovery, ensure_ascii=False)
                    dast_discovery_for_inventory = findings.discovery
                if scan_scope == "code" and getattr(findings, "evidence", None) is not None:
                    code_tool_evidence[tool_name] = findings.evidence
                all_raw_findings.extend(findings)
                tool_run.status = ("not_applicable" if getattr(findings, "not_applicable", False) else
                                   "stopped" if getattr(findings, "stopped", False) else "completed")
                if tool_run.status == "not_applicable":
                    # Keep unsupported-tool reasons visible.
                    tool_run.error_message = str(getattr(findings, "note", "Không áp dụng cho repository này."))[:900]
                if tool_run.status == "stopped":
                    stopped = True
                    tool_run.error_message = "Đã dừng; kết quả chỉ phản ánh những cảnh báo ZAP đã ghi nhận."
                tool_run.finding_count = len(findings)
            except ScanStopped as error:
                stopped = True
                tool_run.status = "stopped"
                tool_run.error_message = str(error) or "Đã dừng trước khi công cụ xuất kết quả; không có dữ liệu tạm từ công cụ này."
            except ScanStopUnconfirmed as error:
                stop_unconfirmed = True
                tool_run.status = "failed"
                message = summarize_dast_failure(error) if tool_name == "zap" else str(error)
                tool_run.error_message = message
                failures.append(f"{tool_name}: {message}")
            except ScannerError as error:
                tool_run.status = "failed"
                message = summarize_dast_failure(error) if tool_name == "zap" else str(error)
                tool_run.error_message = message
                failures.append(f"{tool_name}: {message}")
            finally:
                if stop_token is not None:
                    _scan_stop_check.reset(stop_token)
                tool_run.finished_at = datetime.now(timezone.utc)
                session.commit()
            if stopped or stop_requested():
                stopped = True
                break

        if scan_scope == "code" and requested_stop_status() != "cancelling":
            inventory = build_inventory(repo_path, code_tool_evidence, scan_targets, exclude_patterns)
            inventory["initial_repository"] = initial_file_count
            inventory["scan_mode"] = scan_run.scan_mode or "full"
            if scan_run.scan_mode == "full":
                inventory["routes"] = collect_route_candidates(repo_path)
                inventory["architecture"] = analyze_web_architecture(repo_path, inventory["routes"])
                inventory["runtime_readiness"] = analyze_runtime_readiness(
                    repo_path, inventory["architecture"],
                )
                code_routes_for_inventory = inventory["routes"]
            else:
                # An incremental scope cannot replace project-wide route evidence.
                inventory["incremental_notice"] = (
                    "Chỉ quét các file thay đổi đã xác nhận; không dùng lượt này để suy ra "
                    "độ phủ toàn repo, route DAST hoặc finding đã được khắc phục."
                )
            scan_run.code_coverage_json = json.dumps(inventory, ensure_ascii=False)
            session.commit()

        # Deduplicate one run and carry forward human triage.
        prior_findings = (session.query(Finding).join(ScanRun)
                          .filter(ScanRun.project_id == project.id,
                                  ScanRun.scan_scope == scan_scope,
                                  ScanRun.repository_generation == scan_run.repository_generation,
                                  Finding.scan_run_id != scan_run.id)
                          .order_by(ScanRun.created_at.desc()).all())
        # Do not transfer workflow state between DAST profiles.
        if scan_scope == "dast":
            prior_findings = [finding for finding in prior_findings
                              if finding.scan_run.scan_profile == scan_profile
                              and finding.scan_run.dast_target_snapshot == scan_run.dast_target_snapshot
                              and finding.scan_run.dast_target_type == scan_run.dast_target_type]
        prior_by_fingerprint = {}
        for prior in prior_findings:
            prior_by_fingerprint.setdefault(prior.fingerprint, prior)
        seen_fingerprints = set()
        reobserved_pending_verifications = []
        # Keep ZAP instances; group approved semantic duplicates only.
        zap_instances = {}
        zap_affected_urls = {}
        for item in all_raw_findings:
            if item.get("tool") == "zap":
                fp = _finding_fingerprint(item)
                zap_instances.setdefault(fp, []).append(item.get("raw", {}).get("instance", {}))
                zap_affected_urls.setdefault(fp, set()).add(item.get("file_path") or "")

        for item in all_raw_findings:
            snippet = extract_snippet(repo_path, item["file_path"], item["line_number"]) if repo_path else None

            # Stable identity for later comparison.
            fingerprint = _finding_fingerprint(item)
            if fingerprint in seen_fingerprints:
                continue
            seen_fingerprints.add(fingerprint)
            prior = prior_by_fingerprint.get(fingerprint)
            sla_hours = {
                "critical": project.sla_critical_hours,
                "high": project.sla_high_hours,
                "medium": project.sla_medium_hours,
            }.get(item["severity"])
            due_at = prior.due_at if prior and prior.due_at else (
                datetime.now(timezone.utc) + timedelta(hours=sla_hours) if sla_hours else None
            )
            if prior and prior.status == "pending_verification":
                # A completed compatible scan still seeing the fingerprint is
                # evidence against verification, so carry it as active work.
                carried_status = "in_progress"
                reobserved_pending_verifications.append(prior)
            else:
                carried_status = (prior.status if prior and prior.status in {
                    "assigned", "in_progress", "reassignment_requested", "ignored",
                } else "new")

            raw = item["raw"]
            if item.get("tool") == "zap" and len(zap_instances[fingerprint]) > 1:
                raw = dict(raw, related_instances=zap_instances[fingerprint][:100],
                           related_instance_count=len(zap_instances[fingerprint]),
                           related_instances_truncated=len(zap_instances[fingerprint]) > 100)
                semantic_key = zap_semantic_alert_key(
                    item.get("title"), item.get("file_path"), item.get("rule_id"),
                    item.get("raw", {}).get("instance"),
                )
                if semantic_key is not None:
                    raw["aggregation"] = {
                        "kind": ("origin_configuration" if _is_origin_configuration_alert(item)
                                 else "semantic_alert"),
                        "affected_url_count": len(zap_affected_urls[fingerprint]),
                        "note": "Một cấu hình HTTP/header được ZAP ghi nhận trên nhiều URL cùng origin.",
                    }
            if scan_scope == "dast":
                raw = _redact_dast_payload(raw, (dast_auth.get("username"), dast_auth.get("password"))
                                           if dast_auth else ())
            raw_output = json.dumps(raw, ensure_ascii=False)
            finding = Finding(
                scan_run_id=scan_run.id,
                tool=item["tool"],
                severity=item["severity"],
                status=carried_status,
                title=item["title"],
                file_path=item["file_path"],
                line_number=item["line_number"],
                rule_id=item["rule_id"],
                raw_output=raw_output,
                evidence_sha256=hashlib.sha256(raw_output.encode("utf-8")).hexdigest(),
                code_snippet=snippet,
                fingerprint=fingerprint,
                occurrence_state="existing" if prior else "new",
                assignee_user_id=prior.assignee_user_id if prior else None,
                assignment_due_at=prior.assignment_due_at if prior else None,
                due_at=due_at,
            )
            session.add(finding)

        # Compare-and-set preserves late stop requests.
        session.flush()
        finished = datetime.now(timezone.utc)
        cancelling = requested_stop_status() == "cancelling"
        if cancelling:
            # Cancellation removes uncommitted scan output.
            session.query(Finding).filter_by(scan_run_id=scan_run.id).delete(synchronize_session=False)
            session.query(ScanToolRun).filter_by(scan_run_id=scan_run.id).update(
                {ScanToolRun.finding_count: 0}, synchronize_session=False)
            scan_run.code_coverage_json = None
            scan_run.dast_discovery_json = None
            scan_run.dast_preflight_json = None
            session.flush()
        # Classify fail-soft scans by completed tools, not finding count.
        completed_tool_count = (session.query(ScanToolRun)
                                .filter(ScanToolRun.scan_run_id == scan_run.id,
                                        ScanToolRun.status == "completed")
                                .count())
        final_status = ("partial" if completed_tool_count else "failed") if failures else "completed"
        details = "; ".join(failures) if failures else None
        updated = 0 if stopped or stop_unconfirmed else (session.query(ScanRun).filter(ScanRun.id == scan_run.id, ScanRun.status == "running")
            .update({ScanRun.status: final_status, ScanRun.finished_at: finished, ScanRun.error_message: details},
                    synchronize_session=False))
        if not updated:
            message = ("Không xác nhận được đã dừng công cụ: " if stop_unconfirmed else
                       "Đã hủy theo yêu cầu; kết quả của lượt này không được lưu." if cancelling else
                       "Đã dừng theo yêu cầu; kết quả chưa đầy đủ. Chỉ giữ dữ liệu các công cụ đã trả về.")
            if failures:
                message += " Lỗi công cụ: " + "; ".join(failures)
            session.query(ScanRun).filter(ScanRun.id == scan_run.id, ScanRun.status.in_(["running", "stopping", "cancelling"])).update(
                {ScanRun.status: "failed" if stop_unconfirmed else "cancelled" if cancelling else "stopped", ScanRun.finished_at: finished, ScanRun.error_message: message},
                synchronize_session=False)
        elif final_status == "completed":
            # A re-observed pending finding must return to active work rather
            # than looking ready for a human to confirm as fixed.
            handled_ids = set()
            for prior in reobserved_pending_verifications:
                if prior.id in handled_ids or prior.status != "pending_verification":
                    continue
                handled_ids.add(prior.id)
                prior.status = "in_progress"
                session.add(FindingStatusLog(
                    finding_id=prior.id, old_status="pending_verification", new_status="in_progress",
                    changed_by=None,
                    note="Lượt quét hoàn tất vẫn quan sát cùng fingerprint; hệ thống đưa finding về Đang xử lý.",
                ))
                if prior.assignee_user_id:
                    session.add(Notification(
                        user_id=prior.assignee_user_id, project_id=project.id, finding_id=prior.id,
                        kind="finding_rescan_still_present",
                        message=f"Lượt quét lại vẫn thấy finding, cần xử lý tiếp: {prior.title[:240]}",
                    ))
        # Persist reusable metadata only for non-cancelled scans.
        if not cancelling and not stop_unconfirmed:
            if (scan_scope == "code" and scan_run.scan_mode == "full" and
                    code_routes_for_inventory is not None):
                replace_code_route_entries(session, project.id, code_routes_for_inventory, scan_run.id,
                                           project.repository_generation)
            elif scan_scope == "dast" and dast_discovery_for_inventory is not None:
                try:
                    inventory_target = validate_dast_target(project.dast_target_url)
                    inventory_extra = validate_dast_extra_origin(project.dast_extra_origin)
                    upsert_endpoint_entries(
                        session, project.id,
                        entries_from_discovery(dast_discovery_for_inventory, inventory_target, inventory_extra),
                        scan_run.id, project.repository_generation,
                    )
                    # Inventory records observations, not full coverage.
                    after_inventory = endpoint_inventory_summary(
                        session, project.id, project.repository_generation,
                    )
                    guidance = dast_discovery_for_inventory.get("seed_guidance")
                    if isinstance(guidance, dict):
                        guidance.update({
                            "inventory_observed_by_zap_after": after_inventory["observed_by_zap"],
                            "inventory_not_observed_after": after_inventory["not_observed"],
                            "inventory_needs_manual_input_after": after_inventory["needs_manual_input"],
                        })
                    scan_run.dast_discovery_json = json.dumps(
                        dast_discovery_for_inventory, ensure_ascii=False,
                    )
                except (ScannerError, TypeError, ValueError):
                    # Inventory errors never change scan results.
                    pass
        session.commit()
        session.expire(scan_run)
    finally:
        if repo_path:
            cleanup_repo(repo_path)

    return scan_run
